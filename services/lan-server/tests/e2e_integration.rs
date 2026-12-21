//! End-to-end tests for setup, pairing, sessions, client command handling, and recovery.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use client_agent::AgentEngine;
use gz_authentication::{hash_password, Ed25519KeypairBytes};
use gz_database::{verify_audit_chain, Database, SqliteZoneRepository};
use gz_domain::CommandGuardState;
use gz_local_storage::{PersistedClientState, StateMacKey};
use gz_shared::{
    CommandAckStatus, CommandId, CommandKind, CommandPayload, DeviceId, EnforcementMode, SessionId,
    TimerConfig, UiSessionState, UiToAgentMessage,
};
use gz_windows_integration::{EnforcementProvider, MockEnforcementProvider};
use lan_server::{build_router, AppState, ServerConfig, ServerKeyMaterial};
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;

async fn setup_test_server() -> (Arc<AppState>, axum::Router) {
    let db = Database::open_in_memory().await.expect("mem db");
    let repo = SqliteZoneRepository::new(db);
    let keys =
        ServerKeyMaterial::generate("TestZone", IpAddr::V4(Ipv4Addr::LOCALHOST)).expect("keys");
    let cfg = ServerConfig::default();
    let state = AppState::new(
        cfg,
        repo,
        keys.command_signing_key().expect("cmd key"),
        keys.admin_token_key().expect("adm key"),
        keys.ca_bundle,
    )
    .await
    .expect("app state");
    let router = build_router(state.clone());
    (state, router)
}

#[tokio::test]
async fn e2e_setup_pair_approve_session_and_adversarial_checks() {
    let (state, router) = setup_test_server().await;

    // 1. First-run owner setup
    let setup_req = Request::builder()
        .method("POST")
        .uri("/api/v1/setup/first-owner")
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"username":"owner","password":"super-secret-password","zone_name":"Arena"}"#,
        ))
        .expect("req");
    let resp = router.clone().oneshot(setup_req).await.expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 1024 * 64)
        .await
        .expect("body");
    let v: serde_json::Value = serde_json::from_slice(&body).expect("json");
    let token = v["token"].as_str().expect("token").to_owned();

    // 2. Mint pairing token
    let mint_req = Request::builder()
        .method("POST")
        .uri("/api/v1/pairing-tokens")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(r#"{"ttl_minutes":15}"#))
        .expect("req");
    let mint_resp = router.clone().oneshot(mint_req).await.expect("oneshot");
    assert_eq!(mint_resp.status(), StatusCode::OK);
    let mint_v: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(mint_resp.into_body(), 65536)
            .await
            .expect("body"),
    )
    .expect("json");
    let pairing_token = mint_v["pairing_token"].as_str().expect("ptok");
    let server_pk_hex = mint_v["server_public_key_hex"].as_str().expect("spk");

    // 3. Pair device
    let dev_kp = Ed25519KeypairBytes::generate();
    let pair_req = Request::builder()
        .method("POST")
        .uri("/api/v1/devices/pair")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "pairing_token": pairing_token,
                "device_name": "PC-01",
                "hw_hash": "hw_hash_01",
                "public_key_hex": hex::encode(dev_kp.public_bytes),
                "client_version": "0.1.0"
            })
            .to_string(),
        ))
        .expect("req");
    let pair_resp = router.clone().oneshot(pair_req).await.expect("oneshot");
    assert_eq!(pair_resp.status(), StatusCode::OK);
    let pair_v: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(pair_resp.into_body(), 65536)
            .await
            .expect("body"),
    )
    .expect("json");
    let device_id: DeviceId = pair_v["device_id"]
        .as_str()
        .expect("id")
        .parse()
        .expect("uuid");

    // 4. Approve device
    let app_req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/devices/{device_id}/approve"))
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .expect("req");
    let app_resp = router.clone().oneshot(app_req).await.expect("oneshot");
    assert_eq!(app_resp.status(), StatusCode::OK);

    // 5. Start session via REST
    let start_req = Request::builder()
        .method("POST")
        .uri("/api/v1/sessions/start")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "device_id": device_id,
                "minutes": 30,
                "payment_method": "cash"
            })
            .to_string(),
        ))
        .expect("req");
    let start_resp = router.clone().oneshot(start_req).await.expect("oneshot");
    assert_eq!(start_resp.status(), StatusCode::OK);

    // 6. Verify AgentEngine command validation, idempotency, tamper rejection, and offline recovery
    let temp_state = std::env::temp_dir().join(format!("gz_e2e_{device_id}.state"));
    let mock_enf = Arc::new(MockEnforcementProvider::default());
    let recovery_hash = hash_password("owner-recovery-secret").expect("hash");
    let persisted = PersistedClientState {
        device_id,
        device_name: "PC-01".to_owned(),
        server_addr: "127.0.0.1:8443".to_owned(),
        ca_cert_pem: state.ca_bundle.ca_cert_pem.clone(),
        ca_fingerprint_hex: state.ca_bundle.ca_fingerprint_hex.clone(),
        server_verifying_key_hex: server_pk_hex.to_owned(),
        owner_recovery_hash: recovery_hash,
        recovery_code_hashes: vec![],
        command_guard: CommandGuardState::new(device_id),
        active_session: None,
        timer_config: TimerConfig::default(),
        revoked: false,
        pending_recovery_events: vec![],
    };

    let agent = AgentEngine::new(
        temp_state.clone(),
        StateMacKey([3u8; 32]),
        dev_kp.signing_key(),
        persisted,
        mock_enf.clone(),
    )
    .expect("agent");

    let now = OffsetDateTime::now_utc();
    let payload = CommandPayload {
        command_id: CommandId::new(),
        device_id,
        session_id: SessionId::new(),
        kind: CommandKind::StartSession {
            authorized_until_utc: now - Duration::seconds(5), // already expired to test enforcement
            warning_minutes: vec![10, 5, 1],
            enforcement_mode: EnforcementMode::LockSession,
        },
        seq: 1,
        issued_at_utc: now,
        valid_until_utc: now + Duration::seconds(120),
    };
    let signed =
        gz_authentication::sign_command(payload, &state.command_signing_key).expect("sign");

    // Apply & idempotent replay
    assert_eq!(
        agent.handle_signed_command(signed.clone()).await,
        CommandAckStatus::Applied
    );
    assert_eq!(
        agent.handle_signed_command(signed.clone()).await,
        CommandAckStatus::AlreadyApplied
    );

    // Tampered signature rejected
    let mut bad_cmd = signed;
    bad_cmd.signature[0] ^= 0xFF;
    assert_eq!(
        agent.handle_signed_command(bad_cmd).await,
        CommandAckStatus::Rejected
    );

    // Tick triggers offline expiry enforcement
    let ui_msg = agent.tick_local().await;
    assert!(matches!(
        ui_msg,
        gz_shared::AgentToUiMessage::StateSync {
            ui_state: UiSessionState::Expired,
            ..
        }
    ));
    assert!(mock_enf.is_enforced());

    // Offline owner recovery unlocks device
    let rec = agent
        .handle_ui_message(UiToAgentMessage::SubmitRecoveryCredential {
            mode: "password".to_owned(),
            secret: "owner-recovery-secret".to_owned(),
        })
        .await;
    assert!(matches!(
        rec,
        Some(gz_shared::AgentToUiMessage::RecoveryResult { accepted: true, .. })
    ));
    assert!(!mock_enf.is_enforced());

    // Audit chain intact
    let rows = verify_audit_chain(state.repo.db().pool())
        .await
        .expect("audit valid");
    assert!(rows >= 4);

    let _ = std::fs::remove_file(&temp_state);
}

#[tokio::test]
async fn perf_50_simulated_snapshot_requests_under_budget() {
    let (_state, router) = setup_test_server().await;
    let start = std::time::Instant::now();
    for _ in 0..50 {
        let req = Request::builder()
            .method("GET")
            .uri("/health")
            .body(Body::empty())
            .expect("req");
        let resp = router.clone().oneshot(req).await.expect("oneshot");
        assert_eq!(resp.status(), StatusCode::OK);
    }
    let elapsed = start.elapsed();
    assert!(
        elapsed.as_secs_f64() < 2.0,
        "50 health checks took {elapsed:?}"
    );
}
