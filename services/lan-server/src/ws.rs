//! WebSocket endpoints for `client-agent` devices (`/ws/device`) and `owner-app` (`/ws/owner`).

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::ws::{Message, WebSocket};
use axum::extract::{ConnectInfo, Query, State, WebSocketUpgrade};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use futures_util::{SinkExt, StreamExt};
use gz_authentication::{generate_challenge_nonce, verify_admin_token, verify_challenge};
use gz_database::ZoneRepository;
use gz_networking::{decode_ws_envelope, encode_ws_envelope};
use gz_shared::{
    ClientWsMessage, CommandAckStatus, CommandKind, DeviceStatus, OwnerWsEvent, ServerWsMessage,
    SessionStatus,
};
use serde::Deserialize;
use time::OffsetDateTime;
use tokio::sync::mpsc;

use crate::state::AppState;

/// Query parameters for `/ws/owner`.
#[derive(Debug, Deserialize)]
pub struct OwnerWsQuery {
    /// Short-lived signed admin session token.
    pub token: String,
}

/// Upgrades an owner dashboard WebSocket connection after verifying the admin token.
pub async fn owner_ws_handler(
    ws: WebSocketUpgrade,
    Query(query): Query<OwnerWsQuery>,
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    let now = OffsetDateTime::now_utc();
    let vk = state.admin_token_key.verifying_key();
    if verify_admin_token(&query.token, now, &vk).is_err() {
        return StatusCode::UNAUTHORIZED.into_response();
    }

    ws.on_upgrade(move |socket| handle_owner_socket(socket, state))
}

async fn handle_owner_socket(socket: WebSocket, state: Arc<AppState>) {
    let (mut sender, mut receiver) = socket.split();
    let mut rx = state.owner_events.subscribe();

    if let Ok(snap) = state.build_snapshot().await {
        if let Ok(txt) = encode_ws_envelope(OwnerWsEvent::Snapshot(snap), OffsetDateTime::now_utc())
        {
            let _ = sender.send(Message::Text(txt.into())).await;
        }
    }

    let send_task = tokio::spawn(async move {
        while let Ok(ev) = rx.recv().await {
            if let Ok(txt) = encode_ws_envelope(ev, OffsetDateTime::now_utc()) {
                if sender.send(Message::Text(txt.into())).await.is_err() {
                    break;
                }
            }
        }
    });

    while let Some(Ok(msg)) = receiver.next().await {
        if matches!(msg, Message::Close(_)) {
            break;
        }
    }

    send_task.abort();
}

/// Upgrades a `client-agent` WebSocket connection (authenticated via Ed25519 challenge-response).
pub async fn device_ws_handler(
    ws: WebSocketUpgrade,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_device_socket(socket, addr, state))
}

async fn handle_device_socket(socket: WebSocket, addr: SocketAddr, state: Arc<AppState>) {
    let (mut sender, mut receiver) = socket.split();
    let peer_ip = addr.ip().to_string();

    // Step 1: Expect AuthChallengeRequest
    let Some(Ok(Message::Text(first_txt))) = receiver.next().await else {
        return;
    };
    let Ok(env) = decode_ws_envelope::<ClientWsMessage>(&first_txt) else {
        return;
    };
    let ClientWsMessage::AuthChallengeRequest { device_id } = env.payload else {
        return;
    };

    let Ok(Some(device)) = state.repo.get_device(device_id).await else {
        return;
    };
    if device.status == DeviceStatus::Revoked {
        if let Ok(txt) = encode_ws_envelope(
            ServerWsMessage::AuthResult {
                accepted: false,
                server_time_utc: OffsetDateTime::now_utc(),
                reason: Some("device revoked".to_owned()),
            },
            OffsetDateTime::now_utc(),
        ) {
            let _ = sender.send(Message::Text(txt.into())).await;
        }
        return;
    }

    // Step 2: Issue challenge nonce
    let nonce = generate_challenge_nonce();
    let Ok(chal_txt) = encode_ws_envelope(
        ServerWsMessage::AuthChallenge {
            challenge_nonce: nonce.clone(),
        },
        OffsetDateTime::now_utc(),
    ) else {
        return;
    };
    if sender.send(Message::Text(chal_txt.into())).await.is_err() {
        return;
    }

    // Step 3: Verify AuthChallengeResponse
    let Some(Ok(Message::Text(resp_txt))) = receiver.next().await else {
        return;
    };
    let Ok(resp_env) = decode_ws_envelope::<ClientWsMessage>(&resp_txt) else {
        return;
    };
    let ClientWsMessage::AuthChallengeResponse {
        device_id: resp_dev,
        challenge_nonce: resp_nonce,
        signature,
    } = resp_env.payload
    else {
        return;
    };

    if resp_dev != device_id
        || resp_nonce != nonce
        || verify_challenge(&nonce, &signature, &device.public_key).is_err()
    {
        if let Ok(txt) = encode_ws_envelope(
            ServerWsMessage::AuthResult {
                accepted: false,
                server_time_utc: OffsetDateTime::now_utc(),
                reason: Some("authentication failed".to_owned()),
            },
            OffsetDateTime::now_utc(),
        ) {
            let _ = sender.send(Message::Text(txt.into())).await;
        }
        return;
    }

    let now = OffsetDateTime::now_utc();
    let Ok(ok_txt) = encode_ws_envelope(
        ServerWsMessage::AuthResult {
            accepted: true,
            server_time_utc: now,
            reason: None,
        },
        now,
    ) else {
        return;
    };
    if sender.send(Message::Text(ok_txt.into())).await.is_err() {
        return;
    }

    let (tx, mut rx) = mpsc::channel::<ServerWsMessage>(64);
    state
        .device_channels
        .write()
        .await
        .insert(device_id, tx.clone());
    let _ = state
        .repo
        .update_device_heartbeat(device_id, Some(&peer_ip), None, now)
        .await;

    // Reconcile any active/expired session on reconnect
    if let Ok(settings) = state.repo.get_zone_settings().await {
        let _ = tx.try_send(ServerWsMessage::PolicyUpdate {
            enforcement_mode: settings.enforcement_mode,
            warning_minutes: settings.pricing.warning_minutes.clone(),
            heartbeat_interval_secs: settings.heartbeat_interval_secs,
        });

        let open_session = {
            let live = state.live_sessions.read().await;
            live.values()
                .find(|s| {
                    s.device_id == device_id
                        && matches!(
                            s.status,
                            SessionStatus::Active | SessionStatus::Warning | SessionStatus::Expired
                        )
                })
                .cloned()
        };

        if let Some(sess) = open_session {
            if let Ok(seq) = state.repo.allocate_device_seq(device_id).await {
                let _ = state
                    .dispatch_signed_command(
                        device_id,
                        sess.id,
                        CommandKind::StartSession {
                            authorized_until_utc: sess.authorized_until_utc,
                            warning_minutes: settings.pricing.warning_minutes,
                            enforcement_mode: settings.enforcement_mode,
                        },
                        seq,
                        OffsetDateTime::now_utc(),
                    )
                    .await;
            }
        }
    }

    let send_task = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if let Ok(txt) = encode_ws_envelope(msg, OffsetDateTime::now_utc()) {
                if sender.send(Message::Text(txt.into())).await.is_err() {
                    break;
                }
            }
        }
    });

    while let Some(Ok(msg)) = receiver.next().await {
        match msg {
            Message::Text(txt) => {
                if let Ok(env) = decode_ws_envelope::<ClientWsMessage>(&txt) {
                    handle_client_ws_message(&state, device_id, &peer_ip, env.payload).await;
                }
            }
            Message::Close(_) => break,
            _ => {}
        }
    }

    send_task.abort();
    state.device_channels.write().await.remove(&device_id);
}

async fn handle_client_ws_message(
    state: &Arc<AppState>,
    device_id: gz_shared::DeviceId,
    peer_ip: &str,
    msg: ClientWsMessage,
) {
    let now = OffsetDateTime::now_utc();
    match msg {
        ClientWsMessage::Heartbeat {
            agent_version,
            clock_jump_detected,
            ..
        } => {
            let _ = state
                .repo
                .update_device_heartbeat(device_id, Some(peer_ip), Some(&agent_version), now)
                .await;
            if clock_jump_detected {
                let detail = serde_json::json!({ "ip": peer_ip }).to_string();
                let _ = state
                    .repo
                    .append_audit(
                        "client-agent",
                        "device.clock_jump",
                        &device_id.to_string(),
                        &detail,
                        now,
                    )
                    .await;
            }
            if let Some(tx) = state.device_channels.read().await.get(&device_id) {
                let _ = tx.try_send(ServerWsMessage::HeartbeatAck {
                    server_time_utc: now,
                });
            }
        }
        ClientWsMessage::CommandAck {
            command_id, status, ..
        } => {
            let status_str = match status {
                CommandAckStatus::Applied => "acked",
                CommandAckStatus::AlreadyApplied => "already_applied",
                CommandAckStatus::Rejected => "rejected",
            };
            let _ = state
                .repo
                .mark_command_acked(command_id, status_str, now)
                .await;
        }
        ClientWsMessage::RecoveryEventSync {
            kind,
            occurred_at_utc,
            detail,
            ..
        } => {
            let detail_json = serde_json::json!({
                "kind": kind,
                "occurred_at_utc": occurred_at_utc.to_string(),
                "detail": detail,
            })
            .to_string();
            let _ = state
                .repo
                .append_audit(
                    "client-agent",
                    "device.offline_recovery",
                    &device_id.to_string(),
                    &detail_json,
                    now,
                )
                .await;
        }
        ClientWsMessage::AuthChallengeRequest { .. }
        | ClientWsMessage::AuthChallengeResponse { .. } => {}
    }
}
