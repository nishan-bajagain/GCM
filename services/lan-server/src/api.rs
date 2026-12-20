//! Axum REST API for `owner-app`, setup, pairing, sessions, reports, and backups.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use gz_authentication::{
    generate_pairing_token, generate_recovery_code, hash_password, hash_token, issue_admin_token,
    require_permission, verify_admin_token, verify_password, AdminSessionClaims, Permission,
};
use gz_database::{
    export_encrypted_backup, restore_encrypted_backup, verify_audit_chain, PackageRecord,
    PaymentRecord, SessionRecord, ZoneRepository, ZoneSettingsRecord,
};
use gz_domain::{calculate_price, PriceQuote, Session};
use gz_shared::{
    AdminId, AdminRole, CommandKind, DeviceId, DeviceStatus, OwnerWsEvent, PackageId,
    PairingTokenId, PaymentId, PaymentMethod, ProtocolError, ProtocolErrorCode, SessionId,
    SessionStatus, SessionSummary, MAX_REST_BODY_BYTES,
};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use tower_http::limit::RequestBodyLimitLayer;

use crate::state::AppState;
use crate::ws::{device_ws_handler, owner_ws_handler};

/// Builds the complete Axum [`Router`] for `lan-server`.
pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/health", get(health_handler))
        .route("/api/v1/setup/status", get(setup_status_handler))
        .route("/api/v1/setup/first-owner", post(first_owner_handler))
        .route("/api/v1/auth/login", post(login_handler))
        .route("/api/v1/zone/snapshot", get(snapshot_handler))
        .route("/api/v1/pairing-tokens", post(create_pairing_token_handler))
        .route("/api/v1/devices/pair", post(pair_device_handler))
        .route("/api/v1/devices/{id}/approve", post(approve_device_handler))
        .route(
            "/api/v1/devices/{id}/status",
            post(set_device_status_handler),
        )
        .route("/api/v1/devices/{id}/rename", post(rename_device_handler))
        .route(
            "/api/v1/devices/{id}/message",
            post(send_device_message_handler),
        )
        .route(
            "/api/v1/devices/{id}/recovery-code",
            post(issue_recovery_code_handler),
        )
        .route("/api/v1/sessions/quote", post(quote_session_handler))
        .route("/api/v1/sessions/start", post(start_session_handler))
        .route("/api/v1/sessions/{id}/extend", post(extend_session_handler))
        .route("/api/v1/sessions/{id}/end", post(end_session_handler))
        .route("/api/v1/sessions/unlock-all", post(unlock_all_handler))
        .route(
            "/api/v1/packages",
            get(list_packages_handler).post(upsert_package_handler),
        )
        .route(
            "/api/v1/settings",
            get(get_settings_handler).put(update_settings_handler),
        )
        .route(
            "/api/v1/admins",
            get(list_admins_handler).post(create_admin_handler),
        )
        .route("/api/v1/reports/revenue", get(revenue_report_handler))
        .route("/api/v1/reports/payments.csv", get(payments_csv_handler))
        .route("/api/v1/audit", get(audit_list_handler))
        .route("/api/v1/audit/verify", post(audit_verify_handler))
        .route("/api/v1/backup/export", post(backup_export_handler))
        .route("/api/v1/backup/restore", post(backup_restore_handler))
        .route("/ws/device", get(device_ws_handler))
        .route("/ws/owner", get(owner_ws_handler))
        .layer(RequestBodyLimitLayer::new(MAX_REST_BODY_BYTES))
        .with_state(state)
}

struct ApiError(StatusCode, ProtocolError);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(self.1)).into_response()
    }
}

fn api_err(status: StatusCode, code: ProtocolErrorCode, msg: impl Into<String>) -> ApiError {
    ApiError(status, ProtocolError::new(code, msg))
}

fn extract_admin(
    headers: &HeaderMap,
    state: &AppState,
    perm: Permission,
) -> Result<AdminSessionClaims, ApiError> {
    let auth = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            api_err(
                StatusCode::UNAUTHORIZED,
                ProtocolErrorCode::Unauthorized,
                "missing token",
            )
        })?;
    let token = auth.strip_prefix("Bearer ").ok_or_else(|| {
        api_err(
            StatusCode::UNAUTHORIZED,
            ProtocolErrorCode::Unauthorized,
            "invalid auth scheme",
        )
    })?;
    let vk = state.admin_token_key.verifying_key();
    let claims = verify_admin_token(token, OffsetDateTime::now_utc(), &vk).map_err(|_| {
        api_err(
            StatusCode::UNAUTHORIZED,
            ProtocolErrorCode::Unauthorized,
            "invalid or expired token",
        )
    })?;
    require_permission(claims.role, perm).map_err(|_| {
        api_err(
            StatusCode::FORBIDDEN,
            ProtocolErrorCode::Forbidden,
            "insufficient permissions",
        )
    })?;
    Ok(claims)
}

async fn health_handler() -> impl IntoResponse {
    Json(serde_json::json!({
        "status": "ok",
        "version": gz_shared::APP_VERSION,
    }))
}

#[derive(Serialize)]
struct SetupStatusResponse {
    needs_first_owner: bool,
}

async fn setup_status_handler(
    State(state): State<Arc<AppState>>,
) -> Result<Json<SetupStatusResponse>, ApiError> {
    let admins = state.repo.list_admins().await.map_err(|_| {
        api_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            ProtocolErrorCode::InternalError,
            "db error",
        )
    })?;
    Ok(Json(SetupStatusResponse {
        needs_first_owner: admins.is_empty(),
    }))
}

#[derive(Deserialize)]
struct FirstOwnerRequest {
    username: String,
    password: String,
    zone_name: Option<String>,
}

async fn first_owner_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<FirstOwnerRequest>,
) -> Result<Json<LoginResponse>, ApiError> {
    let admins = state.repo.list_admins().await.map_err(|_| {
        api_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            ProtocolErrorCode::InternalError,
            "db error",
        )
    })?;
    if !admins.is_empty() {
        return Err(api_err(
            StatusCode::FORBIDDEN,
            ProtocolErrorCode::Forbidden,
            "first owner already exists",
        ));
    }
    let username = req.username.trim();
    if username.is_empty() || username.len() > 32 {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            ProtocolErrorCode::ValidationError,
            "username must be 1..=32 characters",
        ));
    }

    let hash = hash_password(&req.password).map_err(|e| {
        api_err(
            StatusCode::BAD_REQUEST,
            ProtocolErrorCode::ValidationError,
            e.to_string(),
        )
    })?;
    let now = OffsetDateTime::now_utc();
    let admin = state
        .repo
        .create_admin(username, &hash, AdminRole::Owner, "first_run_setup", now)
        .await
        .map_err(|_| {
            api_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                ProtocolErrorCode::InternalError,
                "create admin failed",
            )
        })?;

    if let Some(zn) = req.zone_name {
        if !zn.trim().is_empty() {
            let mut settings = state.repo.get_zone_settings().await.unwrap_or_default();
            settings.zone_name = zn.trim().to_owned();
            let _ = state
                .repo
                .update_zone_settings(&settings, username, now)
                .await;
        }
    }

    let token = issue_admin_token(
        admin.id,
        &admin.username,
        admin.role,
        Duration::minutes(state.config.admin_token_ttl_minutes),
        now,
        &state.admin_token_key,
    )
    .map_err(|_| {
        api_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            ProtocolErrorCode::InternalError,
            "token error",
        )
    })?;

    Ok(Json(LoginResponse {
        token,
        admin_id: admin.id,
        username: admin.username,
        role: admin.role,
    }))
}

#[derive(Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
}

#[derive(Serialize)]
struct LoginResponse {
    token: String,
    admin_id: AdminId,
    username: String,
    role: AdminRole,
}

async fn login_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<LoginRequest>,
) -> Result<Json<LoginResponse>, ApiError> {
    let now = OffsetDateTime::now_utc();
    {
        let limiter = state.login_limiter.lock().await;
        if let Err(e) = limiter.check_allowed(&req.username, now) {
            return Err(api_err(
                StatusCode::TOO_MANY_REQUESTS,
                ProtocolErrorCode::RateLimited,
                e.to_string(),
            ));
        }
    }

    let admin_opt = state
        .repo
        .get_admin_by_username(&req.username)
        .await
        .map_err(|_| {
            api_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                ProtocolErrorCode::InternalError,
                "db error",
            )
        })?;

    let valid = match &admin_opt {
        Some(adm) if !adm.disabled => {
            verify_password(&req.password, &adm.password_hash).unwrap_or(false)
        }
        _ => false,
    };

    if !valid {
        state
            .login_limiter
            .lock()
            .await
            .record_failure(&req.username, now);
        return Err(api_err(
            StatusCode::UNAUTHORIZED,
            ProtocolErrorCode::Unauthorized,
            "invalid credentials",
        ));
    }

    state
        .login_limiter
        .lock()
        .await
        .record_success(&req.username);
    let admin = admin_opt.ok_or_else(|| {
        api_err(
            StatusCode::UNAUTHORIZED,
            ProtocolErrorCode::Unauthorized,
            "invalid credentials",
        )
    })?;
    let _ = state.repo.update_admin_last_login(admin.id, now).await;

    let token = issue_admin_token(
        admin.id,
        &admin.username,
        admin.role,
        Duration::minutes(state.config.admin_token_ttl_minutes),
        now,
        &state.admin_token_key,
    )
    .map_err(|_| {
        api_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            ProtocolErrorCode::InternalError,
            "token error",
        )
    })?;

    Ok(Json(LoginResponse {
        token,
        admin_id: admin.id,
        username: admin.username,
        role: admin.role,
    }))
}

async fn snapshot_handler(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
) -> Result<Json<gz_shared::ZoneSnapshot>, ApiError> {
    extract_admin(&headers, &state, Permission::ManageSessions)?;
    let snap = state.build_snapshot().await.map_err(|_| {
        api_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            ProtocolErrorCode::InternalError,
            "snapshot error",
        )
    })?;
    Ok(Json(snap))
}

#[derive(Deserialize)]
struct CreatePairingTokenRequest {
    ttl_minutes: Option<i64>,
}

#[derive(Serialize)]
struct CreatePairingTokenResponse {
    pairing_token: String,
    expires_at_utc: String,
    ca_fingerprint_hex: String,
    server_public_key_hex: String,
}

async fn create_pairing_token_handler(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreatePairingTokenRequest>,
) -> Result<Json<CreatePairingTokenResponse>, ApiError> {
    let claims = extract_admin(&headers, &state, Permission::CreatePairingTokens)?;
    let now = OffsetDateTime::now_utc();
    let ttl = req.ttl_minutes.unwrap_or(15).clamp(1, 1440);
    let expires_at = now + Duration::minutes(ttl);
    let (raw, hash) = generate_pairing_token();
    let id = PairingTokenId::new();

    state
        .repo
        .create_pairing_token(id, &hash, claims.admin_id, expires_at)
        .await
        .map_err(|_| {
            api_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                ProtocolErrorCode::InternalError,
                "db error",
            )
        })?;

    let server_pk_hex = hex::encode(state.command_signing_key.verifying_key().to_bytes());
    Ok(Json(CreatePairingTokenResponse {
        pairing_token: raw,
        expires_at_utc: expires_at.to_string(),
        ca_fingerprint_hex: state.ca_bundle.ca_fingerprint_hex.clone(),
        server_public_key_hex: server_pk_hex,
    }))
}

#[derive(Deserialize)]
struct PairDeviceRequest {
    pairing_token: String,
    device_name: String,
    hw_hash: String,
    public_key_hex: String,
    client_version: Option<String>,
}

#[derive(Serialize)]
struct PairDeviceResponse {
    device_id: DeviceId,
    status: DeviceStatus,
}

async fn pair_device_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<PairDeviceRequest>,
) -> Result<Json<PairDeviceResponse>, ApiError> {
    let pk_bytes = hex::decode(&req.public_key_hex).map_err(|_| {
        api_err(
            StatusCode::BAD_REQUEST,
            ProtocolErrorCode::ValidationError,
            "invalid public_key_hex",
        )
    })?;
    if pk_bytes.len() != 32 {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            ProtocolErrorCode::ValidationError,
            "public key must be 32 bytes",
        ));
    }
    let token_hash = hash_token(&req.pairing_token);
    let now = OffsetDateTime::now_utc();
    let device_id = DeviceId::new();

    let dev = state
        .repo
        .consume_pairing_token_and_register_device(
            &token_hash,
            device_id,
            req.device_name.trim(),
            &req.hw_hash,
            &pk_bytes,
            None,
            req.client_version.as_deref(),
            now,
        )
        .await
        .map_err(|_| {
            api_err(
                StatusCode::UNAUTHORIZED,
                ProtocolErrorCode::Unauthorized,
                "invalid or expired pairing token",
            )
        })?;

    state.notify_owners(OwnerWsEvent::PairingRequested(
        gz_shared::PendingDeviceSummary {
            id: dev.id,
            name: dev.name,
            hw_hash_prefix: dev.hw_hash.chars().take(12).collect(),
            last_ip: dev.last_ip,
            created_at_utc: dev.created_at,
        },
    ));

    Ok(Json(PairDeviceResponse {
        device_id: dev.id,
        status: dev.status,
    }))
}

async fn approve_device_handler(
    headers: HeaderMap,
    Path(id): Path<DeviceId>,
    State(state): State<Arc<AppState>>,
) -> Result<StatusCode, ApiError> {
    let claims = extract_admin(&headers, &state, Permission::ManageDevices)?;
    let now = OffsetDateTime::now_utc();
    let dev = state
        .repo
        .approve_device(id, claims.admin_id, &claims.username, now)
        .await
        .map_err(|_| {
            api_err(
                StatusCode::NOT_FOUND,
                ProtocolErrorCode::ValidationError,
                "device not found",
            )
        })?;

    state.notify_owners(OwnerWsEvent::DeviceUpdated(gz_shared::DeviceSummary {
        id: dev.id,
        name: dev.name,
        status: dev.status,
        online: state.device_channels.read().await.contains_key(&dev.id),
        hw_hash_prefix: dev.hw_hash.chars().take(12).collect(),
        last_ip: dev.last_ip,
        last_seen_at_utc: dev.last_seen_at,
        active_session: None,
    }));
    Ok(StatusCode::OK)
}

#[derive(Deserialize)]
struct SetDeviceStatusRequest {
    status: DeviceStatus,
}

async fn set_device_status_handler(
    headers: HeaderMap,
    Path(id): Path<DeviceId>,
    State(state): State<Arc<AppState>>,
    Json(req): Json<SetDeviceStatusRequest>,
) -> Result<StatusCode, ApiError> {
    let claims = extract_admin(&headers, &state, Permission::ManageDevices)?;
    let now = OffsetDateTime::now_utc();
    state
        .repo
        .set_device_status(id, req.status, &claims.username, now)
        .await
        .map_err(|_| {
            api_err(
                StatusCode::NOT_FOUND,
                ProtocolErrorCode::ValidationError,
                "device not found",
            )
        })?;

    if req.status == DeviceStatus::Revoked {
        if let Ok(seq) = state.repo.allocate_device_seq(id).await {
            let _ = state
                .dispatch_signed_command(id, SessionId::new(), CommandKind::RevokeDevice, seq, now)
                .await;
        }
        state.device_channels.write().await.remove(&id);
    }

    if let Ok(Some(dev)) = state.repo.get_device(id).await {
        state.notify_owners(OwnerWsEvent::DeviceUpdated(gz_shared::DeviceSummary {
            id: dev.id,
            name: dev.name,
            status: dev.status,
            online: state.device_channels.read().await.contains_key(&dev.id),
            hw_hash_prefix: dev.hw_hash.chars().take(12).collect(),
            last_ip: dev.last_ip,
            last_seen_at_utc: dev.last_seen_at,
            active_session: None,
        }));
    }
    Ok(StatusCode::OK)
}

#[derive(Deserialize)]
struct RenameDeviceRequest {
    name: String,
}

async fn rename_device_handler(
    headers: HeaderMap,
    Path(id): Path<DeviceId>,
    State(state): State<Arc<AppState>>,
    Json(req): Json<RenameDeviceRequest>,
) -> Result<StatusCode, ApiError> {
    let claims = extract_admin(&headers, &state, Permission::ManageDevices)?;
    state
        .repo
        .rename_device(
            id,
            req.name.trim(),
            &claims.username,
            OffsetDateTime::now_utc(),
        )
        .await
        .map_err(|_| {
            api_err(
                StatusCode::NOT_FOUND,
                ProtocolErrorCode::ValidationError,
                "device not found",
            )
        })?;
    Ok(StatusCode::OK)
}

#[derive(Deserialize)]
struct SendMessageRequest {
    text: String,
}

async fn send_device_message_handler(
    headers: HeaderMap,
    Path(id): Path<DeviceId>,
    State(state): State<Arc<AppState>>,
    Json(req): Json<SendMessageRequest>,
) -> Result<StatusCode, ApiError> {
    extract_admin(&headers, &state, Permission::ManageSessions)?;
    let now = OffsetDateTime::now_utc();
    let seq = state.repo.allocate_device_seq(id).await.map_err(|_| {
        api_err(
            StatusCode::NOT_FOUND,
            ProtocolErrorCode::ValidationError,
            "device not found",
        )
    })?;
    state
        .dispatch_signed_command(
            id,
            SessionId::new(),
            CommandKind::DisplayMessage { text: req.text },
            seq,
            now,
        )
        .await
        .map_err(|_| {
            api_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                ProtocolErrorCode::InternalError,
                "dispatch error",
            )
        })?;
    Ok(StatusCode::OK)
}

#[derive(Serialize)]
struct RecoveryCodeResponse {
    one_time_code: String,
}

async fn issue_recovery_code_handler(
    headers: HeaderMap,
    Path(id): Path<DeviceId>,
    State(state): State<Arc<AppState>>,
) -> Result<Json<RecoveryCodeResponse>, ApiError> {
    let claims = extract_admin(&headers, &state, Permission::ManageDevices)?;
    let (code, hash) = generate_recovery_code();
    let now = OffsetDateTime::now_utc();
    let detail = serde_json::json!({ "code_hash_prefix": &hash[..12] }).to_string();
    let _ = state
        .repo
        .append_audit(
            &claims.username,
            "device.issue_recovery_code",
            &id.to_string(),
            &detail,
            now,
        )
        .await;
    Ok(Json(RecoveryCodeResponse {
        one_time_code: code,
    }))
}

#[derive(Deserialize)]
struct QuoteRequest {
    minutes: Option<u32>,
    package_id: Option<PackageId>,
    override_discount_bps: Option<u16>,
}

async fn quote_session_handler(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
    Json(req): Json<QuoteRequest>,
) -> Result<Json<PriceQuote>, ApiError> {
    extract_admin(&headers, &state, Permission::ManageSessions)?;
    let settings = state.repo.get_zone_settings().await.map_err(|_| {
        api_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            ProtocolErrorCode::InternalError,
            "db error",
        )
    })?;

    if let Some(pkg_id) = req.package_id {
        let pkgs = state.repo.list_packages(true).await.unwrap_or_default();
        let pkg = pkgs.into_iter().find(|p| p.id == pkg_id).ok_or_else(|| {
            api_err(
                StatusCode::NOT_FOUND,
                ProtocolErrorCode::ValidationError,
                "package not found",
            )
        })?;
        return Ok(Json(PriceQuote {
            billed_minutes: pkg.minutes,
            base_minor: pkg.price_minor,
            discount_minor: 0,
            tax_minor: 0,
            total_minor: pkg.price_minor,
        }));
    }

    let mins = req.minutes.unwrap_or(60);
    let quote =
        calculate_price(mins, &settings.pricing, req.override_discount_bps).map_err(|e| {
            api_err(
                StatusCode::BAD_REQUEST,
                ProtocolErrorCode::ValidationError,
                e.to_string(),
            )
        })?;
    Ok(Json(quote))
}

#[derive(Deserialize)]
struct StartSessionRequest {
    device_id: DeviceId,
    minutes: Option<u32>,
    package_id: Option<PackageId>,
    payment_method: PaymentMethod,
    note: Option<String>,
}

async fn start_session_handler(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
    Json(req): Json<StartSessionRequest>,
) -> Result<Json<SessionSummary>, ApiError> {
    let claims = extract_admin(&headers, &state, Permission::ManageSessions)?;
    let now = OffsetDateTime::now_utc();
    let device = state
        .repo
        .get_device(req.device_id)
        .await
        .map_err(|_| {
            api_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                ProtocolErrorCode::InternalError,
                "db error",
            )
        })?
        .ok_or_else(|| {
            api_err(
                StatusCode::NOT_FOUND,
                ProtocolErrorCode::ValidationError,
                "device not found",
            )
        })?;

    {
        let live = state.live_sessions.read().await;
        if live.values().any(|s| s.device_id == req.device_id) {
            return Err(api_err(
                StatusCode::CONFLICT,
                ProtocolErrorCode::InvalidStateTransition,
                "device already has an open session",
            ));
        }
    }

    let settings = state.repo.get_zone_settings().await.map_err(|_| {
        api_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            ProtocolErrorCode::InternalError,
            "db error",
        )
    })?;

    let (minutes, total_minor) = if let Some(pkg_id) = req.package_id {
        let pkgs = state.repo.list_packages(true).await.unwrap_or_default();
        let pkg = pkgs.into_iter().find(|p| p.id == pkg_id).ok_or_else(|| {
            api_err(
                StatusCode::NOT_FOUND,
                ProtocolErrorCode::ValidationError,
                "package not found",
            )
        })?;
        (pkg.minutes, pkg.price_minor)
    } else {
        let m = req.minutes.unwrap_or(60);
        let q = calculate_price(m, &settings.pricing, None).map_err(|e| {
            api_err(
                StatusCode::BAD_REQUEST,
                ProtocolErrorCode::ValidationError,
                e.to_string(),
            )
        })?;
        (q.billed_minutes, q.total_minor)
    };

    let session_id = SessionId::new();
    let command_id = gz_shared::CommandId::new();
    let domain_sess = Session::start(
        session_id,
        req.device_id,
        device.status,
        claims.admin_id,
        command_id,
        now,
        minutes,
        total_minor,
        &claims.username,
    )
    .map_err(|e| {
        api_err(
            StatusCode::BAD_REQUEST,
            ProtocolErrorCode::InvalidStateTransition,
            e.to_string(),
        )
    })?;

    let seq = state
        .repo
        .allocate_device_seq(req.device_id)
        .await
        .map_err(|_| {
            api_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                ProtocolErrorCode::InternalError,
                "seq error",
            )
        })?;

    let payload = gz_shared::CommandPayload {
        command_id,
        device_id: req.device_id,
        session_id,
        kind: CommandKind::StartSession {
            authorized_until_utc: domain_sess.authorized_until_utc,
            warning_minutes: settings.pricing.warning_minutes.clone(),
            enforcement_mode: settings.enforcement_mode,
        },
        seq,
        issued_at_utc: now,
        valid_until_utc: now + Duration::seconds(120),
    };
    let signed = gz_authentication::sign_command(payload.clone(), &state.command_signing_key)
        .map_err(|_| {
            api_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                ProtocolErrorCode::InternalError,
                "sign error",
            )
        })?;

    let sess_rec = SessionRecord {
        id: session_id,
        device_id: req.device_id,
        admin_id: claims.admin_id,
        status: SessionStatus::Active,
        started_at: domain_sess.started_at_utc,
        authorized_until: domain_sess.authorized_until_utc,
        ended_at: None,
        total_minutes: domain_sess.total_minutes,
        total_paid_minor: domain_sess.total_paid_minor,
    };
    let pay_rec = PaymentRecord {
        id: PaymentId::new(),
        session_id,
        amount_minor: total_minor,
        method: req.payment_method,
        note: req.note.unwrap_or_default(),
        admin_id: claims.admin_id,
        created_at: now,
    };

    state
        .repo
        .start_session_tx(
            &sess_rec,
            &pay_rec,
            &payload,
            &signed.signature,
            &claims.username,
            now,
        )
        .await
        .map_err(|_| {
            api_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                ProtocolErrorCode::InternalError,
                "tx failed",
            )
        })?;

    state
        .live_sessions
        .write()
        .await
        .insert(session_id, domain_sess.clone());
    if let Some(tx) = state.device_channels.read().await.get(&req.device_id) {
        let _ = tx.try_send(gz_shared::ServerWsMessage::DeliverCommand(signed));
    }

    let summary = SessionSummary {
        id: session_id,
        device_id: req.device_id,
        admin_id: claims.admin_id,
        status: SessionStatus::Active,
        started_at_utc: domain_sess.started_at_utc,
        authorized_until_utc: domain_sess.authorized_until_utc,
        total_minutes: domain_sess.total_minutes,
        total_paid_minor: domain_sess.total_paid_minor,
    };
    state.notify_owners(OwnerWsEvent::SessionUpdated(summary.clone()));
    Ok(Json(summary))
}

#[derive(Deserialize)]
struct ExtendSessionRequest {
    minutes: Option<u32>,
    package_id: Option<PackageId>,
    payment_method: PaymentMethod,
    note: Option<String>,
}

async fn extend_session_handler(
    headers: HeaderMap,
    Path(session_id): Path<SessionId>,
    State(state): State<Arc<AppState>>,
    Json(req): Json<ExtendSessionRequest>,
) -> Result<Json<SessionSummary>, ApiError> {
    let claims = extract_admin(&headers, &state, Permission::ManageSessions)?;
    let now = OffsetDateTime::now_utc();
    let settings = state.repo.get_zone_settings().await.map_err(|_| {
        api_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            ProtocolErrorCode::InternalError,
            "db error",
        )
    })?;

    let (added_minutes, added_minor) = if let Some(pkg_id) = req.package_id {
        let pkgs = state.repo.list_packages(true).await.unwrap_or_default();
        let pkg = pkgs.into_iter().find(|p| p.id == pkg_id).ok_or_else(|| {
            api_err(
                StatusCode::NOT_FOUND,
                ProtocolErrorCode::ValidationError,
                "package not found",
            )
        })?;
        (pkg.minutes, pkg.price_minor)
    } else {
        let m = req.minutes.unwrap_or(30);
        let q = calculate_price(m, &settings.pricing, None).map_err(|e| {
            api_err(
                StatusCode::BAD_REQUEST,
                ProtocolErrorCode::ValidationError,
                e.to_string(),
            )
        })?;
        (q.billed_minutes, q.total_minor)
    };

    let command_id = gz_shared::CommandId::new();
    let updated_sess = {
        let mut live = state.live_sessions.write().await;
        let sess = live.get_mut(&session_id).ok_or_else(|| {
            api_err(
                StatusCode::NOT_FOUND,
                ProtocolErrorCode::ValidationError,
                "open session not found",
            )
        })?;
        sess.extend(
            command_id,
            now,
            added_minutes,
            added_minor,
            &claims.username,
        )
        .map_err(|e| {
            api_err(
                StatusCode::BAD_REQUEST,
                ProtocolErrorCode::InvalidStateTransition,
                e.to_string(),
            )
        })?;
        sess.clone()
    };

    let seq = state
        .repo
        .allocate_device_seq(updated_sess.device_id)
        .await
        .map_err(|_| {
            api_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                ProtocolErrorCode::InternalError,
                "seq error",
            )
        })?;

    let payload = gz_shared::CommandPayload {
        command_id,
        device_id: updated_sess.device_id,
        session_id,
        kind: CommandKind::ExtendSession {
            new_authorized_until_utc: updated_sess.authorized_until_utc,
        },
        seq,
        issued_at_utc: now,
        valid_until_utc: now + Duration::seconds(120),
    };
    let signed = gz_authentication::sign_command(payload.clone(), &state.command_signing_key)
        .map_err(|_| {
            api_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                ProtocolErrorCode::InternalError,
                "sign error",
            )
        })?;

    let pay_rec = PaymentRecord {
        id: PaymentId::new(),
        session_id,
        amount_minor: added_minor,
        method: req.payment_method,
        note: req.note.unwrap_or_default(),
        admin_id: claims.admin_id,
        created_at: now,
    };

    state
        .repo
        .extend_session_tx(
            session_id,
            updated_sess.authorized_until_utc,
            added_minutes,
            &pay_rec,
            &payload,
            &signed.signature,
            &claims.username,
            now,
        )
        .await
        .map_err(|_| {
            api_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                ProtocolErrorCode::InternalError,
                "extend tx failed",
            )
        })?;

    if let Some(tx) = state
        .device_channels
        .read()
        .await
        .get(&updated_sess.device_id)
    {
        let _ = tx.try_send(gz_shared::ServerWsMessage::DeliverCommand(signed));
    }

    let summary = SessionSummary {
        id: updated_sess.id,
        device_id: updated_sess.device_id,
        admin_id: updated_sess.admin_id,
        status: updated_sess.status,
        started_at_utc: updated_sess.started_at_utc,
        authorized_until_utc: updated_sess.authorized_until_utc,
        total_minutes: updated_sess.total_minutes,
        total_paid_minor: updated_sess.total_paid_minor,
    };
    state.notify_owners(OwnerWsEvent::SessionUpdated(summary.clone()));
    Ok(Json(summary))
}

#[derive(Deserialize)]
struct EndSessionRequest {
    reason: Option<String>,
}

async fn end_session_handler(
    headers: HeaderMap,
    Path(session_id): Path<SessionId>,
    State(state): State<Arc<AppState>>,
    Json(req): Json<EndSessionRequest>,
) -> Result<StatusCode, ApiError> {
    let claims = extract_admin(&headers, &state, Permission::ManageSessions)?;
    let now = OffsetDateTime::now_utc();
    let reason = req.reason.unwrap_or_else(|| "Ended by admin".to_owned());
    let command_id = gz_shared::CommandId::new();

    let ended_sess = {
        let mut live = state.live_sessions.write().await;
        let mut sess = live.remove(&session_id).ok_or_else(|| {
            api_err(
                StatusCode::NOT_FOUND,
                ProtocolErrorCode::ValidationError,
                "open session not found",
            )
        })?;
        if let Err(e) = sess.end(command_id, now, &claims.username, &reason) {
            live.insert(session_id, sess);
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                ProtocolErrorCode::InvalidStateTransition,
                e.to_string(),
            ));
        }
        sess
    };

    let detail = serde_json::json!({ "reason": reason }).to_string();
    state
        .repo
        .transition_session_status_tx(
            session_id,
            SessionStatus::Ended,
            Some(now),
            "ended",
            &detail,
            &claims.username,
            now,
        )
        .await
        .map_err(|_| {
            api_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                ProtocolErrorCode::InternalError,
                "db error",
            )
        })?;

    if let Ok(seq) = state.repo.allocate_device_seq(ended_sess.device_id).await {
        let _ = state
            .dispatch_signed_command(
                ended_sess.device_id,
                session_id,
                CommandKind::EndSession { reason },
                seq,
                now,
            )
            .await;
    }

    state.notify_owners(OwnerWsEvent::SessionUpdated(SessionSummary {
        id: ended_sess.id,
        device_id: ended_sess.device_id,
        admin_id: ended_sess.admin_id,
        status: SessionStatus::Ended,
        started_at_utc: ended_sess.started_at_utc,
        authorized_until_utc: ended_sess.authorized_until_utc,
        total_minutes: ended_sess.total_minutes,
        total_paid_minor: ended_sess.total_paid_minor,
    }));

    Ok(StatusCode::OK)
}

async fn unlock_all_handler(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
) -> Result<StatusCode, ApiError> {
    let claims = extract_admin(&headers, &state, Permission::OwnerOnlyAdmin)?;
    let now = OffsetDateTime::now_utc();
    let audit = state
        .repo
        .append_audit(
            &claims.username,
            "zone.unlock_all",
            "all_devices",
            "{}",
            now,
        )
        .await
        .map_err(|_| {
            api_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                ProtocolErrorCode::InternalError,
                "audit error",
            )
        })?;

    let devices = state.repo.list_devices().await.unwrap_or_default();
    for dev in devices {
        if let Ok(seq) = state.repo.allocate_device_seq(dev.id).await {
            let _ = state
                .dispatch_signed_command(
                    dev.id,
                    SessionId::new(),
                    CommandKind::UnlockEmergency {
                        recovery_audit_id: audit.id,
                    },
                    seq,
                    now,
                )
                .await;
        }
    }
    Ok(StatusCode::OK)
}

async fn list_packages_handler(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<PackageRecord>>, ApiError> {
    extract_admin(&headers, &state, Permission::ManageSessions)?;
    let pkgs = state.repo.list_packages(false).await.map_err(|_| {
        api_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            ProtocolErrorCode::InternalError,
            "db error",
        )
    })?;
    Ok(Json(pkgs))
}

async fn upsert_package_handler(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
    Json(pkg): Json<PackageRecord>,
) -> Result<StatusCode, ApiError> {
    let claims = extract_admin(&headers, &state, Permission::ManageSettings)?;
    state
        .repo
        .upsert_package(&pkg, &claims.username, OffsetDateTime::now_utc())
        .await
        .map_err(|_| {
            api_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                ProtocolErrorCode::InternalError,
                "db error",
            )
        })?;
    Ok(StatusCode::OK)
}

async fn get_settings_handler(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
) -> Result<Json<ZoneSettingsRecord>, ApiError> {
    extract_admin(&headers, &state, Permission::ManageSessions)?;
    let s = state.repo.get_zone_settings().await.map_err(|_| {
        api_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            ProtocolErrorCode::InternalError,
            "db error",
        )
    })?;
    Ok(Json(s))
}

async fn update_settings_handler(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
    Json(settings): Json<ZoneSettingsRecord>,
) -> Result<StatusCode, ApiError> {
    let claims = extract_admin(&headers, &state, Permission::ManageSettings)?;
    state
        .repo
        .update_zone_settings(&settings, &claims.username, OffsetDateTime::now_utc())
        .await
        .map_err(|_| {
            api_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                ProtocolErrorCode::InternalError,
                "db error",
            )
        })?;
    Ok(StatusCode::OK)
}

async fn list_admins_handler(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<gz_database::AdminRecord>>, ApiError> {
    extract_admin(&headers, &state, Permission::OwnerOnlyAdmin)?;
    let mut admins = state.repo.list_admins().await.map_err(|_| {
        api_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            ProtocolErrorCode::InternalError,
            "db error",
        )
    })?;
    for a in &mut admins {
        a.password_hash = "<redacted>".to_owned();
    }
    Ok(Json(admins))
}

#[derive(Deserialize)]
struct CreateAdminRequest {
    username: String,
    password: String,
    role: AdminRole,
}

async fn create_admin_handler(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateAdminRequest>,
) -> Result<StatusCode, ApiError> {
    let claims = extract_admin(&headers, &state, Permission::OwnerOnlyAdmin)?;
    let hash = hash_password(&req.password).map_err(|e| {
        api_err(
            StatusCode::BAD_REQUEST,
            ProtocolErrorCode::ValidationError,
            e.to_string(),
        )
    })?;
    state
        .repo
        .create_admin(
            req.username.trim(),
            &hash,
            req.role,
            &claims.username,
            OffsetDateTime::now_utc(),
        )
        .await
        .map_err(|_| {
            api_err(
                StatusCode::CONFLICT,
                ProtocolErrorCode::ValidationError,
                "username already exists",
            )
        })?;
    Ok(StatusCode::CREATED)
}

#[derive(Deserialize)]
struct RangeQuery {
    days: Option<i64>,
}

async fn revenue_report_handler(
    headers: HeaderMap,
    Query(q): Query<RangeQuery>,
    State(state): State<Arc<AppState>>,
) -> Result<Json<gz_database::RevenueReport>, ApiError> {
    extract_admin(&headers, &state, Permission::ViewReports)?;
    let to = OffsetDateTime::now_utc();
    let from = to - Duration::days(q.days.unwrap_or(7).clamp(1, 3650));
    let report = state
        .repo
        .query_revenue_summary(from, to)
        .await
        .map_err(|_| {
            api_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                ProtocolErrorCode::InternalError,
                "report error",
            )
        })?;
    Ok(Json(report))
}

async fn payments_csv_handler(
    headers: HeaderMap,
    Query(q): Query<RangeQuery>,
    State(state): State<Arc<AppState>>,
) -> Result<String, ApiError> {
    extract_admin(&headers, &state, Permission::ViewReports)?;
    let to = OffsetDateTime::now_utc();
    let from = to - Duration::days(q.days.unwrap_or(30).clamp(1, 3650));
    let rows = state
        .repo
        .query_payments_range(from, to)
        .await
        .map_err(|_| {
            api_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                ProtocolErrorCode::InternalError,
                "csv error",
            )
        })?;

    let mut csv =
        String::from("payment_id,session_id,amount_minor,method,note,admin_id,created_at\n");
    for p in rows {
        let safe_note = p.note.replace('"', "\"\"");
        csv.push_str(&format!(
            "{},{},{},{:?},\"{}\",{},{}\n",
            p.id, p.session_id, p.amount_minor, p.method, safe_note, p.admin_id, p.created_at
        ));
    }
    Ok(csv)
}

async fn audit_list_handler(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<gz_database::AuditLogRecord>>, ApiError> {
    extract_admin(&headers, &state, Permission::ViewReports)?;
    let logs = state.repo.query_audit_logs(200).await.map_err(|_| {
        api_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            ProtocolErrorCode::InternalError,
            "audit error",
        )
    })?;
    Ok(Json(logs))
}

#[derive(Serialize)]
struct AuditVerifyResponse {
    valid: bool,
    verified_rows: usize,
    error: Option<String>,
}

async fn audit_verify_handler(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
) -> Result<Json<AuditVerifyResponse>, ApiError> {
    extract_admin(&headers, &state, Permission::OwnerOnlyAdmin)?;
    match verify_audit_chain(state.repo.db().pool()).await {
        Ok(n) => Ok(Json(AuditVerifyResponse {
            valid: true,
            verified_rows: n,
            error: None,
        })),
        Err(e) => Ok(Json(AuditVerifyResponse {
            valid: false,
            verified_rows: 0,
            error: Some(e.to_string()),
        })),
    }
}

#[derive(Deserialize)]
struct BackupRequest {
    path: String,
    passphrase: String,
}

async fn backup_export_handler(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
    Json(req): Json<BackupRequest>,
) -> Result<StatusCode, ApiError> {
    extract_admin(&headers, &state, Permission::OwnerOnlyAdmin)?;
    export_encrypted_backup(
        state.repo.db().pool(),
        std::path::Path::new(&req.path),
        &req.passphrase,
    )
    .await
    .map_err(|e| {
        api_err(
            StatusCode::BAD_REQUEST,
            ProtocolErrorCode::ValidationError,
            e.to_string(),
        )
    })?;
    Ok(StatusCode::OK)
}

async fn backup_restore_handler(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
    Json(req): Json<BackupRequest>,
) -> Result<StatusCode, ApiError> {
    extract_admin(&headers, &state, Permission::OwnerOnlyAdmin)?;
    let dest = state.config.data_dir.join("gamingzone.db");
    restore_encrypted_backup(std::path::Path::new(&req.path), &dest, &req.passphrase)
        .await
        .map_err(|e| {
            api_err(
                StatusCode::BAD_REQUEST,
                ProtocolErrorCode::ValidationError,
                e.to_string(),
            )
        })?;
    Ok(StatusCode::OK)
}
