#![forbid(unsafe_code)]
//! GamingZone Manager Client Agent core engine (`client-agent`).
//!
//! Owns device identity, monotonic session countdown, command verification,
//! offline recovery, protected state persistence, and enforcement.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use ed25519_dalek::{SigningKey, VerifyingKey};
use futures_util::{SinkExt, StreamExt};
use gz_authentication::{
    hash_token, sign_challenge, verify_command, verify_password, verify_token_hash,
};
use gz_domain::CommandDecision;
use gz_local_storage::{
    save_protected_state, OfflineRecoveryEvent, PersistedClientState, PersistedSession, StateMacKey,
};
use gz_networking::{decode_ws_envelope, encode_ws_envelope, ReconnectBackoff};
use gz_pki::build_pinned_client_tls_config;
use gz_shared::{
    AgentToUiMessage, AuditLogId, ClientWsMessage, CommandAckStatus, CommandKind, EnforcementMode,
    ServerWsMessage, SessionStatus, SignedCommand, UiSessionState, UiToAgentMessage, APP_VERSION,
};
use gz_windows_integration::EnforcementProvider;
use time::{Duration, OffsetDateTime};
use tokio::sync::{broadcast, Mutex};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::Connector;

/// Monotonic clock anchor preventing system clock / timezone tampering from granting free time.
#[derive(Debug, Clone)]
pub struct MonotonicClockAnchor {
    anchor_server_utc: OffsetDateTime,
    anchor_instant: Instant,
    last_wall_utc: OffsetDateTime,
}

impl MonotonicClockAnchor {
    /// Initializes the anchor from the last verified server UTC time.
    #[must_use]
    pub fn new(server_utc: OffsetDateTime) -> Self {
        Self {
            anchor_server_utc: server_utc,
            anchor_instant: Instant::now(),
            last_wall_utc: OffsetDateTime::now_utc(),
        }
    }

    /// Re-anchors to a freshly verified server UTC timestamp.
    pub fn update_from_server(&mut self, server_utc: OffsetDateTime) {
        self.anchor_server_utc = server_utc;
        self.anchor_instant = Instant::now();
        self.last_wall_utc = OffsetDateTime::now_utc();
    }

    /// Computes current authoritative UTC time using `Instant::elapsed()`.
    #[must_use]
    pub fn now_utc(&self) -> OffsetDateTime {
        let elapsed = self.anchor_instant.elapsed();
        let secs = i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX);
        self.anchor_server_utc + Duration::seconds(secs)
    }

    /// Detects large wall-clock jumps (> 30s discrepancy against monotonic elapsed time).
    pub fn check_wall_clock_jump(&mut self) -> bool {
        let wall_now = OffsetDateTime::now_utc();
        let diff = (wall_now - self.now_utc()).whole_seconds().abs();
        self.last_wall_utc = wall_now;
        diff > 30
    }
}

/// Core client agent runtime managing state, enforcement, IPC broadcast, and WSS connection.
pub struct AgentEngine {
    state_path: PathBuf,
    mac_key: StateMacKey,
    device_signing_key: SigningKey,
    server_verifying_key: VerifyingKey,
    enforcement: Arc<dyn EnforcementProvider>,
    inner: Mutex<AgentInner>,
    ui_broadcast: broadcast::Sender<AgentToUiMessage>,
    started_at: Instant,
}

struct AgentInner {
    persisted: PersistedClientState,
    clock: MonotonicClockAnchor,
    triggered_warnings: BTreeSet<u16>,
    last_warning_banner: Option<String>,
    last_server_message: Option<String>,
    clock_jump_detected: bool,
}

impl AgentEngine {
    /// Creates a new [`AgentEngine`] from loaded [`PersistedClientState`].
    pub fn new(
        state_path: PathBuf,
        mac_key: StateMacKey,
        device_signing_key: SigningKey,
        persisted: PersistedClientState,
        enforcement: Arc<dyn EnforcementProvider>,
    ) -> anyhow::Result<Arc<Self>> {
        let vk_bytes = hex::decode(&persisted.server_verifying_key_hex)?;
        let vk_arr: [u8; 32] = vk_bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid server verifying key length"))?;
        let server_verifying_key = VerifyingKey::from_bytes(&vk_arr)?;

        let anchor_utc = persisted
            .active_session
            .as_ref()
            .map(|s| s.last_verified_server_utc)
            .unwrap_or_else(OffsetDateTime::now_utc);

        let (ui_broadcast, _) = broadcast::channel(64);
        let engine = Arc::new(Self {
            state_path,
            mac_key,
            device_signing_key,
            server_verifying_key,
            enforcement,
            inner: Mutex::new(AgentInner {
                persisted,
                clock: MonotonicClockAnchor::new(anchor_utc),
                triggered_warnings: BTreeSet::new(),
                last_warning_banner: None,
                last_server_message: None,
                clock_jump_detected: false,
            }),
            ui_broadcast,
            started_at: Instant::now(),
        });

        Ok(engine)
    }

    /// Subscribes to [`AgentToUiMessage`] updates for named-pipe forwarding.
    #[must_use]
    pub fn subscribe_ui(&self) -> broadcast::Receiver<AgentToUiMessage> {
        self.ui_broadcast.subscribe()
    }

    /// Evaluates the local monotonic countdown and enforces expiry if time elapsed offline.
    pub async fn tick_local(&self) -> AgentToUiMessage {
        let mut inner = self.inner.lock().await;
        if inner.clock.check_wall_clock_jump() {
            inner.clock_jump_detected = true;
            tracing::warn!("large wall-clock jump detected; ignoring local clock for countdown");
        }
        let now = inner.clock.now_utc();
        let mut changed = false;

        if inner.persisted.revoked {
            let _ = self.enforcement.apply_expired(EnforcementMode::LockSession);
            let msg = AgentToUiMessage::StateSync {
                ui_state: UiSessionState::Locked,
                remaining_secs: 0,
                warning_banner: None,
                server_message: Some("This PC has been revoked by the administrator.".to_owned()),
                timer_config: inner.persisted.timer_config.clone(),
            };
            let _ = self.ui_broadcast.send(msg.clone());
            return msg;
        }

        let (ui_state, remaining_secs) = if let Some(sess) = inner.persisted.active_session.as_ref()
        {
            let status = sess.status;
            let authorized_until_utc = sess.authorized_until_utc;
            let warning_minutes = sess.warning_minutes.clone();
            let enforcement_mode = sess.enforcement_mode;

            if status == SessionStatus::Expired {
                if let Some(sess) = inner.persisted.active_session.as_mut() {
                    sess.last_verified_server_utc = now;
                }
                let _ = self.enforcement.apply_expired(enforcement_mode);
                (UiSessionState::Expired, 0)
            } else {
                let rem = (authorized_until_utc - now).whole_seconds();
                if rem <= 0 {
                    if let Some(sess) = inner.persisted.active_session.as_mut() {
                        sess.last_verified_server_utc = now;
                        sess.status = SessionStatus::Expired;
                    }
                    changed = true;
                    let _ = self.enforcement.apply_expired(enforcement_mode);
                    (UiSessionState::Expired, 0)
                } else {
                    let rem_u64 = u64::try_from(rem).unwrap_or(0);
                    let mut warning_hit = false;
                    for w in warning_minutes {
                        if w > 0
                            && rem <= i64::from(w) * 60
                            && !inner.triggered_warnings.contains(&w)
                        {
                            inner.triggered_warnings.insert(w);
                            inner.last_warning_banner =
                                Some(format!("{w} minute(s) remaining in your session"));
                            warning_hit = true;
                            changed = true;
                        }
                    }
                    let session_status = if let Some(sess) = inner.persisted.active_session.as_mut()
                    {
                        sess.last_verified_server_utc = now;
                        if warning_hit {
                            sess.status = SessionStatus::Warning;
                        }
                        sess.status
                    } else {
                        SessionStatus::Available
                    };
                    let ui_s = if warning_hit || session_status == SessionStatus::Warning {
                        UiSessionState::Warning
                    } else {
                        UiSessionState::Active
                    };
                    (ui_s, rem_u64)
                }
            }
        } else {
            (UiSessionState::Available, 0)
        };

        if changed {
            let _ = save_protected_state(&self.state_path, &inner.persisted, &self.mac_key);
        }

        let msg = AgentToUiMessage::StateSync {
            ui_state,
            remaining_secs,
            warning_banner: inner.last_warning_banner.clone(),
            server_message: inner.last_server_message.clone(),
            timer_config: inner.persisted.timer_config.clone(),
        };
        let _ = self.ui_broadcast.send(msg.clone());
        msg
    }

    /// Validates and applies a [`SignedCommand`] from `lan-server`, returning the [`CommandAckStatus`].
    pub async fn handle_signed_command(&self, cmd: SignedCommand) -> CommandAckStatus {
        if verify_command(&cmd, &self.server_verifying_key).is_err() {
            tracing::warn!(cmd_id = %cmd.payload.command_id, "rejected command: invalid signature");
            return CommandAckStatus::Rejected;
        }

        let mut inner = self.inner.lock().await;
        let now = inner.clock.now_utc();
        let decision = match inner
            .persisted
            .command_guard
            .validate_and_record(&cmd.payload, now)
        {
            Ok(d) => d,
            Err(err) => {
                tracing::warn!(cmd_id = %cmd.payload.command_id, error = %err, "rejected command");
                return CommandAckStatus::Rejected;
            }
        };

        if decision == CommandDecision::AlreadyApplied {
            return CommandAckStatus::AlreadyApplied;
        }

        match cmd.payload.kind {
            CommandKind::StartSession {
                authorized_until_utc,
                warning_minutes,
                enforcement_mode,
            } => {
                inner.triggered_warnings.clear();
                inner.last_warning_banner = None;
                inner.persisted.active_session = Some(PersistedSession {
                    session_id: cmd.payload.session_id,
                    status: SessionStatus::Active,
                    authorized_until_utc,
                    last_verified_server_utc: now,
                    warning_minutes,
                    enforcement_mode,
                });
                let _ = self.enforcement.apply_active();
            }
            CommandKind::ExtendSession {
                new_authorized_until_utc,
            } => {
                if let Some(sess) = inner.persisted.active_session.as_mut() {
                    sess.authorized_until_utc = new_authorized_until_utc;
                    sess.status = SessionStatus::Active;
                    sess.last_verified_server_utc = now;
                }
                inner.triggered_warnings.clear();
                inner.last_warning_banner = None;
                let _ = self.enforcement.apply_active();
            }
            CommandKind::EndSession { .. } => {
                inner.persisted.active_session = None;
                inner.triggered_warnings.clear();
                inner.last_warning_banner = None;
                let _ = self.enforcement.apply_active();
            }
            CommandKind::WarnThreshold { remaining_minutes } => {
                inner.last_warning_banner =
                    Some(format!("{remaining_minutes} minute(s) remaining"));
                if let Some(sess) = inner.persisted.active_session.as_mut() {
                    sess.status = SessionStatus::Warning;
                }
            }
            CommandKind::DisplayMessage { text } => {
                inner.last_server_message = Some(text);
            }
            CommandKind::UnlockEmergency { .. } => {
                inner.persisted.active_session = None;
                inner.persisted.revoked = false;
                let _ = self.enforcement.unlock_emergency();
            }
            CommandKind::RevokeDevice => {
                inner.persisted.revoked = true;
                inner.persisted.active_session = None;
                let _ = self.enforcement.apply_expired(EnforcementMode::LockSession);
            }
        }

        let _ = save_protected_state(&self.state_path, &inner.persisted, &self.mac_key);
        CommandAckStatus::Applied
    }

    /// Handles an offline emergency recovery attempt from `client-ui`.
    pub async fn handle_ui_message(&self, msg: UiToAgentMessage) -> Option<AgentToUiMessage> {
        match msg {
            UiToAgentMessage::Hello { ui_pid, ui_version } => {
                tracing::info!(ui_pid, %ui_version, "client-ui connected over named pipe");
                Some(self.tick_local().await)
            }
            UiToAgentMessage::SubmitRecoveryCredential { mode, secret } => {
                let mut inner = self.inner.lock().await;
                let now = OffsetDateTime::now_utc();
                let accepted = match mode.as_str() {
                    "password" => verify_password(&secret, &inner.persisted.owner_recovery_hash)
                        .unwrap_or(false),
                    "one_time_code" => {
                        let normalized = secret.trim().replace('-', "").to_uppercase();
                        let h = hash_token(&normalized);
                        if let Some(pos) = inner
                            .persisted
                            .recovery_code_hashes
                            .iter()
                            .position(|x| verify_token_hash(&normalized, x) || *x == h)
                        {
                            inner.persisted.recovery_code_hashes.remove(pos);
                            true
                        } else {
                            false
                        }
                    }
                    _ => false,
                };

                if accepted {
                    inner.persisted.active_session = None;
                    inner.persisted.revoked = false;
                    inner
                        .persisted
                        .pending_recovery_events
                        .push(OfflineRecoveryEvent {
                            event_id: AuditLogId::new(),
                            kind: mode,
                            occurred_at_utc: now,
                            detail: "Owner offline emergency recovery".to_owned(),
                        });
                    let _ = self.enforcement.unlock_emergency();
                    let _ = save_protected_state(&self.state_path, &inner.persisted, &self.mac_key);
                    Some(AgentToUiMessage::RecoveryResult {
                        accepted: true,
                        message: "Device unlocked by owner recovery.".to_owned(),
                    })
                } else {
                    Some(AgentToUiMessage::RecoveryResult {
                        accepted: false,
                        message: "Invalid recovery credential or code.".to_owned(),
                    })
                }
            }
        }
    }

    /// Runs the persistent WSS client loop with exponential backoff + jitter.
    pub async fn run_wss_loop(self: Arc<Self>) {
        let mut backoff = ReconnectBackoff::new(500, 30_000);
        loop {
            if let Err(err) = self.connect_and_serve_wss(&mut backoff).await {
                tracing::warn!(error = %err, "WSS connection closed; scheduling reconnect");
            }
            let delay = backoff.next_delay();
            tokio::time::sleep(delay).await;
        }
    }

    async fn connect_and_serve_wss(&self, backoff: &mut ReconnectBackoff) -> anyhow::Result<()> {
        let (device_id, server_addr, ca_pem, ca_fp) = {
            let inner = self.inner.lock().await;
            (
                inner.persisted.device_id,
                inner.persisted.server_addr.clone(),
                inner.persisted.ca_cert_pem.clone(),
                inner.persisted.ca_fingerprint_hex.clone(),
            )
        };

        let tls_cfg = build_pinned_client_tls_config(&ca_pem, &ca_fp)?;
        let url = format!("wss://{server_addr}/ws/device");
        let (ws_stream, _) = tokio_tungstenite::connect_async_tls_with_config(
            &url,
            None,
            false,
            Some(Connector::Rustls(tls_cfg)),
        )
        .await?;

        let (mut sink, mut stream) = ws_stream.split();

        // Challenge-response auth
        let req_txt = encode_ws_envelope(
            ClientWsMessage::AuthChallengeRequest { device_id },
            OffsetDateTime::now_utc(),
        )?;
        sink.send(WsMessage::Text(req_txt.into())).await?;

        let Some(Ok(WsMessage::Text(chal_txt))) = stream.next().await else {
            anyhow::bail!("server closed before challenge");
        };
        let chal_env = decode_ws_envelope::<ServerWsMessage>(&chal_txt)?;
        let ServerWsMessage::AuthChallenge { challenge_nonce } = chal_env.payload else {
            anyhow::bail!("expected AuthChallenge");
        };

        let sig = sign_challenge(&challenge_nonce, &self.device_signing_key);
        let resp_txt = encode_ws_envelope(
            ClientWsMessage::AuthChallengeResponse {
                device_id,
                challenge_nonce,
                signature: sig,
            },
            OffsetDateTime::now_utc(),
        )?;
        sink.send(WsMessage::Text(resp_txt.into())).await?;

        let Some(Ok(WsMessage::Text(res_txt))) = stream.next().await else {
            anyhow::bail!("server closed before auth result");
        };
        let res_env = decode_ws_envelope::<ServerWsMessage>(&res_txt)?;
        let ServerWsMessage::AuthResult {
            accepted,
            server_time_utc,
            reason,
        } = res_env.payload
        else {
            anyhow::bail!("expected AuthResult");
        };

        if !accepted {
            anyhow::bail!("authentication rejected: {:?}", reason);
        }

        backoff.reset();
        {
            let mut inner = self.inner.lock().await;
            inner.clock.update_from_server(server_time_utc);
            // Sync any queued offline recovery events
            let pending = std::mem::take(&mut inner.persisted.pending_recovery_events);
            drop(inner);
            for ev in pending {
                let txt = encode_ws_envelope(
                    ClientWsMessage::RecoveryEventSync {
                        event_id: ev.event_id,
                        kind: ev.kind,
                        occurred_at_utc: ev.occurred_at_utc,
                        detail: ev.detail,
                    },
                    OffsetDateTime::now_utc(),
                )?;
                sink.send(WsMessage::Text(txt.into())).await?;
            }
        }

        let mut hb_interval = tokio::time::interval(std::time::Duration::from_secs(10));
        loop {
            tokio::select! {
                _ = hb_interval.tick() => {
                    let (state_hash, jump) = {
                        let mut inner = self.inner.lock().await;
                        let h = blake3::hash(format!("{:?}", inner.persisted.active_session).as_bytes()).to_hex().to_string();
                        let j = std::mem::take(&mut inner.clock_jump_detected);
                        (h, j)
                    };
                    let hb = ClientWsMessage::Heartbeat {
                        device_id,
                        agent_version: APP_VERSION.to_owned(),
                        session_state_hash: state_hash,
                        uptime_secs: self.started_at.elapsed().as_secs(),
                        clock_jump_detected: jump,
                    };
                    let txt = encode_ws_envelope(hb, OffsetDateTime::now_utc())?;
                    sink.send(WsMessage::Text(txt.into())).await?;
                }
                msg_opt = stream.next() => {
                    match msg_opt {
                        Some(Ok(WsMessage::Text(txt))) => {
                            if let Ok(env) = decode_ws_envelope::<ServerWsMessage>(&txt) {
                                match env.payload {
                                    ServerWsMessage::DeliverCommand(cmd) => {
                                        let cmd_id = cmd.payload.command_id;
                                        let seq = cmd.payload.seq;
                                        let status = self.handle_signed_command(cmd).await;
                                        let ack = ClientWsMessage::CommandAck {
                                            command_id: cmd_id,
                                            device_id,
                                            seq,
                                            status,
                                            applied_at_utc: OffsetDateTime::now_utc(),
                                        };
                                        let ack_txt = encode_ws_envelope(ack, OffsetDateTime::now_utc())?;
                                        sink.send(WsMessage::Text(ack_txt.into())).await?;
                                        let _ = self.tick_local().await;
                                    }
                                    ServerWsMessage::HeartbeatAck { server_time_utc } => {
                                        let mut inner = self.inner.lock().await;
                                        inner.clock.update_from_server(server_time_utc);
                                    }
                                    ServerWsMessage::PolicyUpdate { enforcement_mode, warning_minutes, .. } => {
                                        let mut inner = self.inner.lock().await;
                                        if let Some(s) = inner.persisted.active_session.as_mut() {
                                            s.enforcement_mode = enforcement_mode;
                                            s.warning_minutes = warning_minutes;
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                        Some(Ok(WsMessage::Close(_))) | None => break,
                        _ => {}
                    }
                }
            }
        }
        Ok(())
    }
}
