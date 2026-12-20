//! Shared server state, connected WebSocket hubs, and snapshot builder.

use std::collections::HashMap;
use std::sync::Arc;

use ed25519_dalek::SigningKey;
use gz_authentication::LoginRateLimiter;
use gz_database::{SqliteZoneRepository, ZoneRepository};
use gz_domain::Session;
use gz_pki::ZoneCaBundle;
use gz_shared::{
    CommandId, CommandKind, CommandPayload, DeviceId, DeviceStatus, DeviceSummary, OwnerWsEvent,
    PendingDeviceSummary, ServerWsMessage, SessionId, SessionSummary, ZoneSnapshot,
};
use time::{Duration, OffsetDateTime};
use tokio::sync::{broadcast, mpsc, Mutex, RwLock};

use crate::config::ServerConfig;

/// Central shared state for `lan-server`.
pub struct AppState {
    /// Server configuration.
    pub config: ServerConfig,
    /// SQLite repository.
    pub repo: SqliteZoneRepository,
    /// Ed25519 key for signing authoritative [`gz_shared::SignedCommand`]s.
    pub command_signing_key: SigningKey,
    /// Ed25519 key for signing short-lived admin session tokens.
    pub admin_token_key: SigningKey,
    /// Zone CA bundle (for fingerprint & client installer generation).
    pub ca_bundle: ZoneCaBundle,
    /// Login brute-force rate limiter.
    pub login_limiter: Mutex<LoginRateLimiter>,
    /// Active WebSocket channels to connected `client-agent` devices.
    pub device_channels: RwLock<HashMap<DeviceId, mpsc::Sender<ServerWsMessage>>>,
    /// Broadcast channel for live `owner-app` dashboard updates.
    pub owner_events: broadcast::Sender<OwnerWsEvent>,
    /// In-memory active/expired domain sessions keyed by `SessionId` for fast scheduler ticks.
    pub live_sessions: RwLock<HashMap<SessionId, Session>>,
}

impl AppState {
    /// Creates a new [`AppState`] and loads any open sessions from SQLite.
    pub async fn new(
        config: ServerConfig,
        repo: SqliteZoneRepository,
        command_signing_key: SigningKey,
        admin_token_key: SigningKey,
        ca_bundle: ZoneCaBundle,
    ) -> anyhow::Result<Arc<Self>> {
        let (owner_events, _) = broadcast::channel(256);
        let open = repo.list_open_sessions().await?;
        let mut live = HashMap::new();
        for rec in open {
            live.insert(
                rec.id,
                Session {
                    id: rec.id,
                    device_id: rec.device_id,
                    admin_id: rec.admin_id,
                    status: rec.status,
                    started_at_utc: rec.started_at,
                    authorized_until_utc: rec.authorized_until,
                    ended_at_utc: rec.ended_at,
                    total_minutes: rec.total_minutes,
                    total_paid_minor: rec.total_paid_minor,
                    applied_command_ids: std::collections::BTreeSet::new(),
                    triggered_warnings: std::collections::BTreeSet::new(),
                    events: Vec::new(),
                },
            );
        }

        Ok(Arc::new(Self {
            config,
            repo,
            command_signing_key,
            admin_token_key,
            ca_bundle,
            login_limiter: Mutex::new(LoginRateLimiter::new()),
            device_channels: RwLock::new(HashMap::new()),
            owner_events,
            live_sessions: RwLock::new(live),
        }))
    }

    /// Builds a fresh [`ZoneSnapshot`] for the owner dashboard.
    pub async fn build_snapshot(&self) -> anyhow::Result<ZoneSnapshot> {
        let now = OffsetDateTime::now_utc();
        let settings = self.repo.get_zone_settings().await?;
        let devices = self.repo.list_devices().await?;
        let online_map = self.device_channels.read().await;
        let live = self.live_sessions.read().await;

        let mut active_by_device: HashMap<DeviceId, SessionSummary> = HashMap::new();
        for sess in live.values() {
            active_by_device.insert(
                sess.device_id,
                SessionSummary {
                    id: sess.id,
                    device_id: sess.device_id,
                    admin_id: sess.admin_id,
                    status: sess.status,
                    started_at_utc: sess.started_at_utc,
                    authorized_until_utc: sess.authorized_until_utc,
                    total_minutes: sess.total_minutes,
                    total_paid_minor: sess.total_paid_minor,
                },
            );
        }

        let mut reg_devices = Vec::new();
        let mut pending_devices = Vec::new();
        for d in devices {
            let prefix: String = d.hw_hash.chars().take(12).collect();
            if d.status == DeviceStatus::PendingApproval {
                pending_devices.push(PendingDeviceSummary {
                    id: d.id,
                    name: d.name,
                    hw_hash_prefix: prefix,
                    last_ip: d.last_ip,
                    created_at_utc: d.created_at,
                });
            } else {
                reg_devices.push(DeviceSummary {
                    id: d.id,
                    name: d.name,
                    status: d.status,
                    online: online_map.contains_key(&d.id),
                    hw_hash_prefix: prefix,
                    last_ip: d.last_ip,
                    last_seen_at_utc: d.last_seen_at,
                    active_session: active_by_device.get(&d.id).cloned(),
                });
            }
        }

        let day_start = now.replace_time(time::Time::MIDNIGHT);
        let rev = self.repo.query_revenue_summary(day_start, now).await?;

        Ok(ZoneSnapshot {
            zone_name: settings.zone_name,
            currency: settings.pricing.currency,
            server_time_utc: now,
            devices: reg_devices,
            pending_devices,
            today_revenue_minor: rev.total_revenue_minor,
            today_session_count: rev.session_count,
        })
    }

    /// Signs and pushes a [`CommandKind`] to a connected device if online.
    pub async fn dispatch_signed_command(
        &self,
        device_id: DeviceId,
        session_id: SessionId,
        kind: CommandKind,
        seq: u64,
        now: OffsetDateTime,
    ) -> anyhow::Result<gz_shared::SignedCommand> {
        let payload = CommandPayload {
            command_id: CommandId::new(),
            device_id,
            session_id,
            kind,
            seq,
            issued_at_utc: now,
            valid_until_utc: now + Duration::seconds(120),
        };
        let signed = gz_authentication::sign_command(payload, &self.command_signing_key)?;
        if let Some(tx) = self.device_channels.read().await.get(&device_id) {
            let _ = tx.try_send(ServerWsMessage::DeliverCommand(signed.clone()));
        }
        Ok(signed)
    }

    /// Broadcasts an [`OwnerWsEvent`] to all connected owner dashboards.
    pub fn notify_owners(&self, event: OwnerWsEvent) {
        let _ = self.owner_events.send(event);
    }
}
