# GamingZone Manager — Wire & IPC Protocol

## 1. Versioning & Framing

Every network message and IPC message is wrapped in a versioned envelope:

- **Protocol Version:** `PROTOCOL_VERSION: u16 = 1`
- **Minimum Supported Version:** `MIN_PROTOCOL_VERSION: u16 = 1`
- **Serialization:**
  - LAN HTTP REST & WSS: JSON (`serde_json`) inside `ProtocolEnvelope<T>`.
  - Local protected state (`local-storage`): `postcard` binary with HMAC integrity tag.
  - Named-pipe IPC (`client-agent` <-> `client-ui`): length-prefixed (`u32` little-endian, max 256 KiB) JSON frames.

### 1.1 `ProtocolEnvelope<T>`

```json
{
  "version": 1,
  "message_id": "01940000-0000-7000-8000-000000000001",
  "sent_at_utc": "2026-12-20T14:00:00Z",
  "payload": { ... }
}
```

- `version`: `u16` — receiver rejects messages outside `[MIN_PROTOCOL_VERSION, PROTOCOL_VERSION]` with `ProtocolError::UnsupportedVersion`.
- `message_id`: `Uuid` (v7) — unique per transmission for tracing and deduplication.
- `sent_at_utc`: RFC 3339 UTC timestamp (`time::OffsetDateTime`).
- `payload`: strongly typed enum or struct.

## 2. Size & Rate Limits

- **Max REST request body:** 1 MiB (except encrypted backup restore upload, bounded separately).
- **Max WSS frame:** 256 KiB.
- **Max Named Pipe frame:** 256 KiB.
- **Heartbeat interval:** 10 seconds default (configurable: 5s–60s).
- **Command validity window:** configurable, default 120 seconds (`valid_until - issued_at`), checked against server-anchored time.

## 3. Identifiers

All primary entities use UUID v7 (`uuid::Uuid::now_v7()`):
- `DeviceId`
- `SessionId`
- `AdminId`
- `CommandId`
- `PaymentId`
- `PackageId`
- `PairingTokenId`
- `AuditLogId`

## 4. Authoritative Server Commands (`SignedCommand`)

Commands sent from `lan-server` to `client-agent` over WSS are wrapped in a `SignedCommand`:

```rust
pub struct CommandPayload {
    pub command_id: CommandId,
    pub device_id: DeviceId,
    pub session_id: SessionId,
    pub kind: CommandKind,
    pub seq: u64,               // Monotonic per device
    pub issued_at_utc: OffsetDateTime,
    pub valid_until_utc: OffsetDateTime,
}

pub struct SignedCommand {
    pub payload: CommandPayload,
    pub signature: Vec<u8>,     // 64-byte Ed25519 signature over canonical postcard/JSON bytes
}
```

### `CommandKind`
- `StartSession { authorized_until_utc, warning_minutes, enforcement_mode }`
- `ExtendSession { new_authorized_until_utc }`
- `EndSession { reason }`
- `WarnThreshold { remaining_minutes }`
- `DisplayMessage { text }`
- `UnlockEmergency { recovery_audit_id }`
- `RevokeDevice`

### Client Validation Rules (All Required)
1. Signature verifies against the pinned server Ed25519 public key.
2. `payload.device_id` matches this device's ID.
3. If `command_id` was already applied, return `CommandAck { status: AlreadyApplied }` without mutating state (idempotent).
4. `payload.seq > last_applied_seq` for this device (reject lower or reused `seq`).
5. `now <= payload.valid_until_utc` (using server-anchored monotonic clock).
6. For `ExtendSession` / `EndSession` / `WarnThreshold`, `payload.session_id` matches the active or recently expired session.

## 5. WebSocket Message Types

### 5.1 Client -> Server (`ClientWsMessage`)
- `AuthChallengeRequest { device_id }`
- `AuthChallengeResponse { device_id, challenge_nonce, signature }`
- `Heartbeat { device_id, agent_version, session_state_hash, uptime_secs, clock_jump_detected }`
- `CommandAck { command_id, device_id, seq, status, applied_at_utc }`
- `RecoveryEventSync { event_id, kind, occurred_at_utc, detail }`

### 5.2 Server -> Client (`ServerWsMessage`)
- `AuthChallenge { challenge_nonce }`
- `AuthResult { accepted: bool, server_time_utc, reason }`
- `DeliverCommand(SignedCommand)`
- `PolicyUpdate { enforcement_mode, warning_minutes, heartbeat_interval_secs }`
- `HeartbeatAck { server_time_utc }`

### 5.3 Owner App WSS (`OwnerWsEvent`)
- `Snapshot(ZoneSnapshot)`
- `DeviceUpdated(DeviceSummary)`
- `SessionUpdated(SessionSummary)`
- `PairingRequested(PendingDeviceSummary)`
- `AuditAppended(AuditEntrySummary)`

## 6. Named-Pipe IPC (`client-agent` <-> `client-ui`)

- Pipe name: `\\.\pipe\GamingZoneClientIpc`
- ACL: `LocalSystem` (Full Control), `Administrators` (Full Control), interactive session user / `Authenticated Users` (Read/Write for pipe messages only; no admin rights).
- **Agent -> UI (`AgentToUiMessage`):**
  - `StateSync { ui_state, remaining_secs, warning_banner, server_message, timer_config }`
  - `ShutdownUi`
- **UI -> Agent (`UiToAgentMessage`):**
  - `Hello { ui_pid, ui_version }`
  - `SubmitRecoveryCredential { username_or_mode, secret }` (validated offline by `client-agent` using Argon2id or one-time recovery code; zero secrets stored in UI)

## 7. Standard Error Codes (`ProtocolErrorCode`)

| Code | Meaning |
| --- | --- |
| `UNSUPPORTED_VERSION` | Envelope protocol version not supported |
| `INVALID_SIGNATURE` | Ed25519 signature verification failed |
| `UNAUTHORIZED` | Missing, expired, or invalid auth token/device key |
| `FORBIDDEN` | Admin role lacks permission for action |
| `INVALID_STATE_TRANSITION` | Domain state machine rejected transition |
| `STALE_SEQUENCE` | Command `seq` is not strictly greater than last seen |
| `EXPIRED_COMMAND` | Command `valid_until_utc` has elapsed |
| `DEVICE_REVOKED` | Device has been revoked by an owner |
| `RATE_LIMITED` | Too many requests from peer |
| `VALIDATION_ERROR` | Input failed bounds or format checks |
| `INTERNAL_ERROR` | Unexpected server error (details never leaked) |
