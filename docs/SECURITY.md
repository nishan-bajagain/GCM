# GamingZone Manager — Security Model

## 1. Administrative Authentication & Authorization
- **Password Hashing:** Argon2id (`m = 19 MiB, t = 2, p = 1`) with per-user CSPRNG salt (`crates/authentication/src/password.rs`).
- **Brute-Force Protection:** `LoginRateLimiter` applies exponential backoff after 3 consecutive failures (5s, 10s, 20s, ... up to 320s).
- **Roles (Server-Enforced):**
  - `Owner`: full control (admins, settings, backups, audit verification, devices, sessions, reports).
  - `Manager`: sessions, reports, devices, pairing tokens.
  - `Cashier`: start, extend, and end sessions only.
- **Admin Tokens:** Short-lived Ed25519-signed `AdminSessionClaims` tokens validated on every REST and `/ws/owner` request.
- **First-Run Setup:** No default password exists anywhere in source or installers. The first `Owner` is created on initial launch.

## 2. Device Identity & Pairing
- Each client generates a unique Ed25519 keypair at install; the private key is sealed with Windows DPAPI (`CRYPTPROTECT_LOCAL_MACHINE`) and stored in a directory restricted to `SYSTEM` and `Administrators`.
- **Single-Use Pairing Tokens:** 32-byte CSPRNG tokens stored as BLAKE3 hashes with a 15-minute default TTL.
- **Challenge-Response WSS Auth:** On WebSocket connect, `lan-server` issues a 32-byte random nonce and verifies the device's Ed25519 signature.
- **Instant Revocation:** Revoking a device closes its active WebSocket channel, dispatches `RevokeDevice`, and rejects future authentication.

## 3. Transport & Command Integrity
- **LAN TLS:** `rustls` (TLS 1.2/1.3) with a locally generated Zone CA (`rcgen`). Clients pin the Zone CA BLAKE3 fingerprint.
- **Signed Commands:** Every `CommandPayload` is canonically serialized with `postcard` and signed with the server's Ed25519 command-signing key (separate from the TLS key).
- **Replay & Tamper Resistance:** Clients verify Ed25519 signature, `device_id`, `session_id`, `valid_until_utc`, strictly increasing `seq`, and deduplicate `command_id`s.

## 4. Audit Chain & Encrypted Backups
- `audit_logs` stores `prev_hash` and `row_hash` (BLAKE3 over all row fields + `prev_hash`), enabling deterministic tamper detection via `verify_audit_chain`.
- Backups use `VACUUM INTO` followed by `XChaCha20-Poly1305` authenticated encryption with an Argon2id passphrase-derived key.
