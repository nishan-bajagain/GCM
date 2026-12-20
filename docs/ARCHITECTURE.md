# GamingZone Manager — Architecture

## 1. Overview

GamingZone Manager is a 100% pure-Rust, completely local, offline-capable management system for Windows 10 (21H2+) and Windows 11 gaming cafes.

- **Zero cloud, zero telemetry, zero external accounts.**
- **Server-authoritative:** Only `lan-server` computes pricing, grants/extends time, and signs session commands. Clients never trust local clocks or UI state.
- **Non-intrusive to games:** No DLL injection, no API hooking, no process scanning, no screen capture, no input logging, no focus stealing during active sessions, and no process killing as a normal expiry mechanism.
- **Recoverable:** Owner emergency recovery works offline via local recovery credentials, one-time recovery codes, Safe Mode, and an owner-app "unlock all" action.

## 2. Workspace Topology

```text
GCM/ (workspace root)
├── Cargo.toml                      # workspace, resolver = "2", shared lints
├── rust-toolchain.toml             # pinned stable toolchain (1.100.1)
├── .cargo/config.toml              # offline vendored build configuration
├── apps/
│   ├── owner-app/                  # egui dashboard (reactive repaint, Windows/desktop)
│   ├── client-ui/                  # egui timer widget & expiry overlay (user session)
│   ├── owner-installer/            # Owner-Setup.exe (egui wizard + installer-core)
│   └── client-installer-template/  # Base template personalized by owner-app
├── services/
│   ├── lan-server/                 # Axum REST + WSS + scheduler (Windows service)
│   └── client-agent/               # Windows service on each gaming PC (LocalSystem)
├── crates/
│   ├── shared/                     # DTOs, protocol envelopes, IDs, errors, version consts
│   ├── domain/                     # Pure session state machine, pricing, validation (no I/O)
│   ├── database/                   # SQLx SQLite (WAL) repositories, migrations, backup
│   ├── networking/                 # Protocol framing, WS client/server helpers, backoff
│   ├── authentication/             # Admin auth (Argon2id), device identity, Ed25519, pairing
│   ├── pki/                        # Local CA, cert issuance, fingerprint pinning
│   ├── windows-integration/        # Service, WTS sessions, lock, ACLs, DPAPI, firewall, IPC
│   ├── local-storage/              # Protected client state (DPAPI + HMAC integrity)
│   ├── installer-core/             # Install/repair/uninstall engine, payload packing
│   ├── ui-kit/                     # Shared egui theme, widgets, fonts
│   └── logging/                    # Tracing setup, rotating local logs, redaction
├── migrations/                     # SQLite migrations (0001 onward)
├── docs/                           # Architecture, protocol, decisions, security, operations
├── scripts/                        # Dev & CI PowerShell helpers (never shipped)
└── tests/                          # unit, integration, security, network-recovery, performance
```

## 3. Runtime Components & Trust Boundaries

### 3.1 Owner PC
1. **`lan-server` (Windows Service, LocalSystem or dedicated service account)**
   - Binds **only** to the owner-selected LAN interface + `127.0.0.1` (for local `owner-app`), never `0.0.0.0` by default.
   - Hosts Axum HTTPS REST API and WSS (WebSocket over TLS) hub using `rustls` with a locally generated CA and server certificate.
   - Owns the SQLite database (WAL mode, `foreign_keys = ON`, single writer pool) and hash-chained `audit_logs`.
   - Runs a deterministic scheduler for warning thresholds and session expiry transitions.
   - Signs every authoritative device command with an Ed25519 server signing key (separate from the TLS key).
   - Optional signed, rate-limited UDP broadcast responder (read-only: returns server name and port only) for LAN fallback discovery.

2. **`owner-app` (Interactive Desktop Application, `eframe`/`egui` glow)**
   - Connects to `lan-server` over `https://127.0.0.1:<port>` using short-lived signed admin session tokens and subscribes to live state over WSS.
   - Opens even when `lan-server` is stopped, displaying a clear "Server Stopped" status with Start/Repair controls.
   - Renders reactively (on state updates or 1 Hz timer tick) with zero continuous animation.

### 3.2 Gaming PC (Customer Seat)
1. **`client-agent` (Windows Service, LocalSystem)**
   - Holds the device Ed25519 private key (DPAPI machine-scope + SYSTEM/Administrators-only ACL) and pinned Zone CA fingerprint + server signing public key.
   - Persists last verified session state in `local-storage` (DPAPI + HMAC-SHA256/BLAKE3 integrity, atomic temp-file-then-rename).
   - Tracks elapsed time using `std::time::Instant` (monotonic) anchored to server-signed UTC timestamps (`time` crate). Wall-clock jumps are detected, logged, and never grant free time.
   - Connects to `lan-server` over WSS with exponential backoff + jitter.
   - Enforces session expiry via `EnforcementProvider` (`OverlayOnly`, `LockSession`, `DisconnectSession`) and manages reversible standard-user policies.
   - Launches `client-ui` into the active interactive Windows session (`CreateProcessAsUser`) and communicates exclusively over an ACL-restricted Windows named pipe (`\\.\pipe\GamingZoneClientIpc`).

2. **`client-ui` (Interactive User Session Application, `eframe`/`egui` glow)**
   - Runs under the standard (non-admin) customer Windows account.
   - **Zero network access, zero secrets, zero authority.**
   - Receives authenticated state snapshots from `client-agent` over the named pipe and renders:
     - Active: small, borderless, semi-transparent, optional click-through timer widget.
     - Warning: brief non-intrusive threshold notification.
     - Expired: full-screen dimmed overlay with an "Admin recovery" entry.

## 4. Safety & Code Quality Rules

- `#![forbid(unsafe_code)]` is enforced at the crate level in every crate except `windows-integration` and `installer-core` (which wrap Win32 APIs).
- `clippy::unwrap_used` and `clippy::expect_used` are denied in non-test code via workspace lints.
- Business logic lives in `domain`, `authentication`, and `database`. Binaries remain thin.
- `domain` performs **zero I/O**, enabling exhaustive unit and property-based testing (`proptest`).
