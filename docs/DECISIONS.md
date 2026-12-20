# Architectural Decision Records (ADR)

## ADR-001: Workspace Layout & Crate Boundaries
- **Context:** The system requires strict separation between pure business logic, cryptographic identity, Windows-specific APIs, database persistence, and thin UI/service binaries.
- **Decision:** Place the workspace root directly in the repository root (`Cargo.toml` with `resolver = "2"`), with `crates/` for reusable libraries, `services/` for Windows services (`lan-server`, `client-agent`), and `apps/` for desktop UIs and installers.
- **Consequences:** `domain` can be compiled and property-tested on any host without Windows APIs; `#![forbid(unsafe_code)]` is enforced everywhere except `windows-integration` and `installer-core`.

## ADR-002: Pinning Rust Toolchain & Edition 2021
- **Context:** Requirement specifies Rust stable, edition 2021, MSRV pinned in `rust-toolchain.toml`, and offline builds via `cargo vendor`.
- **Decision:** Pin `rust-toolchain.toml` to `1.100.1` (matching the installed host toolchain) with `x86_64-pc-windows-msvc` target and `clippy` + `rustfmt` components.
- **Consequences:** Reproducible builds across developer machines and CI.

## ADR-003: Canonical Serialization for Signed Commands
- **Context:** `SignedCommand` payloads must be verified identically on `lan-server` and `client-agent` without ambiguity from JSON key ordering or whitespace.
- **Decision:** Serialize `CommandPayload` with `postcard::to_allocvec` (canonical, deterministic binary encoding) before signing with Ed25519, while transporting `ProtocolEnvelope` over WSS as JSON for inspectability and schema clarity.
- **Consequences:** Zero canonicalization ambiguity in signatures while keeping wire debugging straightforward.

## ADR-004: Offline Vendoring Strategy
- **Context:** Builds must succeed with zero internet access after vendoring.
- **Decision:** Provide `.cargo/config.toml` configured for `[source.crates-io] replace-with = "vendored-sources"` once `vendor/` is populated, and document both online-to-vendor (`cargo vendor`) and offline (`cargo build --offline`) workflows in `scripts/` and `docs/`. During initial incremental phase development before all dependencies are finalized, `.cargo/config.toml` is kept ready with `scripts/vendor.ps1` to refresh `vendor/`.
- **Consequences:** Clean offline builds in air-gapped CI or cafe environments.

## ADR-005: `cargo nextest` vs `cargo test` Fallback
- **Context:** CI and build phases specify `cargo nextest run`, which may not be pre-installed on every developer machine.
- **Decision:** Provide `scripts/check.ps1` that uses `cargo nextest run` when installed and falls back to `cargo test --workspace` otherwise, while always running `cargo fmt --check` and `cargo clippy --workspace --all-targets -- -D warnings`.
- **Consequences:** Works out-of-the-box on fresh Windows machines and in full CI environments.
