# GCM — GamingZone Manager

A 100% pure-Rust, completely local, offline-capable management system for Windows 10 (21H2+) and Windows 11 gaming cafes.

## Binaries Built (`GCM-windows-x86_64`)
- `lan-server.exe` — Authoritative LAN HTTPS/WSS server & SQLite WAL database service
- `owner-app.exe` — Owner management dashboard (`egui`)
- `client-agent.exe` — Gaming PC Windows service (identity, monotonic timer, enforcement)
- `client-ui.exe` — Customer session timer widget & persistent expiry overlay (`egui`)
- `owner-installer.exe` — Pure-Rust Owner PC setup wizard (`Owner-Setup.exe`)
- `client-installer-template.exe` — Base template personalized by `owner-app` for client PCs

## Building `.exe` Files on GitHub Actions
Pushing to `main` / `master` (or running **Actions -> Build GCM (Windows x86_64) -> Run workflow**) automatically runs `cargo fmt --check`, `cargo clippy`, `cargo test`, and builds all release `.exe` files into the `GCM-windows-x86_64` downloadable artifact. Tagging a release (`git tag v0.1.0 && git push --tags`) also publishes a GitHub Release with the `.exe` files attached.

## Offline Builds on Windows
On a connected machine with Visual Studio Build Tools (`Desktop development with C++`):
```powershell
.\scripts\vendor.ps1
.\scripts\check.ps1 -Offline
```

## Documentation
- [Architecture](docs/ARCHITECTURE.md)
- [Protocol](docs/PROTOCOL.md)
- [Security](docs/SECURITY.md)
- [Enforcement](docs/ENFORCEMENT.md)
- [Operations](docs/OPERATIONS.md)
- [Windows Manual Test Plan](docs/WINDOWS_MANUAL_TEST_PLAN.md)
