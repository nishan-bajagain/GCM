# GamingZone Manager — Operations & Troubleshooting

## 1. Network & Static IP Setup
- Assign the **Owner PC** a static LAN IP (or DHCP reservation on your router), e.g., `192.168.1.50`.
- Configure `lan-server` (`server.toml`) to bind **only** to that LAN IP (`bind_lan_ip = "192.168.1.50"`, `port = 8443`). Never expose port `8443` to the internet/WAN.
- Windows Firewall rule `GamingZone-LAN-Server` is scoped to `private,domain` profiles only.

## 2. Unsigned Binaries & SmartScreen
- If `Owner-Setup.exe` and `GamingZone-Client-Setup.exe` are built without an Authenticode code-signing certificate, Windows SmartScreen may show *"Windows protected your PC"*.
- Click **More info -> Run anyway**, or sign binaries in your release pipeline using `signtool.exe` when a certificate is available.

## 3. Offline Builds (Air-Gapped)
1. On a connected machine: run `.\scripts\vendor.ps1` (populates `vendor/` and writes `.cargo/config.toml`).
2. Copy the workspace to the offline build machine.
3. Build and test offline: `.\scripts\check.ps1 -Offline`.

## 4. Backup & Restore Runbook
- **Backup:** In `owner-app -> Settings -> Export Encrypted Backup`, choose a destination `.gzbak` path and a strong passphrase.
- **Restore:** Stop `GamingZoneLanServer`, run restore with the passphrase, then start `GamingZoneLanServer`.

## 5. Troubleshooting
- **Owner App shows "Server Stopped":** Click **Start / Repair Service** or run `sc start GamingZoneLanServer` as Administrator.
- **Client PC stuck on "Waiting for owner approval":** Open `owner-app -> Pairing Queue` and click **Approve**.
- **Verify Audit Integrity:** Open `owner-app -> Reports & Audit` and click **Verify Audit Chain**.
