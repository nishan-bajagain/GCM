# Windows 10 (21H2+) & Windows 11 Manual Test Plan

Run on clean Windows 10 (21H2+) and Windows 11 VMs (1 Owner VM + at least 2 Client VMs on a local LAN).

- [ ] **1. Owner Install:** Run `Owner-Setup.exe` (elevated). Verify `GamingZoneLanServer` service is running, firewall rule is scoped to Private/Domain, and `C:\ProgramData\GamingZone\Server` ACL is SYSTEM/Administrators only.
- [ ] **2. First-Run Setup:** Open `owner-app.exe`. Create initial Owner account. Verify no default password exists.
- [ ] **3. Client Generation & Install:** Mint pairing token, generate `GamingZone-Client-Setup.exe`, run on Client VM (standard user + admin elevation). Verify "Waiting for owner approval".
- [ ] **4. Approval & Start Session:** Approve PC in `owner-app`. Start a 5-minute paid session. Verify `client-ui` timer widget appears without stealing focus from a running game.
- [ ] **5. Game Frame-Time Impact:** Run a demanding fullscreen/borderless game for 10 minutes with `client-ui` active. Verify no stuttering, no anti-cheat conflict, and < 0.5% agent CPU / < 80 MB UI RAM.
- [ ] **6. Warnings & Expiry:** Wait for warning threshold and expiry. Verify `SESSION EXPIRED` overlay and `LockSession`/`DisconnectSession` behavior without killing the running game.
- [ ] **7. Extend & Resume:** Extend session by 15 minutes in `owner-app`. Verify access is restored and game is still running.
- [ ] **8. LAN Drop & Reboot Recovery:** Disconnect LAN cable, reboot Client VM during active session, verify countdown resumes from protected state without granting free time.
- [ ] **9. Emergency Recovery:** Trigger offline expiry, click **Admin recovery**, unlock with Owner password and with a one-time recovery code. Verify audit sync on reconnect.
- [ ] **10. Uninstall & Policy Revert:** Uninstall client using owner authorization; verify `DisableTaskMgr` / `DisableRegistryTools` are reverted to their exact prior values.
