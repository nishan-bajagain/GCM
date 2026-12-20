# GamingZone Manager — Windows Enforcement Guide

## 1. Account Separation (Required Zone Design)
- **Customer Account:** Standard (non-administrator) local Windows account. Customers cannot stop `GamingZoneClientAgent`, read DPAPI-protected keys, or modify `C:\ProgramData\GamingZone\Client`.
- **Administrator / Recovery Account:** Separate local administrator account (plus the Owner recovery password stored as an Argon2id hash in the agent's MAC-protected state).

## 2. Supported Enforcement Layers (`EnforcementProvider`)
GamingZone Manager never injects into games, never hooks DirectX/Vulkan/Win32 APIs, and never kills customer processes on expiry.

1. **`OverlayOnly`**:
   - `client-ui` enters full-screen dimmed mode displaying:
     `SESSION EXPIRED Your gaming time has ended. Please contact the administrator to make an additional payment and continue.`
   - Close controls are cancelled; includes an **Admin recovery** entry.
   - *Guarantee:* Visual/UI lock only; a knowledgeable user could still attempt OS-level shortcuts if not combined with `LockSession` or `DisconnectSession`.
2. **`LockSession` / `DisconnectSession` (Recommended Default)**:
   - `client-agent` (running as `LocalSystem`) invokes `WTSDisconnectSession` on the active console session, returning input to the secure Windows desktop (`Winlogon`) while keeping open games and apps running in the background.
   - When the owner extends the session, access is restored cleanly.

## 3. Reversible Standard-User Policies
- During client installation, the owner may optionally enable `DisableTaskMgr` and `DisableRegistryTools` under `HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System`.
- Every modified value's exact prior state is recorded in `applied_policies.json` and reverted automatically on uninstall.

## 4. Emergency Owner Recovery
- **Offline Owner Password:** Verified locally by `client-agent` using Argon2id.
- **One-Time Recovery Code:** Generated in `owner-app` per device.
- **Unlock All / Safe Mode:** `owner-app` can dispatch `UnlockEmergency` to all devices; Safe Mode bypasses non-essential services for local admin recovery.
- All offline recoveries are audit-logged and synced to `lan-server` on reconnect.
