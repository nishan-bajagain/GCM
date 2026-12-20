# Known Windows Limitations & Design Mitigations

This document records honest technical boundaries on Windows 10 (21H2+) and Windows 11, per Hard Constraint #9 and Section 8.

1. **Always-on-top UI is not a security boundary**
   - A standard user can sometimes alt-tab, trigger Task Manager, or switch desktops if only an overlay window is used.
   - **Mitigation:** `EnforcementProvider` supports `OverlayOnly`, `LockSession`, and `DisconnectSession` (`WTSDisconnectSession` / `LockWorkStation`), returning input to the secure Windows desktop (`Winlogon`). Customers must run under a standard (non-admin) local account.

2. **Custom Windows Credential Provider (COM DLL)**
   - Gating the Windows sign-in screen itself requires a native COM DLL registered under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers`.
   - **Mitigation:** Kept behind an optional feature flag with a dedicated risk assessment; never enabled by default so a buggy or uninstalled provider cannot lock out the owner.

3. **Process-free / Game-safe Enforcement**
   - Because GamingZone Manager never injects into games, hooks DirectX/Vulkan, or kills processes on expiry, games continue running in the background when a session locks or disconnects.
   - **Mitigation:** This is by design to preserve player save states and avoid anti-cheat conflicts.

4. **Unsigned Binaries & SmartScreen**
   - If built without an Authenticode code-signing certificate, Windows SmartScreen may warn on `Owner-Setup.exe` or `GamingZone-Client-Setup.exe`.
   - **Mitigation:** Signing is supported via environment variable in the build scripts, and SmartScreen behavior is documented in `docs/OPERATIONS.md`.
