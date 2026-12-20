//! Supported Windows enforcement layers behind [`EnforcementProvider`].

use std::sync::Mutex;

use gz_shared::EnforcementMode;

use crate::WinError;

/// Abstraction over Windows session enforcement mechanisms.
///
/// Never injects into games, never hooks APIs, and never kills customer processes.
pub trait EnforcementProvider: Send + Sync {
    /// Applies active-session state (clears expiry lock if applicable).
    fn apply_active(&self) -> Result<(), WinError>;

    /// Applies expiry enforcement using `mode` (`OverlayOnly`, `LockSession`, `DisconnectSession`).
    fn apply_expired(&self, mode: EnforcementMode) -> Result<(), WinError>;

    /// Emergency owner unlock.
    fn unlock_emergency(&self) -> Result<(), WinError>;

    /// Returns whether expiry enforcement is currently active.
    fn is_enforced(&self) -> bool;
}

/// Production Windows enforcement provider using `WTSDisconnectSession` / `LockWorkStation`.
#[derive(Debug, Default)]
pub struct WindowsEnforcementProvider {
    enforced: Mutex<bool>,
}

impl WindowsEnforcementProvider {
    /// Creates a new [`WindowsEnforcementProvider`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl EnforcementProvider for WindowsEnforcementProvider {
    fn apply_active(&self) -> Result<(), WinError> {
        if let Ok(mut g) = self.enforced.lock() {
            *g = false;
        }
        Ok(())
    }

    fn apply_expired(&self, mode: EnforcementMode) -> Result<(), WinError> {
        if let Ok(mut g) = self.enforced.lock() {
            *g = true;
        }

        match mode {
            EnforcementMode::OverlayOnly => {
                // Handled by `client-ui` full-screen persistent expiry overlay.
                Ok(())
            }
            EnforcementMode::LockSession => {
                #[cfg(windows)]
                {
                    lock_active_session_or_disconnect(false)?;
                }
                Ok(())
            }
            EnforcementMode::DisconnectSession => {
                #[cfg(windows)]
                {
                    lock_active_session_or_disconnect(true)?;
                }
                Ok(())
            }
        }
    }

    fn unlock_emergency(&self) -> Result<(), WinError> {
        if let Ok(mut g) = self.enforced.lock() {
            *g = false;
        }
        Ok(())
    }

    fn is_enforced(&self) -> bool {
        self.enforced.lock().map(|g| *g).unwrap_or(false)
    }
}

#[cfg(windows)]
fn lock_active_session_or_disconnect(disconnect_only: bool) -> Result<(), WinError> {
    use windows::Win32::System::RemoteDesktop::{
        WTSDisconnectSession, WTSGetActiveConsoleSessionId, WTS_CURRENT_SERVER_HANDLE,
    };

    // SAFETY: Standard Win32 WTS calls using documented handles and current console session ID.
    unsafe {
        let session_id = WTSGetActiveConsoleSessionId();
        if session_id == u32::MAX {
            return Ok(());
        }
        if disconnect_only {
            WTSDisconnectSession(Some(WTS_CURRENT_SERVER_HANDLE), session_id, false)
                .map_err(|e| WinError::WinApi(e.to_string()))?;
        } else {
            // From a LocalSystem service, WTSDisconnectSession returns the console to the
            // secure Winlogon desktop without killing any user processes or games.
            WTSDisconnectSession(Some(WTS_CURRENT_SERVER_HANDLE), session_id, false)
                .map_err(|e| WinError::WinApi(e.to_string()))?;
        }
    }
    Ok(())
}

/// Deterministic mock enforcement provider for unit/integration tests.
#[derive(Debug, Default)]
pub struct MockEnforcementProvider {
    /// Recorded enforcement state.
    pub enforced: Mutex<bool>,
    /// Last applied mode.
    pub last_mode: Mutex<Option<EnforcementMode>>,
}

impl EnforcementProvider for MockEnforcementProvider {
    fn apply_active(&self) -> Result<(), WinError> {
        if let Ok(mut g) = self.enforced.lock() {
            *g = false;
        }
        Ok(())
    }

    fn apply_expired(&self, mode: EnforcementMode) -> Result<(), WinError> {
        if let Ok(mut g) = self.enforced.lock() {
            *g = true;
        }
        if let Ok(mut m) = self.last_mode.lock() {
            *m = Some(mode);
        }
        Ok(())
    }

    fn unlock_emergency(&self) -> Result<(), WinError> {
        if let Ok(mut g) = self.enforced.lock() {
            *g = false;
        }
        Ok(())
    }

    fn is_enforced(&self) -> bool {
        self.enforced.lock().map(|g| *g).unwrap_or(false)
    }
}
