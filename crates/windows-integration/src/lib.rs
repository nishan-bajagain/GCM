//! Windows service, WTS session control, workstation lock, ACLs, DPAPI, firewall, and named-pipe IPC.

pub mod dpapi;
pub mod enforcement;
pub mod ipc;
pub mod policies;
pub mod service;

use thiserror::Error;

pub use dpapi::{dpapi_protect, dpapi_unprotect};
pub use enforcement::{EnforcementProvider, MockEnforcementProvider, WindowsEnforcementProvider};
#[cfg(windows)]
pub use ipc::{connect_named_pipe_client, create_acl_named_pipe_server};
pub use ipc::{CLIENT_IPC_PIPE_NAME, CLIENT_IPC_PIPE_SDDL};
pub use policies::{apply_standard_user_policies, revert_applied_policies, AppliedPolicy};
#[cfg(windows)]
pub use service::launch_ui_in_active_session;
pub use service::{
    collect_raw_hardware_id, ensure_lan_firewall_rule, is_windows_service_running,
    register_windows_service, remove_firewall_rule, remove_windows_service,
    restrict_path_to_admins_and_system, start_windows_service,
};

/// Typed errors returned by `gz-windows-integration`.
#[derive(Debug, Error)]
pub enum WinError {
    /// Win32 API or system command error.
    #[error("windows api error: {0}")]
    WinApi(String),
    /// I/O error.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// Invalid input parameter.
    #[error("invalid input: {0}")]
    InvalidInput(String),
}
