//! ACL-restricted Windows named-pipe IPC helpers (`client-agent` <-> `client-ui`).

use crate::WinError;

/// Canonical named pipe path for `client-agent` <-> `client-ui` IPC.
pub const CLIENT_IPC_PIPE_NAME: &str = r"\\.\pipe\GamingZoneClientIpc";

/// SDDL granting Full Control to SYSTEM (`SY`) and Administrators (`BA`),
/// and Read/Write only to Authenticated Users (`AU`) for the interactive `client-ui`.
pub const CLIENT_IPC_PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)";

/// Creates an ACL-restricted Windows named-pipe server instance.
#[cfg(windows)]
pub fn create_acl_named_pipe_server(
    pipe_name: &str,
    first_instance: bool,
) -> Result<tokio::net::windows::named_pipe::NamedPipeServer, WinError> {
    use tokio::net::windows::named_pipe::ServerOptions;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};

    let sddl_wide: Vec<u16> = CLIENT_IPC_PIPE_SDDL
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut sd = PSECURITY_DESCRIPTOR::default();

    // SAFETY: `sddl_wide` is null-terminated; `sd` is freed via `LocalFree` after `create_with_security_attributes_raw`.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl_wide.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
        .map_err(|e| WinError::WinApi(e.to_string()))?;

        let mut sa = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
            lpSecurityDescriptor: sd.0,
            bInheritHandle: false.into(),
        };

        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first_instance)
            .reject_remote_clients(true);

        let res = opts.create_with_security_attributes_raw(
            pipe_name,
            (&mut sa as *mut SECURITY_ATTRIBUTES).cast(),
        );
        let _ = LocalFree(Some(HLOCAL(sd.0)));
        res.map_err(WinError::Io)
    }
}

/// Connects to the `client-agent` named pipe from `client-ui`.
#[cfg(windows)]
pub fn connect_named_pipe_client(
    pipe_name: &str,
) -> Result<tokio::net::windows::named_pipe::NamedPipeClient, WinError> {
    use tokio::net::windows::named_pipe::ClientOptions;
    ClientOptions::new().open(pipe_name).map_err(WinError::Io)
}
