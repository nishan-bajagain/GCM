//! Windows Firewall, service management, hardware ID collection, and session UI launch.

use std::path::Path;
use std::process::Command;

use crate::WinError;

/// Collects a stable, privacy-preserving hardware identifier string for BLAKE3 hashing.
#[must_use]
pub fn collect_raw_hardware_id() -> String {
    #[cfg(windows)]
    {
        let out = Command::new("reg")
            .args([
                "query",
                r"HKLM\SOFTWARE\Microsoft\Cryptography",
                "/v",
                "MachineGuid",
            ])
            .output();
        if let Ok(o) = out {
            let txt = String::from_utf8_lossy(&o.stdout);
            if let Some(guid) = txt.split_whitespace().last() {
                if !guid.is_empty() {
                    return format!("win-guid:{guid}");
                }
            }
        }
    }
    let host = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "unknown-host".to_owned());
    format!("host:{host}")
}

/// Creates or updates a Windows Firewall inbound rule for `lan-server` scoped to Private/Domain LAN profiles.
pub fn ensure_lan_firewall_rule(
    rule_name: &str,
    port: u16,
    program_path: &Path,
) -> Result<(), WinError> {
    #[cfg(windows)]
    {
        let _ = Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                &format!("name={rule_name}"),
            ])
            .output();

        let status = Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={rule_name}"),
                "dir=in",
                "action=allow",
                "protocol=TCP",
                &format!("localport={port}"),
                "profile=private,domain",
                &format!("program={}", program_path.display()),
            ])
            .status()
            .map_err(WinError::Io)?;
        if !status.success() {
            return Err(WinError::WinApi("netsh advfirewall add rule failed".into()));
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (rule_name, port, program_path);
    }
    Ok(())
}

/// Removes a previously created Windows Firewall rule.
pub fn remove_firewall_rule(rule_name: &str) -> Result<(), WinError> {
    #[cfg(windows)]
    {
        let _ = Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                &format!("name={rule_name}"),
            ])
            .status();
    }
    #[cfg(not(windows))]
    {
        let _ = rule_name;
    }
    Ok(())
}

/// Restricts a file or directory ACL to `SYSTEM` and `Administrators` only.
pub fn restrict_path_to_admins_and_system(path: &Path) -> Result<(), WinError> {
    #[cfg(windows)]
    {
        let status = Command::new("icacls")
            .args([
                path.to_string_lossy().as_ref(),
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:(OI)(CI)F",
                "*S-1-5-32-544:(OI)(CI)F",
            ])
            .status()
            .map_err(WinError::Io)?;
        if !status.success() {
            return Err(WinError::WinApi("icacls ACL restriction failed".into()));
        }
    }
    #[cfg(not(windows))]
    {
        let _ = path;
    }
    Ok(())
}

/// Registers a Windows Service with automatic restart-on-failure recovery actions.
pub fn register_windows_service(
    service_name: &str,
    display_name: &str,
    bin_path: &Path,
) -> Result<(), WinError> {
    #[cfg(windows)]
    {
        let bin_arg = format!("binPath= \"{}\"", bin_path.display());
        let _ = Command::new("sc")
            .args([
                "create",
                service_name,
                &bin_arg,
                "start=",
                "auto",
                "DisplayName=",
                display_name,
            ])
            .status()
            .map_err(WinError::Io)?;

        let _ = Command::new("sc")
            .args([
                "failure",
                service_name,
                "reset=",
                "86400",
                "actions=",
                "restart/5000/restart/10000/restart/30000",
            ])
            .status()
            .map_err(WinError::Io)?;
    }
    #[cfg(not(windows))]
    {
        let _ = (service_name, display_name, bin_path);
    }
    Ok(())
}

/// Starts a Windows service by name.
pub fn start_windows_service(service_name: &str) -> Result<(), WinError> {
    #[cfg(windows)]
    {
        let status = Command::new("sc")
            .args(["start", service_name])
            .status()
            .map_err(WinError::Io)?;
        if !status.success() {
            return Err(WinError::WinApi(format!("sc start {service_name} failed")));
        }
    }
    #[cfg(not(windows))]
    {
        let _ = service_name;
    }
    Ok(())
}

/// Stops and deletes a Windows service by name.
pub fn remove_windows_service(service_name: &str) -> Result<(), WinError> {
    #[cfg(windows)]
    {
        let _ = Command::new("sc").args(["stop", service_name]).status();
        let _ = Command::new("sc").args(["delete", service_name]).status();
    }
    #[cfg(not(windows))]
    {
        let _ = service_name;
    }
    Ok(())
}

/// Queries whether a Windows service is currently running.
#[must_use]
pub fn is_windows_service_running(service_name: &str) -> bool {
    #[cfg(windows)]
    {
        if let Ok(out) = Command::new("sc").args(["query", service_name]).output() {
            let txt = String::from_utf8_lossy(&out.stdout);
            return txt.contains("RUNNING");
        }
    }
    #[cfg(not(windows))]
    {
        let _ = service_name;
    }
    false
}

/// Launches `client-ui.exe` inside the active interactive console session using `CreateProcessAsUserW`.
#[cfg(windows)]
pub fn launch_ui_in_active_session(ui_exe: &Path) -> Result<(), WinError> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSQueryUserToken};
    use windows::Win32::System::Threading::{
        CreateProcessAsUserW, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION, STARTUPINFOW,
    };

    // SAFETY: Uses documented WTSQueryUserToken + CreateProcessAsUserW from LocalSystem service.
    unsafe {
        let session_id = WTSGetActiveConsoleSessionId();
        if session_id == u32::MAX {
            return Err(WinError::WinApi("no active console session".into()));
        }
        let mut user_token = HANDLE::default();
        WTSQueryUserToken(session_id, &mut user_token)
            .map_err(|e| WinError::WinApi(e.to_string()))?;

        let mut cmd_wide: Vec<u16> = format!("\"{}\"", ui_exe.display())
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let si = STARTUPINFOW {
            cb: u32::try_from(std::mem::size_of::<STARTUPINFOW>()).unwrap_or(0),
            ..Default::default()
        };
        let mut pi = PROCESS_INFORMATION::default();

        let res = CreateProcessAsUserW(
            Some(user_token),
            None,
            Some(PWSTR(cmd_wide.as_mut_ptr())),
            None,
            None,
            false,
            CREATE_UNICODE_ENVIRONMENT,
            None,
            None,
            &si,
            &mut pi,
        );
        let _ = CloseHandle(user_token);
        res.map_err(|e| WinError::WinApi(e.to_string()))?;
        let _ = CloseHandle(pi.hThread);
        let _ = CloseHandle(pi.hProcess);
    }
    Ok(())
}
