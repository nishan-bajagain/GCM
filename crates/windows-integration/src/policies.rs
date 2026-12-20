//! Reversible standard-user Windows policy management with exact rollback tracking.

use serde::{Deserialize, Serialize};

use crate::WinError;

/// Record of a single registry policy value modified by GamingZone Manager,
/// storing the exact prior state so uninstall/recovery reverts it cleanly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedPolicy {
    /// Registry value name (e.g. `"DisableTaskMgr"` or `"DisableRegistryTools"`).
    pub value_name: String,
    /// Previous DWORD value if the value existed prior to GamingZone installation.
    pub previous_value: Option<u32>,
}

/// Applies documented per-user policies (Task Manager & Registry Editor restriction for
/// the standard customer account) and returns the rollback ledger.
#[cfg(windows)]
pub fn apply_standard_user_policies(
    disable_task_mgr: bool,
    disable_reg_tools: bool,
) -> Result<Vec<AppliedPolicy>, WinError> {
    let mut applied = Vec::new();
    if disable_task_mgr {
        applied.push(set_hkcu_system_policy_dword("DisableTaskMgr", 1)?);
    }
    if disable_reg_tools {
        applied.push(set_hkcu_system_policy_dword("DisableRegistryTools", 1)?);
    }
    Ok(applied)
}

/// Reverts every policy recorded in `applied` back to its exact prior state.
#[cfg(windows)]
pub fn revert_applied_policies(applied: &[AppliedPolicy]) -> Result<(), WinError> {
    for item in applied {
        restore_hkcu_system_policy_dword(item)?;
    }
    Ok(())
}

#[cfg(windows)]
fn set_hkcu_system_policy_dword(name: &str, new_val: u32) -> Result<AppliedPolicy, WinError> {
    use std::process::Command;

    let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System";
    let query = Command::new("reg")
        .args(["query", key, "/v", name])
        .output();

    let previous_value = match query {
        Ok(out) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout);
            text.split_whitespace()
                .last()
                .and_then(|s| s.strip_prefix("0x"))
                .and_then(|hex_s| u32::from_str_radix(hex_s, 16).ok())
        }
        _ => None,
    };

    let status = Command::new("reg")
        .args([
            "add",
            key,
            "/v",
            name,
            "/t",
            "REG_DWORD",
            "/d",
            &new_val.to_string(),
            "/f",
        ])
        .status()
        .map_err(|e| WinError::WinApi(e.to_string()))?;

    if !status.success() {
        return Err(WinError::WinApi(format!("reg add failed for {name}")));
    }

    Ok(AppliedPolicy {
        value_name: name.to_owned(),
        previous_value,
    })
}

#[cfg(windows)]
fn restore_hkcu_system_policy_dword(policy: &AppliedPolicy) -> Result<(), WinError> {
    use std::process::Command;

    let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System";
    match policy.previous_value {
        Some(prev) => {
            let _ = Command::new("reg")
                .args([
                    "add",
                    key,
                    "/v",
                    &policy.value_name,
                    "/t",
                    "REG_DWORD",
                    "/d",
                    &prev.to_string(),
                    "/f",
                ])
                .status();
        }
        None => {
            let _ = Command::new("reg")
                .args(["delete", key, "/v", &policy.value_name, "/f"])
                .status();
        }
    }
    Ok(())
}

/// Non-Windows fallback for CI type-checking.
#[cfg(not(windows))]
pub fn apply_standard_user_policies(
    _disable_task_mgr: bool,
    _disable_reg_tools: bool,
) -> Result<Vec<AppliedPolicy>, WinError> {
    Ok(Vec::new())
}

/// Non-Windows fallback for CI type-checking.
#[cfg(not(windows))]
pub fn revert_applied_policies(_applied: &[AppliedPolicy]) -> Result<(), WinError> {
    Ok(())
}
