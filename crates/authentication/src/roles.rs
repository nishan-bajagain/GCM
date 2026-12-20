//! Server-side role-based access control (Owner, Manager, Cashier).

use gz_shared::AdminRole;

use crate::AuthError;

/// Granular administrative permissions enforced on `lan-server`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Permission {
    /// Start, extend, and end sessions.
    ManageSessions,
    /// View revenue reports and export CSV.
    ViewReports,
    /// Approve, rename, disable, or revoke devices, and issue recovery codes.
    ManageDevices,
    /// Mint single-use pairing tokens / generate client installers.
    CreatePairingTokens,
    /// Modify zone settings, pricing, and packages.
    ManageSettings,
    /// Create/disable admins, verify audit chain, backup/restore DB, renew certs.
    OwnerOnlyAdmin,
}

/// Returns `true` if `role` is authorized for `perm`.
#[must_use]
pub const fn has_permission(role: AdminRole, perm: Permission) -> bool {
    match role {
        AdminRole::Owner => true,
        AdminRole::Manager => matches!(
            perm,
            Permission::ManageSessions
                | Permission::ViewReports
                | Permission::ManageDevices
                | Permission::CreatePairingTokens
        ),
        AdminRole::Cashier => matches!(perm, Permission::ManageSessions),
    }
}

/// Enforces `perm` for `role`, returning [`AuthError::Forbidden`] if denied.
pub fn require_permission(role: AdminRole, perm: Permission) -> Result<(), AuthError> {
    if has_permission(role, perm) {
        Ok(())
    } else {
        Err(AuthError::Forbidden)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_permissions_enforced() {
        assert!(require_permission(AdminRole::Owner, Permission::OwnerOnlyAdmin).is_ok());
        assert!(require_permission(AdminRole::Manager, Permission::ViewReports).is_ok());
        assert!(matches!(
            require_permission(AdminRole::Manager, Permission::OwnerOnlyAdmin),
            Err(AuthError::Forbidden)
        ));
        assert!(require_permission(AdminRole::Cashier, Permission::ManageSessions).is_ok());
        assert!(matches!(
            require_permission(AdminRole::Cashier, Permission::ViewReports),
            Err(AuthError::Forbidden)
        ));
    }
}
