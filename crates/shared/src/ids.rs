//! Strongly-typed UUIDv7 identifiers for all primary entities.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

macro_rules! define_id {
    ($name:ident, $doc:expr) => {
        #[doc = $doc]
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
        )]
        #[serde(transparent)]
        pub struct $name(Uuid);

        impl $name {
            /// Generates a new time-sortable UUIDv7 identifier.
            #[must_use]
            pub fn new() -> Self {
                Self(Uuid::now_v7())
            }

            /// Wraps an existing [`Uuid`].
            #[must_use]
            pub const fn from_uuid(uuid: Uuid) -> Self {
                Self(uuid)
            }

            /// Returns the inner [`Uuid`].
            #[must_use]
            pub const fn as_uuid(&self) -> &Uuid {
                &self.0
            }

            /// Returns the raw 16-byte representation.
            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; 16] {
                self.0.as_bytes()
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.0, f)
            }
        }

        impl FromStr for $name {
            type Err = uuid::Error;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Uuid::parse_str(s).map(Self)
            }
        }

        impl From<Uuid> for $name {
            fn from(value: Uuid) -> Self {
                Self(value)
            }
        }

        impl From<$name> for Uuid {
            fn from(value: $name) -> Self {
                value.0
            }
        }
    };
}

define_id!(DeviceId, "Unique identifier for a managed gaming PC.");
define_id!(SessionId, "Unique identifier for a paid customer session.");
define_id!(AdminId, "Unique identifier for an admin/staff account.");
define_id!(CommandId, "Unique identifier for a signed server command.");
define_id!(PaymentId, "Unique identifier for a recorded payment.");
define_id!(PackageId, "Unique identifier for a pricing package.");
define_id!(
    PairingTokenId,
    "Unique identifier for a single-use pairing token."
);
define_id!(
    AuditLogId,
    "Unique identifier for an append-only audit log entry."
);
define_id!(
    MessageId,
    "Unique identifier for a protocol envelope transmission."
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_roundtrip_string_and_json() {
        let id = SessionId::new();
        let s = id.to_string();
        let parsed: SessionId = s.parse().expect("valid uuid string");
        assert_eq!(id, parsed);

        let json = serde_json::to_string(&id).expect("serialize");
        let back: SessionId = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(id, back);
    }
}
