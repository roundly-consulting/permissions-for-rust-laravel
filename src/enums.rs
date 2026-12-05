//! The package enums, with the PHP twin's values.

use enums_for_rust_laravel::Helpers;
use serde::{Deserialize, Serialize};

/// How a grant write treats what the holder already has.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, Helpers)]
pub enum GrantMode {
    /// Add to what the holder has (`assign_role`, `give_permission_to`).
    #[serde(rename = "additive")]
    Additive,
    /// Make the given set the complete one (`sync_roles`, `sync_permissions`).
    #[serde(rename = "authoritative")]
    Authoritative,
}

impl GrantMode {
    /// Whether the write detaches what it doesn't name.
    pub const fn detaches(self) -> bool {
        matches!(self, Self::Authoritative)
    }
}

/// What an assignment grants.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, Helpers)]
pub enum AssignmentKind {
    /// A role.
    #[serde(rename = "role")]
    Role,
    /// A direct permission.
    #[serde(rename = "permission")]
    Permission,
}

impl AssignmentKind {
    /// The stored value (`role`, `permission`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Role => "role",
            Self::Permission => "permission",
        }
    }
}
