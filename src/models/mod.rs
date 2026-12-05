//! The package tables.

mod permission;
mod permission_assignment;
mod role;
mod role_assignment;

pub use permission::{Permission, PermissionFactory};
pub use permission_assignment::PermissionAssignment;
pub use role::{Role, RoleFactory};
pub use role_assignment::RoleAssignment;
