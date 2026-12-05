//! The package's use cases, one per PHP action. The manager calls them; call them directly when
//! you need one without the container (a [`PermissionsFake`](crate::PermissionsFake) won't see
//! those calls).

mod find_or_create_owned_role;
mod find_or_create_permission;
mod find_or_create_role;
mod forget_assigned_authorization;
mod forget_authorization;
mod forget_scope;
mod grant_assigned_permissions;
mod grant_assigned_roles;
mod grant_permissions;
mod grant_roles;
mod prune_expired;
mod prune_orphans;
mod remove_assigned_roles;
mod remove_roles;
mod revoke_assigned_permissions;
mod revoke_permissions;
mod sync_from_enum;

pub use find_or_create_owned_role::FindOrCreateOwnedRole;
pub use find_or_create_permission::FindOrCreatePermission;
pub use find_or_create_role::FindOrCreateRole;
pub use forget_assigned_authorization::ForgetAssignedAuthorization;
pub use forget_authorization::ForgetAuthorization;
pub use forget_scope::ForgetScope;
pub use grant_assigned_permissions::GrantAssignedPermissions;
pub use grant_assigned_roles::GrantAssignedRoles;
pub use grant_permissions::GrantPermissions;
pub use grant_roles::GrantRoles;
pub use prune_expired::PruneExpired;
pub use prune_orphans::PruneOrphans;
pub use remove_assigned_roles::RemoveAssignedRoles;
pub use remove_roles::RemoveRoles;
pub use revoke_assigned_permissions::RevokeAssignedPermissions;
pub use revoke_permissions::RevokePermissions;
pub use sync_from_enum::{SyncFromEnum, SyncTarget};
