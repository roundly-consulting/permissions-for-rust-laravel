//! The package's API as a contract, so a test can swap in
//! [`PermissionsFake`](crate::PermissionsFake).

use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::async_trait;
use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::data::{AssignmentContext, CatalogEntry, Holder, PermissionArg, PrunedOrphans, RoleArg, SyncResult};
use crate::enums::GrantMode;
use crate::error::PermissionsError;
use crate::models::{Permission, Role};
use crate::support::resolvers::{RoleOwnerResolver, ScopeResolver};

/// Everything the package offers an application (the PHP `Permissions` facade). Grants usually go
/// through a holder handle instead: [`grants(&user)`](crate::grants), or the
/// [`HasRoles`](crate::HasRoles) / [`HasPermissions`](crate::HasPermissions) traits, which call
/// the write methods below, so a fake records them too.
#[async_trait]
pub trait PermissionsApi: Send + Sync {
    /// Finds or creates a role (with assignments on, the global one).
    ///
    /// # Errors
    ///
    /// A database failure.
    async fn role(&self, name: &str) -> Result<Role, PermissionsError>;

    /// The role with this name (with assignments on, the global one), read live.
    ///
    /// # Errors
    ///
    /// A database failure.
    async fn find_role(&self, name: &str) -> Result<Option<Role>, PermissionsError>;

    /// Every role by name (with assignments on, the global ones), read live.
    ///
    /// # Errors
    ///
    /// A database failure.
    async fn roles(&self) -> Result<Vec<Role>, PermissionsError>;

    /// Finds or creates a permission.
    ///
    /// # Errors
    ///
    /// A database failure.
    async fn permission(&self, name: &str) -> Result<Permission, PermissionsError>;

    /// The permission with this name (the full row), read live.
    ///
    /// # Errors
    ///
    /// A database failure.
    async fn find_permission(&self, name: &str) -> Result<Option<Permission>, PermissionsError>;

    /// The permission catalog from the cache: `id` + `name`.
    ///
    /// # Errors
    ///
    /// A cache or database failure.
    async fn permissions(&self) -> Result<Vec<CatalogEntry>, PermissionsError>;

    /// Whether a permission of this name is registered, answered from the cached catalog.
    ///
    /// # Errors
    ///
    /// A cache or database failure.
    async fn exists(&self, name: &str) -> Result<bool, PermissionsError>;

    /// Registers one permission per name (an enum's values, see
    /// [`enum_names`](crate::enum_names)). Additive.
    ///
    /// # Errors
    ///
    /// A database failure.
    async fn sync_from(&self, names: Vec<String>) -> Result<SyncResult, PermissionsError>;

    /// Registers one global role per name. Additive.
    ///
    /// # Errors
    ///
    /// A database failure.
    async fn sync_roles_from(&self, names: Vec<String>) -> Result<SyncResult, PermissionsError>;

    /// Deletes the grant rows whose holder (scope, role owner) no longer exists. Rows of a morph
    /// with no registered table are kept and listed in [`PrunedOrphans::skipped`].
    ///
    /// # Errors
    ///
    /// A database failure.
    async fn prune_orphans(&self) -> Result<PrunedOrphans, PermissionsError>;

    /// Deletes every assignment made in `scope` and every role it owns; how many rows went.
    /// Requires assignments on.
    ///
    /// # Errors
    ///
    /// [`PermissionsError::AssignmentsDisabled`], an unsupported key, or a database failure.
    async fn forget_scope(&self, scope: ModelRef) -> Result<u64, PermissionsError>;

    /// Deletes assignment rows whose window ended at or before `ended_before` (default now).
    /// Requires assignments on.
    ///
    /// # Errors
    ///
    /// [`PermissionsError::AssignmentsDisabled`], or a database failure.
    async fn prune_expired(&self, ended_before: Option<Timestamp>) -> Result<u64, PermissionsError>;

    /// Drops the cached catalog, now and when the open transaction commits.
    ///
    /// # Errors
    ///
    /// A cache failure.
    async fn forget_cache(&self) -> Result<(), PermissionsError>;

    /// Gives scope-less gate checks an ambient scope (the current team, say); `None` removes it.
    /// Applies to the [`gate`](crate::gate) helpers only, never to `has_permission_to`.
    ///
    /// # Errors
    ///
    /// When the provider isn't registered.
    async fn resolve_scope_using(&self, resolver: Option<ScopeResolver>) -> Result<(), PermissionsError>;

    /// Lets a scope also use another owner's roles (a project its tenant's); `None` removes it.
    ///
    /// # Errors
    ///
    /// When the provider isn't registered.
    async fn resolve_role_owner_using(&self, resolver: Option<RoleOwnerResolver>) -> Result<(), PermissionsError>;

    /// The funnel behind [`OwnedRoles::role`](crate::OwnedRoles::role).
    ///
    /// # Errors
    ///
    /// [`PermissionsError::AssignmentsDisabled`], an unsupported key, or a database failure.
    async fn owned_role(&self, owner: ModelRef, name: &str) -> Result<Role, PermissionsError>;

    /// The funnel behind [`OwnedRoles::sync_roles_from`](crate::OwnedRoles::sync_roles_from).
    ///
    /// # Errors
    ///
    /// As [`owned_role`](Self::owned_role).
    async fn sync_owned_roles_from(&self, owner: ModelRef, names: Vec<String>) -> Result<SyncResult, PermissionsError>;

    /// The funnel behind `assign_role` / `sync_roles` without a scope or window.
    ///
    /// # Errors
    ///
    /// A holder that can't hold roles, an unknown or owned role, an unsupported key, or a
    /// database failure.
    async fn grant_roles(&self, holder: Holder, roles: Vec<RoleArg>, mode: GrantMode) -> Result<(), PermissionsError>;

    /// The funnel behind an unscoped `remove_role`.
    ///
    /// # Errors
    ///
    /// As [`grant_roles`](Self::grant_roles).
    async fn remove_roles(&self, holder: Holder, roles: Vec<RoleArg>) -> Result<(), PermissionsError>;

    /// The funnel behind `give_permission_to` / `sync_permissions` without a scope or window.
    ///
    /// # Errors
    ///
    /// An unknown permission, an unsupported key, or a database failure.
    async fn grant_permissions(
        &self,
        holder: Holder,
        permissions: Vec<PermissionArg>,
        mode: GrantMode,
    ) -> Result<(), PermissionsError>;

    /// The funnel behind an unscoped `revoke_permission_to`.
    ///
    /// # Errors
    ///
    /// As [`grant_permissions`](Self::grant_permissions).
    async fn revoke_permissions(&self, holder: Holder, permissions: Vec<PermissionArg>)
    -> Result<(), PermissionsError>;

    /// The funnel behind an unscoped `forget_all_authorization`.
    ///
    /// # Errors
    ///
    /// A holder that can't hold roles, an unsupported key, or a database failure.
    async fn forget_authorization(&self, holder: Holder) -> Result<(), PermissionsError>;

    /// The funnel behind a scoped or time-boxed `assign_role` / `sync_roles`.
    ///
    /// # Errors
    ///
    /// [`PermissionsError::AssignmentsDisabled`], an invalid window, an unknown role or one
    /// outside the scope's owners, an unsupported key, or a database failure.
    async fn grant_assigned_roles(
        &self,
        holder: Holder,
        roles: Vec<RoleArg>,
        mode: GrantMode,
        context: AssignmentContext,
    ) -> Result<(), PermissionsError>;

    /// The funnel behind a scoped `remove_role`.
    ///
    /// # Errors
    ///
    /// As [`grant_assigned_roles`](Self::grant_assigned_roles).
    async fn remove_assigned_roles(
        &self,
        holder: Holder,
        roles: Vec<RoleArg>,
        scope: ModelRef,
    ) -> Result<(), PermissionsError>;

    /// The funnel behind a scoped or time-boxed `give_permission_to` / `sync_permissions`.
    ///
    /// # Errors
    ///
    /// [`PermissionsError::AssignmentsDisabled`], an invalid window, an unknown permission, an
    /// unsupported key, or a database failure.
    async fn grant_assigned_permissions(
        &self,
        holder: Holder,
        permissions: Vec<PermissionArg>,
        mode: GrantMode,
        context: AssignmentContext,
    ) -> Result<(), PermissionsError>;

    /// The funnel behind a scoped `revoke_permission_to`.
    ///
    /// # Errors
    ///
    /// As [`grant_assigned_permissions`](Self::grant_assigned_permissions).
    async fn revoke_assigned_permissions(
        &self,
        holder: Holder,
        permissions: Vec<PermissionArg>,
        scope: ModelRef,
    ) -> Result<(), PermissionsError>;

    /// The funnel behind a scoped `forget_all_authorization`.
    ///
    /// # Errors
    ///
    /// [`PermissionsError::AssignmentsDisabled`], an unsupported key, or a database failure.
    async fn forget_assigned_authorization(&self, holder: Holder, scope: ModelRef) -> Result<(), PermissionsError>;
}
