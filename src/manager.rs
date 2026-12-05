//! The contract's implementation: one action per method (the PHP `PermissionsManager`).

use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::async_trait;
use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::actions::{
    FindOrCreateOwnedRole, FindOrCreatePermission, FindOrCreateRole, ForgetAssignedAuthorization, ForgetAuthorization,
    ForgetScope, GrantAssignedPermissions, GrantAssignedRoles, GrantPermissions, GrantRoles, PruneExpired,
    PruneOrphans, RemoveAssignedRoles, RemoveRoles, RevokeAssignedPermissions, RevokePermissions, SyncFromEnum,
    SyncTarget,
};
use crate::config::PermissionsConfig;
use crate::contract::PermissionsApi;
use crate::data::{AssignmentContext, CatalogEntry, Holder, PermissionArg, PrunedOrphans, RoleArg, SyncResult};
use crate::enums::GrantMode;
use crate::error::{PermissionsError, Result};
use crate::gate;
use crate::models::{Permission, Role};
use crate::support::catalog;
use crate::support::resolvers::{self, RoleOwnerResolver, ScopeResolver};

/// The package's API, for dependency injection; [`permissions()`](crate::permissions) resolves
/// it (or a fake) from the container.
#[derive(Debug, Clone, Copy, Default)]
pub struct PermissionsManager;

impl PermissionsManager {
    /// A manager.
    pub const fn new() -> Self {
        Self
    }
}

/// Re-reads the request's gate snapshot after a write, so `gate::before` sees it.
async fn written<T>(outcome: Result<T>) -> Result<T> {
    let value = outcome?;
    gate::refresh().await?;
    Ok(value)
}

#[async_trait]
impl PermissionsApi for PermissionsManager {
    async fn role(&self, name: &str) -> Result<Role> {
        written(FindOrCreateRole.execute(name).await).await
    }

    async fn find_role(&self, name: &str) -> Result<Option<Role>> {
        let mut query = Role::query().filter(Role::name.eq(name.to_owned()));
        if PermissionsConfig::current().assignments_enabled() {
            query = query.filter(Role::owner_key.eq(""));
        }
        Ok(query.order_by(Role::id.asc()).first().await?)
    }

    async fn roles(&self) -> Result<Vec<Role>> {
        let mut query = Role::query();
        if PermissionsConfig::current().assignments_enabled() {
            query = query.filter(Role::owner_key.eq(""));
        }
        Ok(query.order_by(Role::name.asc()).order_by(Role::id.asc()).get().await?)
    }

    async fn permission(&self, name: &str) -> Result<Permission> {
        written(FindOrCreatePermission.execute(name).await).await
    }

    async fn find_permission(&self, name: &str) -> Result<Option<Permission>> {
        Ok(Permission::query()
            .filter(Permission::name.eq(name.to_owned()))
            .first()
            .await?)
    }

    async fn permissions(&self) -> Result<Vec<CatalogEntry>> {
        catalog::entries().await
    }

    async fn exists(&self, name: &str) -> Result<bool> {
        catalog::exists(name).await
    }

    async fn sync_from(&self, names: Vec<String>) -> Result<SyncResult> {
        written(SyncFromEnum.execute(&names, &SyncTarget::Permissions).await).await
    }

    async fn sync_roles_from(&self, names: Vec<String>) -> Result<SyncResult> {
        written(SyncFromEnum.execute(&names, &SyncTarget::Roles).await).await
    }

    async fn prune_orphans(&self) -> Result<PrunedOrphans> {
        written(PruneOrphans.execute().await).await
    }

    async fn forget_scope(&self, scope: ModelRef) -> Result<u64> {
        written(ForgetScope.execute(&scope).await).await
    }

    async fn prune_expired(&self, ended_before: Option<Timestamp>) -> Result<u64> {
        written(PruneExpired.execute(ended_before).await).await
    }

    async fn forget_cache(&self) -> Result<()> {
        catalog::forget().await
    }

    async fn resolve_scope_using(&self, resolver: Option<ScopeResolver>) -> Result<()> {
        registered().await?.set_scope(resolver);
        Ok(())
    }

    async fn resolve_role_owner_using(&self, resolver: Option<RoleOwnerResolver>) -> Result<()> {
        registered().await?.set_role_owner(resolver);
        Ok(())
    }

    async fn owned_role(&self, owner: ModelRef, name: &str) -> Result<Role> {
        written(FindOrCreateOwnedRole.execute(&owner, name).await).await
    }

    async fn sync_owned_roles_from(&self, owner: ModelRef, names: Vec<String>) -> Result<SyncResult> {
        written(SyncFromEnum.execute(&names, &SyncTarget::OwnedRoles(owner)).await).await
    }

    async fn grant_roles(&self, holder: Holder, roles: Vec<RoleArg>, mode: GrantMode) -> Result<()> {
        written(GrantRoles.execute(&holder, &roles, mode).await).await
    }

    async fn remove_roles(&self, holder: Holder, roles: Vec<RoleArg>) -> Result<()> {
        written(RemoveRoles.execute(&holder, &roles).await).await
    }

    async fn grant_permissions(&self, holder: Holder, permissions: Vec<PermissionArg>, mode: GrantMode) -> Result<()> {
        written(GrantPermissions.execute(&holder, &permissions, mode).await).await
    }

    async fn revoke_permissions(&self, holder: Holder, permissions: Vec<PermissionArg>) -> Result<()> {
        written(RevokePermissions.execute(&holder, &permissions).await).await
    }

    async fn forget_authorization(&self, holder: Holder) -> Result<()> {
        written(ForgetAuthorization.execute(&holder).await).await
    }

    async fn grant_assigned_roles(
        &self,
        holder: Holder,
        roles: Vec<RoleArg>,
        mode: GrantMode,
        context: AssignmentContext,
    ) -> Result<()> {
        written(GrantAssignedRoles.execute(&holder, &roles, mode, context).await).await
    }

    async fn remove_assigned_roles(&self, holder: Holder, roles: Vec<RoleArg>, scope: ModelRef) -> Result<()> {
        written(RemoveAssignedRoles.execute(&holder, &roles, &scope).await).await
    }

    async fn grant_assigned_permissions(
        &self,
        holder: Holder,
        permissions: Vec<PermissionArg>,
        mode: GrantMode,
        context: AssignmentContext,
    ) -> Result<()> {
        written(
            GrantAssignedPermissions
                .execute(&holder, &permissions, mode, context)
                .await,
        )
        .await
    }

    async fn revoke_assigned_permissions(
        &self,
        holder: Holder,
        permissions: Vec<PermissionArg>,
        scope: ModelRef,
    ) -> Result<()> {
        written(RevokeAssignedPermissions.execute(&holder, &permissions, &scope).await).await
    }

    async fn forget_assigned_authorization(&self, holder: Holder, scope: ModelRef) -> Result<()> {
        written(ForgetAssignedAuthorization.execute(&holder, &scope).await).await
    }
}

async fn registered() -> Result<laravel::container::Inject<resolvers::ScopeResolvers>> {
    resolvers::current().await.ok_or_else(|| {
        PermissionsError::Framework(laravel::Error::msg(
            "The permissions resolvers need the PermissionsServiceProvider and an application.",
        ))
    })
}
