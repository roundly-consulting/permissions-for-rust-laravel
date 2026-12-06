use laravel::db::{self, col};

use crate::config::PermissionsConfig;
use crate::data::{AssignmentContext, Holder, PermissionArg};
use crate::enums::GrantMode;
use crate::error::{PermissionsError, Result};
use crate::support::catalog;
use crate::support::grants::resolve_permissions;
use crate::support::grants::{assert_enabled, roles_of};
use crate::support::keys::{HolderKey, ScopeRef};
use crate::support::pivot::Pivot;
use crate::support::rows::{
    PERMISSION_ASSIGNMENTS, assert_writable, build, in_scope, lock_holder, normalize, of_holder,
};

/// Grants direct permissions in a scope and/or a window: one idempotent row per permission, keyed by its
/// fingerprint. Authoritative, it replaces the holder's rows in that scope (unscoped: the 2.0
/// direct permissions too). Requires assignments on.
#[derive(Debug, Clone, Copy, Default)]
pub struct GrantAssignedPermissions;

impl GrantAssignedPermissions {
    /// Grants `permissions` to `holder` in `context`.
    ///
    /// # Errors
    ///
    /// [`AssignmentsDisabled`](PermissionsError::AssignmentsDisabled),
    /// [`CannotHold`](PermissionsError::CannotHold), an invalid or ended window, an unknown
    /// permission, an unsupported key, or a database failure.
    pub async fn execute(
        &self,
        holder: &Holder,
        permissions: &[PermissionArg],
        mode: GrantMode,
        context: AssignmentContext,
    ) -> Result<()> {
        assert_enabled(&PermissionsConfig::current())?;
        let key = roles_of(holder)?;
        let context = normalize(context);
        assert_writable(&context)?;
        let ids = resolve_permissions(permissions).await?;
        let scope = context.scope.as_ref().map(ScopeRef::of).transpose()?;
        let rows = build(holder, key, "permission_id", &ids, scope.as_ref(), &context);
        db::transaction(async |_| {
            if mode.detaches() {
                lock_holder(holder, key).await?;
                let keep: Vec<String> = rows.iter().map(|(print, _)| print.clone()).collect();
                in_scope(of_holder(PERMISSION_ASSIGNMENTS, holder, key), scope.as_ref())
                    .filter(col("fingerprint").is_not_in(keep))
                    .delete()
                    .await?;
                if scope.is_none() {
                    Pivot::permissions(holder, HolderKey::Model(key)).detach_all().await?;
                }
            }
            if !rows.is_empty() {
                let values: Vec<_> = rows.iter().map(|(_, row)| row.clone()).collect();
                db::table(PERMISSION_ASSIGNMENTS)
                    .upsert(values, ["fingerprint"], ["updated_at"])
                    .await?;
            }
            Ok(())
        })
        .await
        .map_err(PermissionsError::lift)?;
        catalog::forget_after_commit().await
    }
}
