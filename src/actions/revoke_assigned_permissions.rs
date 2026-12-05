use laravel::db::col;
use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::config::PermissionsConfig;
use crate::data::{Holder, PermissionArg};
use crate::error::Result;
use crate::support::catalog;
use crate::support::grants::{assert_enabled, resolve_permissions, roles_of};
use crate::support::keys::ScopeRef;
use crate::support::rows::{PERMISSION_ASSIGNMENTS, in_scope, of_holder};

/// Revokes direct permissions inside one scope: every window of them there. Requires
/// assignments on.
#[derive(Debug, Clone, Copy, Default)]
pub struct RevokeAssignedPermissions;

impl RevokeAssignedPermissions {
    /// Revokes `permissions` from `holder` in `scope`.
    ///
    /// # Errors
    ///
    /// [`AssignmentsDisabled`](crate::PermissionsError::AssignmentsDisabled),
    /// [`CannotHold`](crate::PermissionsError::CannotHold), an unknown permission, an
    /// unsupported key, or a database failure.
    pub async fn execute(&self, holder: &Holder, permissions: &[PermissionArg], scope: &ModelRef) -> Result<()> {
        assert_enabled(&PermissionsConfig::current())?;
        let key = roles_of(holder)?;
        let ids = resolve_permissions(permissions).await?;
        let scope = ScopeRef::of(scope)?;
        if !ids.is_empty() {
            in_scope(of_holder(PERMISSION_ASSIGNMENTS, holder, key), Some(&scope))
                .filter(col("permission_id").is_in(ids))
                .delete()
                .await?;
        }
        catalog::forget_after_commit().await
    }
}
