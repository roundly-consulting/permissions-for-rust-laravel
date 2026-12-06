use laravel::db::{self, col};

use crate::config::PermissionsConfig;
use crate::data::{Holder, PermissionArg};
use crate::error::{PermissionsError, Result};
use crate::support::catalog;
use crate::support::grants::{permissions_of, resolve_permissions, roles_of};
use crate::support::pivot::Pivot;
use crate::support::rows::{PERMISSION_ASSIGNMENTS, in_scope, of_holder};

/// Revokes direct permissions: the 2.0 links and (with assignments on) every unscoped window of
/// them. Scoped grants stay with their scope.
#[derive(Debug, Clone, Copy, Default)]
pub struct RevokePermissions;

impl RevokePermissions {
    /// Revokes `permissions` from `holder`.
    ///
    /// # Errors
    ///
    /// As [`GrantPermissions`](super::GrantPermissions).
    pub async fn execute(&self, holder: &Holder, permissions: &[PermissionArg]) -> Result<()> {
        let config = PermissionsConfig::current();
        let key = permissions_of(holder)?;
        let ids = resolve_permissions(permissions).await?;
        let pivot = Pivot::permissions(holder, key);
        let clears_assignments = config.assignments_enabled() && holder.holds_roles();
        // The holder's own key: assignment rows belong to role holders only.
        let assigned = clears_assignments.then(|| roles_of(holder)).transpose()?;
        db::transaction(async |_| {
            pivot.detach(&ids).await?;
            if let Some(key) = assigned.filter(|_| !ids.is_empty()) {
                in_scope(of_holder(PERMISSION_ASSIGNMENTS, holder, key), None)
                    .filter(col("permission_id").is_in(ids.clone()))
                    .delete()
                    .await?;
            }
            Ok(())
        })
        .await
        .map_err(PermissionsError::lift)?;
        catalog::forget_after_commit().await
    }
}
