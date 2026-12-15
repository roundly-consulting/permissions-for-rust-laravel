use laravel::db;

use crate::config::PermissionsConfig;
use crate::data::{Holder, PermissionArg};
use crate::enums::GrantMode;
use crate::error::{PermissionsError, Result};
use crate::support::catalog;
use crate::support::grants::{permissions_of, resolve_permissions, roles_of};
use crate::support::pivot::Pivot;
use crate::support::rows::{PERMISSION_ASSIGNMENTS, in_scope, lock_permission_holder, of_holder};

/// Grants direct permissions through the 2.0 pivot (`permission_role` for a role): additively,
/// or as the complete set.
#[derive(Debug, Clone, Copy, Default)]
pub struct GrantPermissions;

impl GrantPermissions {
    /// Grants `permissions` to `holder`. Authoritative, the set also replaces a role holder's
    /// unscoped permission rows (with assignments on).
    ///
    /// # Errors
    ///
    /// An unknown permission, an unsupported key, or a database failure.
    pub async fn execute(&self, holder: &Holder, permissions: &[PermissionArg], mode: GrantMode) -> Result<()> {
        let config = PermissionsConfig::current();
        let key = permissions_of(holder)?;
        let ids = resolve_permissions(permissions).await?;
        let pivot = Pivot::permissions(holder, key);
        let clears_assignments = mode.detaches() && config.assignments_enabled() && holder.holds_roles();
        // The holder's own key: assignment rows belong to role holders only.
        let assigned = clears_assignments.then(|| roles_of(holder)).transpose()?;
        // One transaction, so a concurrent check never sees the empty mid-sync set.
        db::transaction(async |_| {
            if mode.detaches() {
                // Serializes two authoritative syncs, which would otherwise both keep their set.
                lock_permission_holder(holder, key).await?;
                pivot.sync(&ids).await?;
            } else {
                pivot.attach(&ids).await?;
            }
            if let Some(key) = assigned {
                in_scope(of_holder(PERMISSION_ASSIGNMENTS, holder, key), None)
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
