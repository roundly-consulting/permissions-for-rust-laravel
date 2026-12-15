use laravel::db;

use crate::config::PermissionsConfig;
use crate::data::{Holder, RoleArg};
use crate::enums::GrantMode;
use crate::error::{PermissionsError, Result};
use crate::support::catalog;
use crate::support::grants::{resolve_roles, roles_of};
use crate::support::pivot::Pivot;
use crate::support::rows::{ROLE_ASSIGNMENTS, in_scope, lock_holder, of_holder};

/// Grants global roles through the 2.0 pivot: additively, or as the complete set.
#[derive(Debug, Clone, Copy, Default)]
pub struct GrantRoles;

impl GrantRoles {
    /// Grants `roles` to `holder`. Authoritative, the set also replaces the holder's unscoped
    /// assignment rows (with assignments on); scoped rows belong to their scope's own sync.
    ///
    /// # Errors
    ///
    /// [`CannotHold`](PermissionsError::CannotHold) for a holder without roles, an unknown or
    /// owned role, an unsupported key, or a database failure.
    pub async fn execute(&self, holder: &Holder, roles: &[RoleArg], mode: GrantMode) -> Result<()> {
        let config = PermissionsConfig::current();
        let key = roles_of(holder)?;
        let ids = resolve_roles(roles, &config).await?;
        let pivot = Pivot::roles(holder, key);
        if mode.detaches() {
            // One transaction, so a concurrent check never sees the empty mid-sync set; the
            // holder's row lock serializes two syncs (each would otherwise keep its own set).
            db::transaction(async |_| {
                lock_holder(holder, key).await?;
                pivot.sync(&ids).await?;
                if config.assignments_enabled() {
                    in_scope(of_holder(ROLE_ASSIGNMENTS, holder, key), None)
                        .delete()
                        .await?;
                }
                Ok(())
            })
            .await
            .map_err(PermissionsError::lift)?;
        } else {
            pivot.attach(&ids).await?;
        }
        catalog::forget_after_commit().await
    }
}
