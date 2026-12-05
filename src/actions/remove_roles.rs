use laravel::db::{self, col};

use crate::config::PermissionsConfig;
use crate::data::{Holder, RoleArg};
use crate::error::{PermissionsError, Result};
use crate::support::catalog;
use crate::support::grants::{resolve_roles, roles_of};
use crate::support::pivot::Pivot;
use crate::support::rows::{ROLE_ASSIGNMENTS, in_scope, of_holder};

/// Removes global roles: the 2.0 links and (with assignments on) every unscoped window of them.
/// Scoped grants stay with their scope.
#[derive(Debug, Clone, Copy, Default)]
pub struct RemoveRoles;

impl RemoveRoles {
    /// Removes `roles` from `holder`.
    ///
    /// # Errors
    ///
    /// As [`GrantRoles`](super::GrantRoles).
    pub async fn execute(&self, holder: &Holder, roles: &[RoleArg]) -> Result<()> {
        let config = PermissionsConfig::current();
        let key = roles_of(holder)?;
        let ids = resolve_roles(roles, &config).await?;
        let pivot = Pivot::roles(holder, key);
        db::transaction(async |_| {
            pivot.detach(&ids).await?;
            if config.assignments_enabled() && !ids.is_empty() {
                in_scope(of_holder(ROLE_ASSIGNMENTS, holder, key), None)
                    .filter(col("role_id").is_in(ids.clone()))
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
