use laravel::db::col;
use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::config::PermissionsConfig;
use crate::data::{Holder, RoleArg};
use crate::error::Result;
use crate::support::catalog;
use crate::support::grants::{assert_enabled, roles_of};
use crate::support::keys::ScopeRef;
use crate::support::rows::{ROLE_ASSIGNMENTS, in_scope, of_holder};
use crate::support::scoped_roles;

/// Removes roles inside one scope: every window of every role the names can mean there (owned
/// and global). Requires assignments on.
#[derive(Debug, Clone, Copy, Default)]
pub struct RemoveAssignedRoles;

impl RemoveAssignedRoles {
    /// Removes `roles` from `holder` in `scope`.
    ///
    /// # Errors
    ///
    /// [`AssignmentsDisabled`](crate::PermissionsError::AssignmentsDisabled),
    /// [`CannotHold`](crate::PermissionsError::CannotHold), an unknown role, an unsupported key,
    /// or a database failure.
    pub async fn execute(&self, holder: &Holder, roles: &[RoleArg], scope: &ModelRef) -> Result<()> {
        assert_enabled(&PermissionsConfig::current())?;
        let key = roles_of(holder)?;
        let ids = scoped_roles::resolve(roles, Some(scope), true).await?;
        let scope = ScopeRef::of(scope)?;
        if !ids.is_empty() {
            in_scope(of_holder(ROLE_ASSIGNMENTS, holder, key), Some(&scope))
                .filter(col("role_id").is_in(ids))
                .delete()
                .await?;
        }
        catalog::forget_after_commit().await
    }
}
