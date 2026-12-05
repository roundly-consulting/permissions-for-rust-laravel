use laravel::db;
use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::config::PermissionsConfig;
use crate::data::Holder;
use crate::error::{PermissionsError, Result};
use crate::support::catalog;
use crate::support::grants::{assert_enabled, roles_of};
use crate::support::keys::ScopeRef;
use crate::support::rows::{PERMISSION_ASSIGNMENTS, ROLE_ASSIGNMENTS, in_scope, of_holder};

/// Deletes every assignment row of a holder inside one scope. Requires assignments on.
#[derive(Debug, Clone, Copy, Default)]
pub struct ForgetAssignedAuthorization;

impl ForgetAssignedAuthorization {
    /// Forgets what `holder` was granted in `scope`.
    ///
    /// # Errors
    ///
    /// [`AssignmentsDisabled`](PermissionsError::AssignmentsDisabled),
    /// [`CannotHold`](PermissionsError::CannotHold), an unsupported key, or a database failure.
    pub async fn execute(&self, holder: &Holder, scope: &ModelRef) -> Result<()> {
        assert_enabled(&PermissionsConfig::current())?;
        let key = roles_of(holder)?;
        let scope = ScopeRef::of(scope)?;
        db::transaction(async |_| {
            in_scope(of_holder(ROLE_ASSIGNMENTS, holder, key), Some(&scope))
                .delete()
                .await?;
            in_scope(of_holder(PERMISSION_ASSIGNMENTS, holder, key), Some(&scope))
                .delete()
                .await?;
            Ok(())
        })
        .await
        .map_err(PermissionsError::lift)?;
        catalog::forget_after_commit().await
    }
}
