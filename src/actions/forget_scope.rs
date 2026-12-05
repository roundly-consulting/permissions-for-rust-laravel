use laravel::db;
use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::config::PermissionsConfig;
use crate::error::{PermissionsError, Result};
use crate::models::Role;
use crate::support::catalog;
use crate::support::grants::assert_enabled;
use crate::support::keys::ScopeRef;
use crate::support::rows::{PERMISSION_ASSIGNMENTS, ROLE_ASSIGNMENTS, in_scope};

/// Deletes every assignment made in a scope and every role it owns (their permission links and
/// assignments cascade). Call it when the scope model is deleted. Requires assignments on.
#[derive(Debug, Clone, Copy, Default)]
pub struct ForgetScope;

impl ForgetScope {
    /// Forgets `scope`; how many rows went.
    ///
    /// # Errors
    ///
    /// [`AssignmentsDisabled`](PermissionsError::AssignmentsDisabled), an unsupported key, or a
    /// database failure.
    pub async fn execute(&self, scope: &ModelRef) -> Result<u64> {
        assert_enabled(&PermissionsConfig::current())?;
        let scope = ScopeRef::of(scope)?;
        let deleted = db::transaction(async |_| {
            let mut deleted = in_scope(db::table(ROLE_ASSIGNMENTS), Some(&scope)).delete().await?
                + in_scope(db::table(PERMISSION_ASSIGNMENTS), Some(&scope))
                    .delete()
                    .await?;
            // One by one, as models: their deleted events invalidate the catalog, and the
            // database cascades their links and assignments.
            for role in Role::query()
                .filter(Role::owner_key.eq(scope.owner_key()))
                .get()
                .await?
            {
                role.delete().await?;
                deleted += 1;
            }
            Ok(deleted)
        })
        .await
        .map_err(PermissionsError::lift)?;
        catalog::forget_after_commit().await?;
        Ok(deleted)
    }
}
