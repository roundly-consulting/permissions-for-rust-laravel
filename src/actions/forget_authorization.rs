use laravel::db;

use crate::config::PermissionsConfig;
use crate::data::Holder;
use crate::error::{PermissionsError, Result};
use crate::support::catalog;
use crate::support::grants::roles_of;
use crate::support::keys::HolderKey;
use crate::support::pivot::Pivot;
use crate::support::rows::{PERMISSION_ASSIGNMENTS, ROLE_ASSIGNMENTS, of_holder};

/// Detaches every role and direct permission of a holder and (with assignments on) every
/// assignment row in every scope, so a record that reuses the key inherits nothing. Call it
/// when the holder is deleted: the morph columns have no foreign key.
#[derive(Debug, Clone, Copy, Default)]
pub struct ForgetAuthorization;

impl ForgetAuthorization {
    /// Forgets everything `holder` was granted.
    ///
    /// # Errors
    ///
    /// [`CannotHold`](PermissionsError::CannotHold) for a holder without roles, an unsupported
    /// key, or a database failure.
    pub async fn execute(&self, holder: &Holder) -> Result<()> {
        let config = PermissionsConfig::current();
        let key = roles_of(holder)?;
        db::transaction(async |_| {
            Pivot::roles(holder, key).detach_all().await?;
            Pivot::permissions(holder, HolderKey::Model(key)).detach_all().await?;
            if config.assignments_enabled() {
                of_holder(ROLE_ASSIGNMENTS, holder, key).delete().await?;
                of_holder(PERMISSION_ASSIGNMENTS, holder, key).delete().await?;
            }
            Ok(())
        })
        .await
        .map_err(PermissionsError::lift)?;
        catalog::forget_after_commit().await
    }
}
