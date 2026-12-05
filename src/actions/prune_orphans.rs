use laravel::db::{self, col};

use crate::config::PermissionsConfig;
use crate::error::Result;
use crate::support::catalog;
use crate::support::grants::{MODEL_PERMISSIONS, MODEL_ROLES};
use crate::support::morphs;
use crate::support::rows::{PERMISSION_ASSIGNMENTS, ROLE_ASSIGNMENTS};

/// Deletes the rows whose holder no longer exists: the 2.0 pivots, and with assignments on, the
/// assignment rows of dead holders or dead scopes and the roles of dead owners (their links and
/// assignments cascade).
///
/// A morph name maps to its table through [`register_morph`](crate::register_morph); rows of a
/// morph no host model registered are orphaned, as PHP treats a morph that resolves to no class.
#[derive(Debug, Clone, Copy, Default)]
pub struct PruneOrphans;

impl PruneOrphans {
    /// Prunes; how many rows went.
    ///
    /// # Errors
    ///
    /// A database failure.
    pub async fn execute(&self) -> Result<u64> {
        let mut deleted = 0;
        for table in [MODEL_ROLES, MODEL_PERMISSIONS] {
            deleted += prune(table, "model_type", "model_id").await?;
        }
        if !PermissionsConfig::current().assignments_enabled() {
            return Ok(deleted);
        }
        for table in [ROLE_ASSIGNMENTS, PERMISSION_ASSIGNMENTS] {
            deleted += prune(table, "model_type", "model_id").await?;
            deleted += prune(table, "scope_type", "scope_id").await?;
        }
        let roles = prune("roles", "owner_type", "owner_id").await?;
        if roles > 0 {
            catalog::forget_after_commit().await?;
        }
        Ok(deleted + roles)
    }
}

async fn prune(table: &'static str, type_column: &'static str, id_column: &'static str) -> Result<u64> {
    let mut deleted = 0;
    // A null scope or owner is unscoped or global, never orphaned.
    let types: Vec<String> = db::table(table)
        .filter(col(type_column).is_not_null())
        .distinct()
        .pluck(type_column)
        .await?;
    let registered = morphs::registered().await;
    for kind in types {
        let rows = db::table(table).filter(col(type_column).eq(kind.clone()));
        deleted += match registered.get(&kind) {
            None => rows.delete().await?,
            Some((host, key)) => {
                rows.filter(col(id_column).is_not_in(db::table(*host).select([*key])))
                    .delete()
                    .await?
            }
        };
    }
    Ok(deleted)
}
