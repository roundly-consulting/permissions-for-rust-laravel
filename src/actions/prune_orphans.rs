use std::collections::BTreeMap;

use laravel::db::{self, col};

use crate::config::PermissionsConfig;
use crate::data::{PrunedOrphans, SkippedMorph};
use crate::error::Result;
use crate::support::catalog;
use crate::support::grants::{MODEL_PERMISSIONS, MODEL_ROLES};
use crate::support::morphs;
use crate::support::rows::{PERMISSION_ASSIGNMENTS, ROLE_ASSIGNMENTS};

/// Deletes the rows whose holder no longer exists: the 2.0 pivots, and with assignments on, the
/// assignment rows of dead holders or dead scopes and the roles of dead owners (their links and
/// assignments cascade).
///
/// A morph name maps to its table through [`register_morph`](crate::register_morph). Rows of a
/// morph nothing registered are kept and reported in [`PrunedOrphans::skipped`]: Rust can't tell
/// a morph whose model is gone from one the host simply didn't register, and PHP keeps every row
/// whose type still resolves to a model.
#[derive(Debug, Clone, Copy, Default)]
pub struct PruneOrphans;

impl PruneOrphans {
    /// Prunes; what went and what was kept for an unregistered morph.
    ///
    /// # Errors
    ///
    /// A database failure.
    pub async fn execute(&self) -> Result<PrunedOrphans> {
        let mut pruning = Pruning::default();
        for table in [MODEL_ROLES, MODEL_PERMISSIONS] {
            pruning.table(table, "model_type", "model_id").await?;
        }
        if PermissionsConfig::current().assignments_enabled() {
            for table in [ROLE_ASSIGNMENTS, PERMISSION_ASSIGNMENTS] {
                pruning.table(table, "model_type", "model_id").await?;
                pruning.table(table, "scope_type", "scope_id").await?;
            }
            let before = pruning.deleted;
            pruning.table("roles", "owner_type", "owner_id").await?;
            if pruning.deleted > before {
                catalog::forget_after_commit().await?;
            }
        }
        Ok(PrunedOrphans {
            deleted: pruning.deleted,
            skipped: pruning
                .skipped
                .into_iter()
                .map(|(morph, rows)| SkippedMorph { morph, rows })
                .collect(),
        })
    }
}

#[derive(Default)]
struct Pruning {
    deleted: u64,
    skipped: BTreeMap<String, u64>,
}

impl Pruning {
    async fn table(&mut self, table: &'static str, type_column: &'static str, id_column: &'static str) -> Result<()> {
        // A null scope or owner is unscoped or global, never orphaned.
        let types: Vec<String> = db::table(table)
            .filter(col(type_column).is_not_null())
            .distinct()
            .pluck(type_column)
            .await?;
        let registered = morphs::registered().await;
        for kind in types {
            let rows = db::table(table).filter(col(type_column).eq(kind.clone()));
            match registered.get(&kind) {
                None => *self.skipped.entry(kind).or_default() += rows.count().await?,
                Some((host, key)) => {
                    self.deleted += rows
                        .filter(col(id_column).is_not_in(db::table(*host).select([*key])))
                        .delete()
                        .await?;
                }
            }
        }
        Ok(())
    }
}
