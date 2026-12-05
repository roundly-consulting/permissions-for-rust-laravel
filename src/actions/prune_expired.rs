use laravel::db::{self, col};
use laravel::time::Timestamp;

use crate::config::PermissionsConfig;
use crate::error::Result;
use crate::support::grants::assert_enabled;
use crate::support::rows::{PERMISSION_ASSIGNMENTS, ROLE_ASSIGNMENTS};
use crate::support::time::{now, wall};

/// Deletes assignment rows whose window ended at or before a moment (default now): table
/// hygiene, never needed for correctness. Requires assignments on.
#[derive(Debug, Clone, Copy, Default)]
pub struct PruneExpired;

impl PruneExpired {
    /// Prunes rows that ended at or before `ended_before`; how many went.
    ///
    /// # Errors
    ///
    /// [`AssignmentsDisabled`](crate::PermissionsError::AssignmentsDisabled), or a database
    /// failure.
    pub async fn execute(&self, ended_before: Option<Timestamp>) -> Result<u64> {
        assert_enabled(&PermissionsConfig::current())?;
        let cutoff = wall(ended_before.unwrap_or_else(now));
        let mut deleted = 0;
        for table in [ROLE_ASSIGNMENTS, PERMISSION_ASSIGNMENTS] {
            deleted += db::table(table)
                .filter(col("valid_until").is_not_null())
                .filter(col("valid_until").le(cutoff))
                .delete()
                .await?;
        }
        Ok(deleted)
    }
}
