use laravel::model::create;

use crate::error::Result;
use crate::models::Permission;

/// Finds or creates a permission by name; a racing create resolves to the winner's row.
#[derive(Debug, Clone, Copy, Default)]
pub struct FindOrCreatePermission;

impl FindOrCreatePermission {
    /// The permission named `name`.
    ///
    /// # Errors
    ///
    /// A database failure.
    pub async fn execute(&self, name: &str) -> Result<Permission> {
        let name = name.to_owned();
        Ok(Permission::first_or_create(Permission::name.eq(name), create!(Permission { .. })).await?)
    }
}
