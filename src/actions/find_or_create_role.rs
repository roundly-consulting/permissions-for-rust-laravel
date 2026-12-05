use laravel::model::create;

use crate::config::PermissionsConfig;
use crate::error::Result;
use crate::models::Role;

/// Finds or creates a role by name: with assignments on, the global one (`owner_key` `""`).
#[derive(Debug, Clone, Copy, Default)]
pub struct FindOrCreateRole;

impl FindOrCreateRole {
    /// The role named `name`.
    ///
    /// # Errors
    ///
    /// A database failure.
    pub async fn execute(&self, name: &str) -> Result<Role> {
        let name = name.to_owned();
        let role = if PermissionsConfig::current().assignments_enabled() {
            Role::first_or_create(Role::name.eq(name) & Role::owner_key.eq(""), create!(Role { .. })).await?
        } else {
            Role::first_or_create(Role::name.eq(name), create!(Role { .. })).await?
        };
        Ok(role)
    }
}
