use laravel::model::create;

use crate::error::Result;
use crate::models::Role;

/// Finds or creates the global role (`owner_key` `""`) of a name.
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
        // Always the global one (`owner_key` `""`), as PHP's `createOrFirst` inserts it: with
        // assignments off, a leftover owned row of the name must not be handed out (and changed).
        let role = Role::first_or_create(Role::name.eq(name) & Role::owner_key.eq(""), create!(Role { .. })).await?;
        Ok(role)
    }
}
