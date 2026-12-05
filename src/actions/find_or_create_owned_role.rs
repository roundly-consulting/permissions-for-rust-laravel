use laravel::model::create;
use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::config::PermissionsConfig;
use crate::error::Result;
use crate::models::Role;
use crate::support::grants::assert_enabled;
use crate::support::keys::ScopeRef;

/// Finds or creates the role `name` that `owner` (a tenant, a team) defines for itself.
/// Requires assignments on.
#[derive(Debug, Clone, Copy, Default)]
pub struct FindOrCreateOwnedRole;

impl FindOrCreateOwnedRole {
    /// The owner's role named `name`.
    ///
    /// # Errors
    ///
    /// [`AssignmentsDisabled`](crate::PermissionsError::AssignmentsDisabled),
    /// [`UnsupportedKey`](crate::PermissionsError::UnsupportedKey), or a database failure.
    pub async fn execute(&self, owner: &ModelRef, name: &str) -> Result<Role> {
        assert_enabled(&PermissionsConfig::current())?;
        let owner = ScopeRef::of(owner)?;
        let name = name.to_owned();
        let owner_type = owner.kind.clone();
        let owner_id = owner.id;
        Ok(Role::first_or_create(
            Role::owner_key.eq(owner.owner_key()) & Role::name.eq(name),
            create!(Role {
                owner_type: Some(owner_type),
                owner_id: Some(owner_id),
                ..
            }),
        )
        .await?)
    }
}
