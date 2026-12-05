use laravel::model::create;
use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::config::PermissionsConfig;
use crate::data::SyncResult;
use crate::error::Result;
use crate::models::{Permission, Role};
use crate::support::grants::assert_enabled;
use crate::support::keys::ScopeRef;

/// What a catalog sync registers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncTarget {
    /// Permissions.
    Permissions,
    /// Global roles.
    Roles,
    /// The roles this owner defines (assignments on).
    OwnedRoles(ModelRef),
}

/// Registers one row per name (an enum's values): additive, rows the list doesn't name are
/// never touched (the PHP `SyncFromEnum`).
#[derive(Debug, Clone, Copy, Default)]
pub struct SyncFromEnum;

impl SyncFromEnum {
    /// Registers each of `names` as `target`.
    ///
    /// # Errors
    ///
    /// [`AssignmentsDisabled`](crate::PermissionsError::AssignmentsDisabled) for owned roles
    /// while assignments are off, an unsupported owner key, or a database failure.
    pub async fn execute(&self, names: &[String], target: &SyncTarget) -> Result<SyncResult> {
        let config = PermissionsConfig::current();
        let mut ordered: Vec<String> = Vec::new();
        for name in names {
            if !ordered.contains(name) {
                ordered.push(name.clone());
            }
        }
        let owner = match target {
            SyncTarget::OwnedRoles(owner) => {
                assert_enabled(&config)?;
                Some(ScopeRef::of(owner)?)
            }
            SyncTarget::Permissions | SyncTarget::Roles => None,
        };

        let registered: Vec<String> = match target {
            SyncTarget::Permissions => {
                Permission::query()
                    .filter(Permission::name.is_in(ordered.clone()))
                    .pluck(Permission::name)
                    .await?
            }
            SyncTarget::Roles | SyncTarget::OwnedRoles(_) => {
                let mut query = Role::query().filter(Role::name.is_in(ordered.clone()));
                if let Some(owner) = &owner {
                    query = query.filter(Role::owner_key.eq(owner.owner_key()));
                } else if config.assignments_enabled() {
                    query = query.filter(Role::owner_key.eq(""));
                }
                query.pluck(Role::name).await?
            }
        };

        let mut created = Vec::new();
        for name in ordered.iter().filter(|name| !registered.contains(name)) {
            let was_created = match (target, &owner) {
                (SyncTarget::Permissions, _) => {
                    Permission::first_or_create(Permission::name.eq(name.clone()), create!(Permission { .. }))
                        .found_or_created()
                        .await?
                        .was_created()
                }
                (_, Some(owner)) => Role::first_or_create(
                    Role::owner_key.eq(owner.owner_key()) & Role::name.eq(name.clone()),
                    create!(Role {
                        owner_type: Some(owner.kind.clone()),
                        owner_id: Some(owner.id),
                        ..
                    }),
                )
                .found_or_created()
                .await?
                .was_created(),
                (_, None) if config.assignments_enabled() => Role::first_or_create(
                    Role::name.eq(name.clone()) & Role::owner_key.eq(""),
                    create!(Role { .. }),
                )
                .found_or_created()
                .await?
                .was_created(),
                (_, None) => Role::first_or_create(Role::name.eq(name.clone()), create!(Role { .. }))
                    .found_or_created()
                    .await?
                    .was_created(),
            };
            if was_created {
                created.push(name.clone());
            }
        }
        let existing = ordered.iter().filter(|name| !created.contains(name)).cloned().collect();
        Ok(SyncResult { created, existing })
    }
}
