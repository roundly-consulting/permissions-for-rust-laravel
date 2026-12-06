use laravel::model::{Faker, IntoCreate, create, factory, model};
use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::reference::ModelRef;
use translatable_for_rust_laravel::{FallbackMode, HasTranslations, TranslatableColumn, Translations};

use crate::config::PermissionsConfig;

/// A role (`roles`): a name, a translatable description and, with assignments on, an optional
/// owner (a tenant, a team) that defines it for itself.
///
/// The owner's morph name (`owner_type`, and `owner_key`, which embeds it) never serializes, as
/// the PHP twin hides them.
#[model]
pub struct Role {
    /// The key.
    pub id: i64,
    /// The name, unique per owner, such as `editor`.
    pub name: String,
    /// The per-locale description; read it with [`HasTranslations::translation`].
    pub description: Option<Translations>,
    /// When the row was created.
    pub created_at: Option<Timestamp>,
    /// When it last changed.
    pub updated_at: Option<Timestamp>,
    /// The owner's morph name; `None` for a global role.
    #[serde(skip)]
    pub owner_type: Option<String>,
    /// The owner's key; `None` for a global role.
    pub owner_id: Option<crate::keys::ScopeKey>,
    /// `""` for a global role, `"<morph>:<key>"` for an owned one.
    #[serde(skip)]
    #[default]
    pub owner_key: String,
}

impl Role {
    /// Whether an owner defines this role for itself (rather than a global role).
    pub fn is_owned(&self) -> bool {
        !self.owner_key.is_empty()
    }

    /// The owner, `None` for a global role.
    pub fn owner(&self) -> Option<ModelRef> {
        let id = self.owner_id.as_ref()?;
        Some(ModelRef::new(
            self.owner_type.clone()?,
            crate::keys::to_ref(id, crate::keys::scope_key_type()),
        ))
    }
}

impl HasTranslations for Role {
    fn translatable() -> Vec<TranslatableColumn<Self>> {
        vec![Self::description.into()]
    }

    fn translatable_fallback_mode() -> Option<FallbackMode> {
        Some(PermissionsConfig::current().description_fallback)
    }
}

/// Builds global roles: `role-<words>`, no description.
#[factory(Role)]
pub struct RoleFactory;

impl RoleFactory {
    fn definition(fake: &mut Faker) -> impl IntoCreate<Role> {
        create!(Role {
            name: format!("role-{}-{}", fake.slug(), fake.number(1_i64..=1_000_000_000)),
        })
    }
}

impl Role {
    /// The handle of this role's permissions (the PHP `Role` with `HasPermissions`).
    pub fn grants(&self) -> crate::HolderGrants {
        crate::grants(self)
    }

    /// Additively gives this role permissions.
    ///
    /// # Errors
    ///
    /// An unknown permission, or a database failure.
    pub async fn give_permission_to<I>(&self, permissions: I) -> crate::Result<()>
    where
        I: IntoIterator,
        I::Item: Into<crate::PermissionArg>,
    {
        self.grants().give_permission_to(permissions).await
    }

    /// Revokes permissions from this role.
    ///
    /// # Errors
    ///
    /// An unknown permission, or a database failure.
    pub async fn revoke_permission_to<I>(&self, permissions: I) -> crate::Result<()>
    where
        I: IntoIterator,
        I::Item: Into<crate::PermissionArg>,
    {
        self.grants().revoke_permission_to(permissions).await
    }

    /// Makes `permissions` this role's complete set.
    ///
    /// # Errors
    ///
    /// An unknown permission, or a database failure.
    pub async fn sync_permissions<I>(&self, permissions: I) -> crate::Result<()>
    where
        I: IntoIterator,
        I::Item: Into<crate::PermissionArg>,
    {
        self.grants().sync_permissions(permissions).await
    }

    /// Whether this role carries the permission.
    ///
    /// # Errors
    ///
    /// A database failure.
    pub async fn has_permission_to(&self, permission: impl Into<crate::PermissionArg>) -> crate::Result<bool> {
        self.grants().has_permission_to(permission).await
    }

    /// The names of the permissions this role carries.
    ///
    /// # Errors
    ///
    /// A database failure.
    pub async fn permission_names(&self) -> crate::Result<Vec<String>> {
        self.grants().permission_names().await
    }
}
