use laravel::model::{Faker, IntoCreate, create, factory, model};
use laravel::time::Timestamp;
use translatable_for_rust_laravel::{FallbackMode, HasTranslations, TranslatableColumn, Translations};

use crate::config::PermissionsConfig;

/// A permission in the catalog (`permissions`): a unique name and a translatable description.
///
/// Write through [`permissions()`](crate::permissions)`.permission(..)` or a factory; every write
/// of the row invalidates the cached catalog (after the surrounding transaction commits).
#[model]
pub struct Permission {
    /// The key.
    pub id: i64,
    /// The unique name, such as `posts.edit`.
    pub name: String,
    /// The per-locale description (`{"en": "Edit posts"}`); read it with
    /// [`HasTranslations::translation`].
    pub description: Option<Translations>,
    /// When the row was created.
    pub created_at: Option<Timestamp>,
    /// When it last changed.
    pub updated_at: Option<Timestamp>,
}

impl HasTranslations for Permission {
    fn translatable() -> Vec<TranslatableColumn<Self>> {
        vec![Self::description.into()]
    }

    fn translatable_fallback_mode() -> Option<FallbackMode> {
        Some(PermissionsConfig::current().description_fallback)
    }
}

/// Builds permissions: `permission-<two words>`, no description.
#[factory(Permission)]
pub struct PermissionFactory;

impl PermissionFactory {
    fn definition(fake: &mut Faker) -> impl IntoCreate<Permission> {
        create!(Permission {
            name: format!("permission-{}-{}", fake.slug(), fake.number(1_i64..=1_000_000_000)),
        })
    }
}
