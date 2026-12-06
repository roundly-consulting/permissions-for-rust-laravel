//! The catalog, its cache and its invalidation, enum syncs and the translated descriptions (the
//! PHP `CatalogTest`, `CacheInvalidationTest`, `CachePayloadTest`, `TransactionTest` and
//! `DescriptionTranslationTest`).

// Integer-keyed fixtures and PHP vectors: string-key builds run `string_keys.rs`.
#![cfg(not(any(
    feature = "uuid-keys",
    feature = "ulid-keys",
    feature = "uuid-scope-keys",
    feature = "ulid-scope-keys"
)))]

mod common;

use enums_for_rust_laravel::Helpers;
use laravel::db;
use laravel::model::create;
use laravel::testing::prelude::*;
use laravel::time::SignedDuration;
use package_toolkit_for_rust_laravel::locale;
use permissions_for_rust_laravel::{CatalogEntry, Permission, Role, enum_names, permissions};
use serde_json::Value;
use translatable_for_rust_laravel::{HasTranslations, Translations};

const KEY: &str = "permissions.cache";

async fn cached() -> laravel::Result<Option<Value>> {
    laravel::cache::manager().default_store()?.get::<Value>(KEY).await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, Helpers)]
enum PermissionName {
    #[serde(rename = "auth.users.view")]
    ViewUsers,
    #[serde(rename = "auth.users.edit")]
    EditUsers,
}

#[laravel::test(app = common::create)]
async fn the_cache_holds_only_ids_and_names(app: Application) -> laravel::Result<()> {
    let _ = &app;
    permissions().await?.permission("auth.users.view").await?;
    assert!(cached().await?.is_none(), "the write dropped it");
    assert!(permissions().await?.exists("auth.users.view").await?);
    let payload = cached().await?.expect("cached");
    let rows = payload.as_array().expect("a list");
    assert_eq!(rows.len(), 1);
    let row = rows[0].as_object().expect("a row");
    assert_eq!(row.len(), 2);
    assert_eq!(row["name"], "auth.users.view");
    assert!(row["id"].is_i64());
    Ok(())
}

#[laravel::test(app = common::create)]
async fn an_unreadable_payload_is_rebuilt(app: Application) -> laravel::Result<()> {
    let _ = &app;
    permissions().await?.permission("auth.users.view").await?;
    laravel::cache::manager()
        .default_store()?
        .put(KEY, "not-a-row-list", SignedDuration::from_secs(300))
        .await?;
    assert!(permissions().await?.exists("auth.users.view").await?);
    assert!(cached().await?.expect("cached").is_array());
    Ok(())
}

#[laravel::test(app = common::create)]
async fn every_write_of_a_row_invalidates_the_catalog(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let api = permissions().await?;
    assert_eq!(
        api.permissions().await?,
        [] as [permissions_for_rust_laravel::CatalogEntry; 0]
    );
    assert!(cached().await?.is_some());

    // A write the package didn't make (a factory, a model call) invalidates too.
    let permission = Permission::factory().create().await?;
    assert!(cached().await?.is_none());
    assert!(api.exists(&permission.name).await?);

    permission.delete().await?;
    assert!(cached().await?.is_none());
    assert_eq!(
        api.permissions().await?,
        [] as [permissions_for_rust_laravel::CatalogEntry; 0]
    );

    api.permissions().await?;
    Role::factory().create().await?;
    assert!(cached().await?.is_none(), "a role write too");

    api.permissions().await?;
    api.forget_cache().await?;
    assert!(cached().await?.is_none());
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_write_inside_a_transaction_is_seen_live_and_dropped_at_commit(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let api = permissions().await?;
    api.permissions().await?;
    db::transaction(async |_| {
        permissions().await?.permission("auth.users.view").await?;
        // This context sees its own uncommitted row; the store keeps serving the committed
        // catalog to everyone else until the commit.
        assert!(permissions().await?.exists("auth.users.view").await?);
        assert_eq!(cached().await?, Some(serde_json::json!([])));
        Ok(())
    })
    .await?;
    assert!(cached().await?.is_none());
    assert!(api.exists("auth.users.view").await?);

    // A rollback leaves nothing behind, in the database or the cache.
    let outcome: laravel::Result<()> = db::transaction(async |_| {
        permissions().await?.permission("auth.users.edit").await?;
        Err(laravel::Error::msg("roll back"))
    })
    .await;
    assert!(outcome.is_err());
    assert!(!api.exists("auth.users.edit").await?);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn it_syncs_the_catalog_from_an_enum_additively(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let api = permissions().await?;
    api.permission("legacy.keep").await?;
    assert_eq!(enum_names::<PermissionName>(), ["auth.users.view", "auth.users.edit"]);
    let result = api.sync_from(enum_names::<PermissionName>()).await?;
    assert_eq!(result.created, ["auth.users.view", "auth.users.edit"]);
    assert!(result.changed());
    let again = api.sync_from(enum_names::<PermissionName>()).await?;
    assert_eq!(again.created, [] as [std::string::String; 0]);
    assert_eq!(again.existing, ["auth.users.view", "auth.users.edit"]);
    assert!(!again.changed());
    let names: Vec<String> = api.permissions().await?.into_iter().map(|entry| entry.name).collect();
    assert_eq!(names, ["legacy.keep", "auth.users.view", "auth.users.edit"]);

    let roles = api
        .sync_roles_from(vec!["administrator".to_owned(), "editor".to_owned()])
        .await?;
    assert_eq!(roles.created, ["administrator", "editor"]);
    assert_eq!(Role::query().count().await?, 2);
    assert_eq!(
        serde_json::to_value(CatalogEntry {
            id: 1,
            name: "x".to_owned()
        })?,
        serde_json::json!({"id": 1, "name": "x"})
    );
    Ok(())
}

#[laravel::test(app = common::create)]
async fn descriptions_follow_the_locale(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let role = create!(Role {
        name: "administrator".to_owned(),
        description: Some(Translations::from_pairs([
            ("en", "Administrator"),
            ("sk", "Administrátor")
        ])?),
    })
    .await?;
    locale::set("en");
    assert_eq!(
        role.translation(Role::description).await?.as_deref(),
        Some("Administrator")
    );
    locale::set("sk");
    assert_eq!(
        role.translation(Role::description).await?.as_deref(),
        Some("Administrátor")
    );

    // The default `fallback` mode reaches the fallback locale, never another one.
    let english = create!(Permission {
        name: "auth.users.view".to_owned(),
        description: Some(Translations::from_pairs([("en", "View users")])?),
    })
    .await?;
    let slovak = create!(Permission {
        name: "auth.users.edit".to_owned(),
        description: Some(Translations::from_pairs([("sk", "Zobraziť")])?),
    })
    .await?;
    assert_eq!(
        english.translation(Permission::description).await?.as_deref(),
        Some("View users")
    );
    locale::set("de");
    assert_eq!(slovak.translation(Permission::description).await?, None);
    let none = create!(Permission {
        name: "plain".to_owned()
    })
    .await?;
    assert_eq!(none.translation(Permission::description).await?, None);
    Ok(())
}

fn fallback_any() -> Application {
    common::configure_with(&[("PERMISSIONS_DESCRIPTION_FALLBACK", "any")]).create()
}

fn fallback_none() -> Application {
    common::configure_with(&[("PERMISSIONS_DESCRIPTION_FALLBACK", "none")]).create()
}

#[laravel::test(app = fallback_any)]
async fn the_any_mode_surfaces_the_first_available_value(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let permission = create!(Permission {
        name: "auth.users.edit".to_owned(),
        description: Some(Translations::from_pairs([("sk", "Zobraziť")])?),
    })
    .await?;
    locale::set("de");
    assert_eq!(
        permission.translation(Permission::description).await?.as_deref(),
        Some("Zobraziť")
    );
    Ok(())
}

#[laravel::test(app = fallback_none)]
async fn the_none_mode_never_falls_back(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let permission = create!(Permission {
        name: "auth.users.view".to_owned(),
        description: Some(Translations::from_pairs([("en", "View users")])?),
    })
    .await?;
    locale::set("sk");
    assert_eq!(permission.translation(Permission::description).await?, None);
    Ok(())
}
