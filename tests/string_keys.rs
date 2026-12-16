//! Holders keyed by UUID or ULID (`PERMISSIONS_KEY_TYPE`, the `uuid-keys` / `ulid-keys` feature)
//! and scopes or role owners keyed by UUID or ULID (`PERMISSIONS_SCOPE_KEY_TYPE`, the
//! `uuid-scope-keys` / `ulid-scope-keys` feature), alone or together:
//! `cargo test --features sqlite,uuid-keys,uuid-scope-keys --test string_keys`. The fixture
//! models are keyed the way the build stores.

#![cfg(any(
    feature = "uuid-keys",
    feature = "ulid-keys",
    feature = "uuid-scope-keys",
    feature = "ulid-scope-keys"
))]

mod common;

use common::of;
use laravel::db;
use laravel::testing::prelude::*;
use package_toolkit_for_rust_laravel::reference::{ModelRef, RefKey};
use permissions_for_rust_laravel::{
    HasRoles, Holder, HostKey, PermissionsError, ScopeKey, grants, host_key_type, owner, permissions, scope_key_type,
};

async fn seed() -> laravel::Result<()> {
    let api = permissions().await?;
    for name in ["posts.edit", "posts.view"] {
        api.permission(name).await?;
    }
    api.role("editor")
        .await?
        .give_permission_to(["posts.edit", "posts.view"])
        .await?;
    api.role("viewer").await?.give_permission_to(["posts.view"]).await?;
    Ok(())
}

/// Spellings of `key` that a build storing `key_type` must refuse: another type, another case,
/// padding.
fn other_spellings(key: &str, key_type: &str) -> Vec<ModelRef> {
    let kind = "user";
    match key_type {
        "bigint" => vec![
            ModelRef::new(kind, format!("0{key}")),
            ModelRef::new(kind, format!("+{key}")),
            ModelRef::new(kind, "0193b6a2-6f1e-7c3a-9d2b-4c5e6f708192"),
        ],
        _ => vec![
            ModelRef::new(kind, 5_i64),
            ModelRef::new(kind, "5"),
            ModelRef::new(kind, key.to_uppercase()),
            ModelRef::new(kind, format!(" {key}")),
        ],
    }
}

fn described(key_type: &str) -> &'static str {
    match key_type {
        "uuid" => "UUID",
        "ulid" => "ULID",
        _ => "integer",
    }
}

#[laravel::test(app = common::create_assignments)]
async fn string_keyed_holders_and_scopes_grant_check_and_store_their_keys(_app: Application) -> laravel::Result<()> {
    seed().await?;
    let user = common::user("ada").await?;
    let (a, b) = (common::project("A", None).await?, common::project("B", None).await?);

    // 2.0 roles and direct permissions, by the holder's own key.
    user.assign_role(["viewer"]).await?;
    user.give_permission_to(["posts.edit"]).await?;
    assert!(user.has_role(["viewer"]).await?);
    assert!(user.has_permission_to("posts.edit").await?);
    for table in ["model_roles", "model_permissions"] {
        let stored: Vec<HostKey> = db::table(table).pluck("model_id").await?;
        assert_eq!(stored, vec![user.id], "{table}");
    }

    // A scoped assignment, by the scope's key.
    user.grants().in_model(&a).assign_role(["editor"]).await?;
    assert!(user.grants().in_model(&a).has_role(["editor"]).await?);
    assert!(!user.grants().in_model(&b).has_role(["editor"]).await?);
    assert!(user.has_role_in(of(&a), ["editor"]).await?);
    let holders: Vec<HostKey> = db::table("role_assignments").pluck("model_id").await?;
    let scopes: Vec<ScopeKey> = db::table("role_assignments").pluck("scope_id").await?;
    assert_eq!((holders, scopes), (vec![user.id], vec![a.id]));

    // A role owned by a string-keyed tenant round-trips its owner.
    let acme = common::tenant("Acme").await?;
    let owned = owner(of(&acme))?.role("editor").await?;
    assert_eq!(owned.owner_id, Some(acme.id));
    assert_eq!(owned.owner(), Some(of(&acme)));
    assert_eq!(owner(of(&acme))?.role("editor").await?.id, owned.id);

    // Forgetting a scope and pruning a deleted holder find the rows by their keys.
    let api = permissions().await?;
    assert_eq!(api.forget_scope(of(&a)).await?, 1);
    assert!(!user.grants().in_model(&a).has_role(["editor"]).await?);
    user.clone().delete().await?;
    assert_eq!(api.prune_orphans().await?.deleted, 2);
    assert_eq!(db::table("model_roles").count().await?, 0);
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn keys_this_build_does_not_store_are_refused(_app: Application) -> laravel::Result<()> {
    seed().await?;
    let user = common::user("ada").await?;
    let project = common::project("A", None).await?;

    for other in other_spellings(&user.id.to_string(), host_key_type()) {
        let error = grants(Holder::roles(other.clone()))
            .assign_role(["viewer"])
            .await
            .unwrap_err();
        assert!(
            matches!(error, PermissionsError::UnsupportedKey(_)),
            "{other:?}: {error:?}"
        );
        assert!(error.to_string().contains(described(host_key_type())), "{error}");
    }
    let scope_spellings = other_spellings(&project.id.to_string(), scope_key_type())
        .into_iter()
        .map(|other| ModelRef::new("project", other.id));
    for other in scope_spellings {
        let error = user
            .grants()
            .in_scope(other.clone())
            .assign_role(["viewer"])
            .await
            .unwrap_err();
        assert!(
            matches!(error, PermissionsError::UnsupportedKey(_)),
            "{other:?}: {error:?}"
        );
        assert!(owner(other).is_err());
    }
    for table in ["model_roles", "role_assignments", "roles"] {
        let rows = db::table(table).count().await?;
        assert_eq!(rows, if table == "roles" { 2 } else { 0 }, "{table}");
    }
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn the_middleware_binds_a_string_keyed_scope(app: Application) -> laravel::Result<()> {
    seed().await?;
    let user = common::user("ada").await?;
    let (a, b) = (common::project("A", None).await?, common::project("B", None).await?);
    user.grants().in_model(&a).assign_role(["viewer"]).await?;
    app.get(format!("/projects/{}/posts", a.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("ok");
    app.get(format!("/projects/{}/posts", b.id))
        .acting_as(&user)
        .await
        .assert_forbidden();
    for alias in other_spellings(&a.id.to_string(), scope_key_type())
        .into_iter()
        .filter_map(|other| match other.id {
            RefKey::String(text) => Some(text.trim().to_owned()),
            RefKey::Int(_) => None,
        })
        .filter(|text| *text != a.id.to_string())
    {
        app.get(format!("/projects/{alias}/posts"))
            .acting_as(&user)
            .await
            .assert_not_found();
    }
    Ok(())
}

#[laravel::test]
async fn a_key_type_other_than_the_build_stores_stops_the_boot() {
    let boot = async |envs: &[(&str, &str)]| {
        common::configure_with(envs)
            .create()
            .boot()
            .await
            .err()
            .map_or_default(|error| error.to_string())
    };
    for (env, setting, compiled) in [
        ("PERMISSIONS_KEY_TYPE", "permissions.key_type", host_key_type()),
        (
            "PERMISSIONS_SCOPE_KEY_TYPE",
            "permissions.assignments.scope_key_type",
            scope_key_type(),
        ),
    ] {
        for other in ["bigint", "uuid", "ulid", "int"]
            .into_iter()
            .filter(|other| *other != compiled)
        {
            let error = boot(&[(env, other)]).await;
            assert!(error.contains(setting), "{env}={other}: {error}");
            assert!(error.contains(compiled), "{env}={other}: {error}");
        }
        // Any case, as PHP reads it.
        assert_eq!(boot(&[(env, &compiled.to_uppercase())]).await, "");
    }
    // An unset scope key type reads as the holders', as in PHP.
    let unset = boot(&[("PERMISSIONS_SCOPE_KEY_TYPE", "")]).await;
    if host_key_type() == scope_key_type() {
        assert_eq!(unset, "");
    } else {
        assert!(unset.contains("permissions.assignments.scope_key_type"), "{unset}");
    }
}

#[laravel::test(app = common::create_assignments)]
async fn ulid_keys_are_stored_lower_case_like_php(_app: Application) -> laravel::Result<()> {
    seed().await?;
    let user = common::user("ada").await?;
    let project = common::project("A", None).await?;
    user.assign_role(["viewer"]).await?;
    user.grants().in_model(&project).assign_role(["editor"]).await?;

    // PHP's `HasUlids` stores `strtolower(Str::ulid())`; every ULID key column holds that
    // spelling (an integer-keyed axis has nothing to compare).
    let lower = |key: String| key.to_lowercase();
    if host_key_type() != "bigint" {
        for table in ["model_roles", "role_assignments"] {
            let stored: Vec<String> = db::table(table).pluck("model_id").await?;
            assert_eq!(stored, vec![lower(user.id.to_string())], "{table}");
        }
    }
    if scope_key_type() != "bigint" {
        let scopes: Vec<String> = db::table("role_assignments").pluck("scope_id").await?;
        assert_eq!(scopes, vec![lower(project.id.to_string())]);
    }
    Ok(())
}
