//! The 2.0 grants (assignments off): roles, direct permissions, the role query condition and
//! the holder boundaries (the PHP `HasRolesTest`, `HasPermissionsTest`, `HolderGrantsTest`).

// Integer-keyed fixtures and PHP vectors: string-key builds run `string_keys.rs`.
#![cfg(not(any(
    feature = "uuid-keys",
    feature = "ulid-keys",
    feature = "uuid-scope-keys",
    feature = "ulid-scope-keys"
)))]

mod common;

use common::{Tenant, User, of};
use laravel::db::{self, col};
use laravel::testing::prelude::*;
use package_toolkit_for_rust_laravel::reference::ModelRef;
use permissions_for_rust_laravel::{
    GrantMode, HasPermissions, HasRoles, Holder, PermissionsError, Role, grants, permissions,
};

async fn seed() -> laravel::Result<()> {
    let api = permissions().await?;
    for name in ["auth.users.view", "auth.users.edit", "auth.users.delete"] {
        api.permission(name).await?;
    }
    api.role("administrator")
        .await?
        .give_permission_to(["auth.users.view", "auth.users.edit", "auth.users.delete"])
        .await?;
    api.role("editor")
        .await?
        .give_permission_to(["auth.users.view"])
        .await?;
    api.role("viewer").await?;
    Ok(())
}

async fn count(table: &str) -> laravel::Result<u64> {
    db::table(table).count().await
}

fn sorted(mut names: Vec<String>) -> Vec<String> {
    names.sort();
    names
}

#[laravel::test(app = common::create)]
async fn it_assigns_lists_and_keeps_existing_roles(app: Application) -> laravel::Result<()> {
    let _ = &app;
    seed().await?;
    let user = common::user("Ada").await?;
    user.assign_role(["editor"]).await?;
    user.assign_role(["viewer", "editor"]).await?;
    assert_eq!(sorted(user.role_names().await?), ["editor", "viewer"]);
    assert_eq!(count("model_roles").await?, 2);
    let stored: Vec<String> = db::table("model_roles").pluck("model_type").await?;
    assert_eq!(stored, ["user", "user"]);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn it_removes_and_syncs_roles(app: Application) -> laravel::Result<()> {
    let _ = &app;
    seed().await?;
    let user = common::user("Ada").await?;
    user.assign_role(["editor", "viewer"]).await?;
    user.remove_role(["viewer"]).await?;
    assert_eq!(user.role_names().await?, ["editor"]);
    user.sync_roles(["administrator", "viewer"]).await?;
    assert_eq!(sorted(user.role_names().await?), ["administrator", "viewer"]);
    user.sync_roles(Vec::<&str>::new()).await?;
    assert_eq!(user.role_names().await?, [] as [std::string::String; 0]);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn it_checks_role_membership_by_name_role_and_list(app: Application) -> laravel::Result<()> {
    let _ = &app;
    seed().await?;
    let user = common::user("Ada").await?;
    user.assign_role(["editor"]).await?;
    let editor = permissions().await?.find_role("editor").await?.expect("the role");
    assert!(user.has_role(["editor"]).await?);
    assert!(user.has_role([&editor]).await?);
    assert!(user.has_any_role(["viewer", "editor"]).await?);
    assert!(!user.has_role(["viewer"]).await?);
    assert!(!user.has_role(["ghost"]).await?);
    assert!(!user.has_role(Vec::<&str>::new()).await?);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn it_refuses_an_unknown_role_before_writing_anything(app: Application) -> laravel::Result<()> {
    let _ = &app;
    seed().await?;
    let user = common::user("Ada").await?;
    let error = user.assign_role(["editor", "ghost"]).await.unwrap_err();
    assert_eq!(error.to_string(), "There is no role named \"ghost\".");
    assert!(matches!(error, PermissionsError::RoleDoesNotExist(_)));
    assert_eq!(count("model_roles").await?, 0);

    let error = user.give_permission_to(["auth.users.ghost"]).await.unwrap_err();
    assert_eq!(error.to_string(), "There is no permission named \"auth.users.ghost\".");
    assert_eq!(count("model_permissions").await?, 0);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn it_splits_direct_and_role_permissions(app: Application) -> laravel::Result<()> {
    let _ = &app;
    seed().await?;
    let user = common::user("Ada").await?;
    user.assign_role(["editor"]).await?;
    user.give_permission_to(["auth.users.edit", "auth.users.view"]).await?;
    assert_eq!(
        sorted(user.direct_permission_names().await?),
        ["auth.users.edit", "auth.users.view"]
    );
    assert_eq!(
        sorted(user.all_permission_names().await?),
        ["auth.users.edit", "auth.users.view"]
    );
    assert!(user.has_permission_to("auth.users.view").await?);
    assert!(!user.has_permission_to("auth.users.delete").await?);
    assert!(!user.has_permission_to("auth.users.ghost").await?);

    user.revoke_permission_to(["auth.users.view"]).await?;
    assert!(
        user.has_permission_to("auth.users.view").await?,
        "still through the role"
    );
    assert_eq!(user.direct_permission_names().await?, ["auth.users.edit"]);

    user.sync_permissions(["auth.users.delete"]).await?;
    assert_eq!(user.direct_permission_names().await?, ["auth.users.delete"]);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn it_finds_holders_with_the_role_condition(app: Application) -> laravel::Result<()> {
    let _ = &app;
    seed().await?;
    let ada = common::user("Ada").await?;
    let grace = common::user("Grace").await?;
    common::user("Cy").await?;
    ada.assign_role(["administrator"]).await?;
    grace.assign_role(["editor"]).await?;
    assert_eq!(
        User::query().filter(User::with_role(["administrator"])).count().await?,
        1
    );
    assert_eq!(
        User::query()
            .filter(User::with_role(["administrator", "editor"]))
            .count()
            .await?,
        2
    );
    assert_eq!(User::query().filter(User::with_role(["ghost"])).count().await?, 0);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn it_forgets_every_grant_of_a_holder(app: Application) -> laravel::Result<()> {
    let _ = &app;
    seed().await?;
    let ada = common::user("Ada").await?;
    let grace = common::user("Grace").await?;
    for user in [&ada, &grace] {
        user.assign_role(["editor"]).await?;
        user.give_permission_to(["auth.users.edit"]).await?;
    }
    ada.forget_all_authorization().await?;
    assert_eq!(ada.role_names().await?, [] as [std::string::String; 0]);
    assert_eq!(ada.direct_permission_names().await?, [] as [std::string::String; 0]);
    assert_eq!(grace.role_names().await?, ["editor"]);

    // From a deleted hook, the holder row is already gone: a reference is enough.
    grants(Holder::roles(of(&grace))).forget_all_authorization().await?;
    assert_eq!(count("model_roles").await?, 0);
    assert_eq!(count("model_permissions").await?, 0);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_role_carries_permissions_its_holders_inherit(app: Application) -> laravel::Result<()> {
    let _ = &app;
    seed().await?;
    let role = permissions().await?.role("viewer").await?;
    let user = common::user("Ada").await?;
    user.assign_role(["viewer"]).await?;
    assert!(!user.has_permission_to("auth.users.view").await?);

    role.give_permission_to(["auth.users.view", "auth.users.edit"]).await?;
    assert!(role.has_permission_to("auth.users.view").await?);
    assert!(user.has_permission_to("auth.users.edit").await?);

    role.revoke_permission_to(["auth.users.edit"]).await?;
    role.sync_permissions(["auth.users.delete"]).await?;
    assert_eq!(role.permission_names().await?, ["auth.users.delete"]);
    assert!(!user.has_permission_to("auth.users.view").await?);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn deleting_a_role_cascades_its_links_but_keeps_permissions(app: Application) -> laravel::Result<()> {
    let _ = &app;
    seed().await?;
    let user = common::user("Ada").await?;
    user.assign_role(["editor"]).await?;
    let role = permissions().await?.find_role("editor").await?.expect("the role");
    let id = role.id;
    role.delete().await?;
    assert_eq!(count("model_roles").await?, 0);
    assert_eq!(
        db::table("permission_role")
            .filter(col("role_id").eq(id))
            .count()
            .await?,
        0
    );
    assert!(permissions().await?.find_permission("auth.users.view").await?.is_some());
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_holder_boundaries_refuse_writes_before_touching_a_pivot(app: Application) -> laravel::Result<()> {
    let _ = &app;
    seed().await?;
    let role = permissions().await?.find_role("editor").await?.expect("the role");
    let handle = grants(&role);
    for outcome in [
        handle.assign_role(["administrator"]).await,
        handle.remove_role(["administrator"]).await,
        handle.sync_roles(["administrator"]).await,
        handle.forget_all_authorization().await,
    ] {
        let error = outcome.unwrap_err();
        assert!(matches!(error, PermissionsError::CannotHold { .. }), "{error}");
        assert!(
            error
                .to_string()
                .ends_with("cannot hold roles; add the HasRoles trait."),
            "{error}"
        );
    }
    assert_eq!(count("model_roles").await?, 0);

    // A model with only `HasPermissions` holds permissions, never roles.
    let tenant: Tenant = common::tenant("Acme").await?;
    tenant.give_permission_to(["auth.users.view"]).await?;
    assert!(tenant.has_permission_to("auth.users.view").await?);
    assert_eq!(tenant.direct_permission_names().await?, ["auth.users.view"]);
    let error = tenant.grants().role_names().await.unwrap_err();
    assert_eq!(error.to_string(), "tenant cannot hold roles; add the HasRoles trait.");
    tenant.revoke_permission_to(["auth.users.view"]).await?;
    tenant.sync_permissions(["auth.users.edit"]).await?;
    assert_eq!(tenant.direct_permission_names().await?, ["auth.users.edit"]);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_key_that_is_not_canonical_never_aliases_another_holder(app: Application) -> laravel::Result<()> {
    let _ = &app;
    seed().await?;
    let user = common::user("Ada").await?;
    user.assign_role(["administrator"]).await?;
    for alias in ["05", "+1", " 1", "1 ", "01", "1.0", "-0", "abc", ""] {
        let alias = alias.replace('5', &user.id.to_string());
        let holder = Holder::roles(ModelRef::new("user", alias.clone()));
        let outcome = grants(holder.clone()).has_role(["administrator"]).await;
        assert!(
            matches!(outcome, Err(PermissionsError::UnsupportedKey(_))),
            "{alias:?}: {outcome:?}"
        );
        let outcome = permissions()
            .await?
            .grant_roles(holder, vec!["viewer".into()], GrantMode::Additive)
            .await;
        assert!(matches!(outcome, Err(PermissionsError::UnsupportedKey(_))), "{alias:?}");
    }
    // The canonical string form is the same holder.
    let canonical = Holder::roles(ModelRef::new("user", user.id.to_string()));
    assert!(grants(canonical).has_role(["administrator"]).await?);
    assert_eq!(count("model_roles").await?, 1);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_manager_lists_and_finds_the_catalog(app: Application) -> laravel::Result<()> {
    let _ = &app;
    seed().await?;
    let api = permissions().await?;
    let names: Vec<String> = api.roles().await?.into_iter().map(|role| role.name).collect();
    assert_eq!(names, ["administrator", "editor", "viewer"]);
    assert!(api.find_role("ghost").await?.is_none());
    assert!(api.find_permission("auth.users.view").await?.is_some());
    let first = api.role("editor").await?;
    let again = api.role("editor").await?;
    assert_eq!(first.id, again.id);
    assert_eq!(Role::query().count().await?, 3);
    let entries: Vec<String> = api.permissions().await?.into_iter().map(|entry| entry.name).collect();
    assert_eq!(entries, ["auth.users.view", "auth.users.edit", "auth.users.delete"]);
    assert!(api.exists("auth.users.edit").await?);
    assert!(!api.exists("auth.users.ghost").await?);
    Ok(())
}
