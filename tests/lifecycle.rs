//! Forgetting scopes, pruning orphans and reading live (the PHP `LifecycleTest` and
//! `OrphanPruningTest`).

// Integer-keyed fixtures and PHP vectors: string-key builds run `string_keys.rs`.
#![cfg(not(any(
    feature = "uuid-keys",
    feature = "ulid-keys",
    feature = "uuid-scope-keys",
    feature = "ulid-scope-keys"
)))]

mod common;

use common::{Project, Tenant, User, of};
use laravel::db::{self, col, values};
use laravel::model::Model;
use laravel::testing::prelude::*;
use laravel::time::SignedDuration;
use permissions_for_rust_laravel::{HasRoles, Role, SkippedMorph, owner, permissions, register_morph};

async fn seed() -> laravel::Result<(User, Project, Tenant)> {
    let api = permissions().await?;
    api.permission("posts.edit").await?;
    api.role("editor").await?.give_permission_to(["posts.edit"]).await?;
    Ok((
        common::user("ada").await?,
        common::project("A", None).await?,
        common::tenant("acme").await?,
    ))
}

async fn count(table: &str) -> laravel::Result<u64> {
    db::table(table).count().await
}

#[laravel::test(app = common::create_assignments)]
async fn forgetting_a_scope_drops_its_assignments_and_owned_roles(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let (user, project, _) = seed().await?;
    let other = common::project("B", None).await?;
    owner(of(&project))?
        .role("reviewer")
        .await?
        .give_permission_to(["posts.edit"])
        .await?;
    user.grants()
        .in_model(&project)
        .assign_role(["editor", "reviewer"])
        .await?;
    user.grants()
        .in_model(&project)
        .give_permission_to(["posts.edit"])
        .await?;
    user.grants().in_model(&other).assign_role(["editor"]).await?;

    assert_eq!(permissions().await?.forget_scope(of(&project)).await?, 4);
    assert!(
        !user
            .grants()
            .in_model(&project)
            .has_any_role(["editor", "reviewer"])
            .await?
    );
    assert!(user.grants().in_model(&other).has_role(["editor"]).await?);
    let names: Vec<String> = Role::query().pluck(Role::name).await?;
    assert_eq!(names, ["editor"]);
    assert_eq!(count("permission_role").await?, 1);
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn pruning_drops_assignments_of_dead_holders_and_scopes_and_roles_of_dead_owners(
    app: Application,
) -> laravel::Result<()> {
    let _ = &app;
    let (user, project, tenant) = seed().await?;
    let gone = common::user("gone").await?;
    let dead_project = common::project("dead", None).await?;
    let dead_tenant = common::tenant("dead").await?;
    gone.grants().in_model(&project).assign_role(["editor"]).await?;
    user.grants()
        .in_model(&dead_project)
        .give_permission_to(["posts.edit"])
        .await?;
    user.grants().in_model(&project).assign_role(["editor"]).await?;
    user.grants()
        .until(laravel::now().timestamp() + SignedDuration::from_hours(24))
        .assign_role(["editor"])
        .await?;
    owner(of(&dead_tenant))?.role("reviewer").await?;
    owner(of(&tenant))?.role("reviewer").await?;
    gone.delete().await?;
    dead_project.delete().await?;
    dead_tenant.delete().await?;

    assert_eq!(permissions().await?.prune_orphans().await?.deleted, 3);
    assert_eq!(count("role_assignments").await?, 2);
    assert_eq!(count("permission_assignments").await?, 0);
    assert_eq!(Role::query().filter(Role::name.eq("reviewer")).count().await?, 1);
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn pruning_keeps_rows_whose_type_is_not_registered(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let (user, project, _) = seed().await?;
    user.grants().in_model(&project).assign_role(["editor"]).await?;
    db::table("role_assignments")
        .update(values! { scope_type: "App\\Models\\Gone" })
        .await?;
    let pruned = permissions().await?.prune_orphans().await?;
    assert_eq!(pruned.deleted, 0);
    assert_eq!(
        pruned.skipped,
        [SkippedMorph {
            morph: "App\\Models\\Gone".to_owned(),
            rows: 1
        }]
    );
    assert_eq!(count("role_assignments").await?, 1);

    user.assign_role(["editor"]).await?;
    let role = permissions().await?.find_role("editor").await?.expect("the role");
    db::table("model_roles")
        .insert(values! { role_id: role.id, model_type: "App\\Models\\Ghost", model_id: 1_i64 })
        .await?;
    let pruned = permissions().await?.prune_orphans().await?;
    assert_eq!(pruned.skipped_rows(), 2);
    assert_eq!(count("model_roles").await?, 2);
    Ok(())
}

#[laravel::test(app = common::create_users_only)]
async fn pruning_with_only_users_registered_keeps_scoped_and_owned_rows(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let (user, project, tenant) = seed().await?;
    user.grants().in_model(&project).assign_role(["editor"]).await?;
    owner(of(&tenant))?.role("reviewer").await?;
    let gone = common::user("gone").await?;
    gone.grants().in_model(&project).assign_role(["editor"]).await?;
    gone.delete().await?;

    let pruned = permissions().await?.prune_orphans().await?;
    assert_eq!(pruned.deleted, 1);
    let skipped: Vec<(&str, u64)> = pruned.skipped.iter().map(|m| (m.morph.as_str(), m.rows)).collect();
    assert_eq!(skipped, [("project", 1), ("tenant", 1)]);
    // The dead user's assignment goes; the project scope and the tenant owner are unregistered,
    // so the living user's assignment and the tenant's role stay.
    assert_eq!(count("role_assignments").await?, 1);
    assert_eq!(Role::query().filter(Role::name.eq("reviewer")).count().await?, 1);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn pruning_keeps_the_grants_of_living_holders(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let (kept, ..) = seed().await?;
    let gone = common::user("gone").await?;
    kept.assign_role(["editor"]).await?;
    gone.assign_role(["editor"]).await?;
    gone.give_permission_to(["posts.edit"]).await?;
    db::table("users").filter(col("id").eq(gone.id)).delete().await?;
    assert_eq!(permissions().await?.prune_orphans().await?.deleted, 2);
    let holders: Vec<i64> = db::table("model_roles").pluck("model_id").await?;
    assert_eq!(holders, [kept.id]);
    assert_eq!(count("model_permissions").await?, 0);
    Ok(())
}

/// A model registered at runtime, not on the provider.
#[laravel::model::model(table = "teams", morph = "squad")]
pub struct Squad {
    /// The key.
    pub id: i64,
    /// The name.
    #[default]
    pub name: String,
}

#[laravel::test(app = common::create_assignments)]
async fn a_morph_registered_at_runtime_counts_as_living(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let (user, ..) = seed().await?;
    let squad = laravel::model::create!(Squad { name: "s".to_owned() }).await?;
    user.grants().in_model(&squad).assign_role(["editor"]).await?;
    register_morph::<Squad>().await?;
    assert_eq!(permissions().await?.prune_orphans().await?.deleted, 0);
    assert_eq!(Squad::META.morph, "squad");
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn checks_read_live_with_no_memo_to_flush(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let (user, project, _) = seed().await?;
    assert!(!user.grants().in_model(&project).has_role(["editor"]).await?);
    // Another process grants: a bulk write the package never saw.
    let role = permissions().await?.find_role("editor").await?.expect("the role");
    db::table("role_assignments")
        .insert(values! {
            role_id: role.id,
            model_type: "user",
            model_id: user.id,
            scope_type: "project",
            scope_id: project.id,
            fingerprint: "a".repeat(64),
        })
        .await?;
    assert!(user.grants().in_model(&project).has_role(["editor"]).await?);
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn a_rolled_back_write_leaves_nothing_behind(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let (user, project, _) = seed().await?;
    let outcome: laravel::Result<()> = db::transaction(async |_| {
        user.grants().in_model(&project).assign_role(["editor"]).await?;
        assert!(user.grants().in_model(&project).has_role(["editor"]).await?);
        Err(laravel::Error::msg("roll back"))
    })
    .await;
    assert!(outcome.is_err());
    assert!(!user.grants().in_model(&project).has_role(["editor"]).await?);
    assert_eq!(count("role_assignments").await?, 0);
    Ok(())
}
