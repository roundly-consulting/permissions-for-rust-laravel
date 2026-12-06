//! The `permissions:*` commands (the PHP `CacheResetCommandTest`, `OrphanPruningTest` and the
//! prune-expired cases of `TimeBoxedAssignmentsTest`).

// Integer-keyed fixtures and PHP vectors: string-key builds run `string_keys.rs`.
#![cfg(not(any(
    feature = "uuid-keys",
    feature = "ulid-keys",
    feature = "uuid-scope-keys",
    feature = "ulid-scope-keys"
)))]

mod common;

use common::at;
use laravel::db::{self, col};
use laravel::testing::prelude::*;
use laravel::time::{SignedDuration, Timestamp};
use permissions_for_rust_laravel::{HasRoles, permissions};
use serde_json::Value;

fn later(seconds: i64) -> Timestamp {
    laravel::now().timestamp() + SignedDuration::from_secs(seconds)
}

#[laravel::test(app = common::create)]
async fn cache_reset_flushes_the_catalog(app: Application) -> laravel::Result<()> {
    permissions().await?.permission("auth.users.view").await?;
    permissions().await?.permissions().await?;
    let store = laravel::cache::manager().default_store()?;
    assert!(store.get::<Value>("permissions.cache").await?.is_some());
    app.command("permissions:cache-reset")
        .await
        .assert_successful()
        .assert_error_output_contains("Permission cache flushed.");
    assert!(store.get::<Value>("permissions.cache").await?.is_none());
    Ok(())
}

#[laravel::test(app = common::create)]
async fn prune_orphans_drops_the_rows_of_deleted_holders(app: Application) -> laravel::Result<()> {
    permissions().await?.permission("auth.users.view").await?;
    permissions().await?.role("administrator").await?;
    let kept = common::user("Kept").await?;
    let gone = common::user("Gone").await?;
    kept.assign_role(["administrator"]).await?;
    gone.assign_role(["administrator"]).await?;
    gone.give_permission_to(["auth.users.view"]).await?;
    db::table("users").filter(col("id").eq(gone.id)).delete().await?;
    app.command("permissions:prune-orphans")
        .await
        .assert_successful()
        .assert_error_output_contains("Pruned 2 orphaned authorization row(s).");
    let holders: Vec<i64> = db::table("model_roles").pluck("model_id").await?;
    assert_eq!(holders, [kept.id]);
    Ok(())
}

#[laravel::test(app = common::create_users_only)]
async fn prune_orphans_reports_the_morphs_it_kept(app: Application) -> laravel::Result<()> {
    permissions().await?.role("editor").await?;
    let user = common::user("ada").await?;
    let project = common::project("A", None).await?;
    user.grants().in_model(&project).assign_role(["editor"]).await?;
    app.command("permissions:prune-orphans")
        .await
        .assert_successful()
        .assert_error_output_contains("Pruned 0 orphaned authorization row(s).")
        .assert_error_output_contains("Kept 1 row(s) of unregistered morph(s): project (1).");
    assert_eq!(db::table("role_assignments").count().await?, 1);
    Ok(())
}

async fn seed_expiring() -> laravel::Result<()> {
    let api = permissions().await?;
    api.permission("reports.export").await?;
    api.role("editor").await?;
    let user = common::user("ada").await?;
    user.grants().until(later(3600)).assign_role(["editor"]).await?;
    user.grants()
        .until(later(2 * 86_400))
        .give_permission_to(["reports.export"])
        .await?;
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn prune_expired_drops_ended_rows_with_a_grace_period(app: Application) -> laravel::Result<()> {
    app.travel_to(at("2026-11-09 12:00:00"));
    seed_expiring().await?;
    app.travel_to(at("2026-11-10 12:00:00"));
    app.command("permissions:prune-expired --after=\"2 days\"")
        .await
        .assert_successful()
        .assert_error_output_contains("Pruned 0 expired assignment row(s).");
    app.command("permissions:prune-expired --after=P1D")
        .await
        .assert_successful()
        .assert_error_output_contains("Pruned 0 expired assignment row(s).");
    app.command("permissions:prune-expired")
        .await
        .assert_successful()
        .assert_error_output_contains("Pruned 1 expired assignment row(s).");
    assert_eq!(db::table("permission_assignments").count().await?, 1);
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn prune_expired_refuses_an_after_that_is_not_a_positive_duration(app: Application) -> laravel::Result<()> {
    for after in ["soon", "0 days", "-2 days"] {
        app.command(&format!("permissions:prune-expired --after=\"{after}\""))
            .await
            .assert_exit_code(2)
            .assert_error_output_contains(&format!(
                "Cannot read --after=\"{after}\" as a positive duration such as \"30 days\"."
            ));
    }
    Ok(())
}

#[laravel::test(app = common::create)]
async fn prune_expired_fails_while_assignments_are_off(app: Application) -> laravel::Result<()> {
    app.command("permissions:prune-expired").await.assert_failed();
    Ok(())
}
