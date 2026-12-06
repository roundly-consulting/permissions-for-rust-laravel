//! The policy helpers and the route middleware (the PHP `GateIntegrationTest`,
//! `GatePolicyCollisionTest` and `GateAndMiddlewareTest`).

// Integer-keyed fixtures and PHP vectors: string-key builds run `string_keys.rs`.
#![cfg(not(any(
    feature = "uuid-keys",
    feature = "ulid-keys",
    feature = "uuid-scope-keys",
    feature = "ulid-scope-keys"
)))]

mod common;

use std::sync::{Arc, Mutex, PoisonError};

use common::{Project, User, of};
use laravel::testing::prelude::*;
use package_toolkit_for_rust_laravel::reference::ModelRef;
use permissions_for_rust_laravel::{HasRoles, gate, permissions, scope, scope_resolver};

struct Fixture {
    user: User,
    a: Project,
    b: Project,
}

async fn seed() -> laravel::Result<Fixture> {
    let api = permissions().await?;
    for name in ["posts.edit", "posts.view", "reports.export"] {
        api.permission(name).await?;
    }
    api.role("editor").await?.give_permission_to(["posts.edit"]).await?;
    api.role("viewer").await?.give_permission_to(["posts.view"]).await?;
    Ok(Fixture {
        user: common::user("ada").await?,
        a: common::project("A", None).await?,
        b: common::project("B", None).await?,
    })
}

#[laravel::test(app = common::create)]
async fn the_check_allows_a_granted_permission_and_passes_through_otherwise(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let Fixture { user, .. } = seed().await?;
    user.assign_role(["viewer"]).await?;
    user.give_permission_to(["reports.export"]).await?;
    assert_eq!(gate::check(&user, "posts.view").await?, Some(true), "through a role");
    assert_eq!(gate::check(&user, "reports.export").await?, Some(true));
    // Known but not granted, and unknown: never `Some(false)`, so a policy still decides.
    assert_eq!(gate::check(&user, "posts.edit").await?, None);
    assert_eq!(gate::check(&user, "ghost.ability").await?, None);
    Ok(())
}

fn gate_off() -> Application {
    common::configure_with(&[("PERMISSIONS_REGISTER_GATE_CHECK", "false")]).create()
}

#[laravel::test(app = gate_off)]
async fn the_check_steps_aside_when_the_gate_check_is_off(app: Application) -> laravel::Result<()> {
    let Fixture { user, .. } = seed().await?;
    user.give_permission_to(["reports.export"]).await?;
    assert_eq!(gate::check(&user, "reports.export").await?, None);
    assert!(
        user.has_permission_to("reports.export").await?,
        "the traits still answer"
    );
    app.get("/before/reports.export")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("none");
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn a_scoped_check_answers_through_the_scope(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let Fixture { user, a, b } = seed().await?;
    user.grants().in_model(&a).assign_role(["editor"]).await?;
    assert_eq!(gate::check_in(&user, "posts.edit", &scope(of(&a))?).await?, Some(true));
    assert_eq!(gate::check_in(&user, "posts.edit", &scope(of(&b))?).await?, None);
    assert_eq!(
        gate::check_in(&user, "posts.edit", &scope(vec![of(&b), of(&a)])?).await?,
        Some(true)
    );
    assert_eq!(gate::check(&user, "posts.edit").await?, None);
    assert_eq!(gate::check_in(&user, "ghost.ability", &scope(of(&a))?).await?, None);
    assert_eq!(scope(vec![of(&a), of(&b)])?.models(), [of(&a), of(&b)]);
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn an_ambient_scope_applies_to_scope_less_checks(app: Application) -> laravel::Result<()> {
    let Fixture { user, a, b } = seed().await?;
    user.grants().in_model(&a).assign_role(["editor"]).await?;
    let current: Arc<Mutex<Option<Vec<ModelRef>>>> = Arc::new(Mutex::new(Some(vec![of(&a)])));
    let shared = Arc::clone(&current);
    permissions()
        .await?
        .resolve_scope_using(Some(scope_resolver(move |_, _| {
            shared.lock().unwrap_or_else(PoisonError::into_inner).clone()
        })))
        .await?;
    let set = |scopes: Option<Vec<ModelRef>>| *current.lock().unwrap_or_else(PoisonError::into_inner) = scopes;

    assert_eq!(gate::check(&user, "posts.edit").await?, Some(true));
    app.get("/before/posts.edit").acting_as(&user).await.assert_see("allow");
    set(Some(vec![of(&b)]));
    assert_eq!(gate::check(&user, "posts.edit").await?, None);
    app.get("/before/posts.edit").acting_as(&user).await.assert_see("none");
    set(Some(vec![of(&a), of(&b)]));
    assert_eq!(gate::check(&user, "posts.edit").await?, Some(true));
    // The ambient scope is a gate concern only.
    assert!(!user.has_permission_to("posts.edit").await?);

    // Nothing ambient: unscoped.
    for nothing in [None, Some(Vec::new())] {
        set(nothing);
        assert_eq!(gate::check(&user, "posts.edit").await?, None);
    }
    user.give_permission_to(["posts.edit"]).await?;
    assert_eq!(gate::check(&user, "posts.edit").await?, Some(true));

    // An ambient scope includes global grants (unless strict).
    set(Some(vec![of(&b)]));
    assert_eq!(gate::check(&user, "posts.edit").await?, Some(true));
    app.get("/before/posts.edit").acting_as(&user).await.assert_see("allow");
    Ok(())
}

#[laravel::test(app = common::create_strict_scopes)]
async fn a_strict_ambient_scope_keeps_global_grants_out(app: Application) -> laravel::Result<()> {
    let Fixture { user, b, .. } = seed().await?;
    user.give_permission_to(["posts.edit"]).await?;
    let scope_b = of(&b);
    permissions()
        .await?
        .resolve_scope_using(Some(scope_resolver(move |_, _| Some(vec![scope_b.clone()]))))
        .await?;
    assert_eq!(gate::check(&user, "posts.edit").await?, None);
    app.get("/before/posts.edit").acting_as(&user).await.assert_see("none");
    Ok(())
}

#[laravel::test(app = common::create)]
async fn an_ambient_scope_is_refused_while_assignments_are_off(app: Application) -> laravel::Result<()> {
    let Fixture { user, a, .. } = seed().await?;
    user.give_permission_to(["posts.edit"]).await?;
    let scope_a = of(&a);
    permissions()
        .await?
        .resolve_scope_using(Some(scope_resolver(move |_, _| Some(vec![scope_a.clone()]))))
        .await?;
    let error = gate::check(&user, "posts.edit").await.unwrap_err();
    assert!(
        error
            .to_string()
            .starts_with("Scoped and time-boxed assignments are off")
    );
    // The synchronous `before` can't fail: it falls through to the policy.
    app.get("/before/posts.edit").acting_as(&user).await.assert_see("none");
    Ok(())
}

#[laravel::test(app = common::create)]
async fn before_answers_from_the_request_snapshot_only(app: Application) -> laravel::Result<()> {
    let Fixture { user, .. } = seed().await?;
    user.give_permission_to(["reports.export"]).await?;
    app.get("/before/reports.export")
        .acting_as(&user)
        .await
        .assert_see("allow");
    app.get("/before/posts.edit").acting_as(&user).await.assert_see("none");
    app.get("/before/ghost.ability")
        .acting_as(&user)
        .await
        .assert_see("none");
    app.get("/before/reports.export").await.assert_see("guest");
    // Without `LoadPermissions` there is no snapshot: the policy decides.
    app.get("/before-unloaded/reports.export")
        .acting_as(&user)
        .await
        .assert_see("none");
    // Outside a request (a command, a job, a test) as well.
    gate::remember(&user).await?;
    assert_eq!(gate::before(&user, "reports.export"), None);

    // Another user's snapshot never answers for this one.
    let other = common::user("bob").await?;
    let snapshot_of_ada = gate::scope(async {
        gate::remember(&user).await?;
        Ok::<_, permissions_for_rust_laravel::PermissionsError>(gate::before(&other, "reports.export"))
    })
    .await?;
    assert_eq!(snapshot_of_ada, None);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_write_in_the_request_refreshes_the_snapshot(app: Application) -> laravel::Result<()> {
    let Fixture { user, .. } = seed().await?;
    app.get("/before-after-grant/posts.view")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("none allow");
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_rolled_back_grant_never_stays_in_the_snapshot(app: Application) -> laravel::Result<()> {
    let Fixture { user, .. } = seed().await?;
    app.get("/before-rolled-back/posts.view")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("none none db=false");
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_committed_grant_reaches_the_snapshot(app: Application) -> laravel::Result<()> {
    let Fixture { user, .. } = seed().await?;
    app.get("/before-committed/posts.view")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("none allow");
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_snapshot_never_reaches_a_task_the_request_spawns(app: Application) -> laravel::Result<()> {
    let Fixture { user, .. } = seed().await?;
    user.give_permission_to(["reports.export"]).await?;
    app.get("/before-in-task/reports.export")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("allow none");
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn the_middleware_guards_a_route_inside_the_bound_scope(app: Application) -> laravel::Result<()> {
    let Fixture { user, a, b } = seed().await?;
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
    app.get(format!("/projects/{}/posts", a.id)).await.assert_forbidden();
    // A key that isn't canonical never aliases the project: as unknown as a missing one.
    for alias in [
        format!("0{}", a.id),
        format!("+{}", a.id),
        "999".to_owned(),
        "abc".to_owned(),
    ] {
        app.get(format!("/projects/{alias}/posts"))
            .acting_as(&user)
            .await
            .assert_not_found();
    }
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn the_middleware_guards_a_route_unscoped(app: Application) -> laravel::Result<()> {
    let Fixture { user, a, .. } = seed().await?;
    app.get("/reports").await.assert_forbidden();
    user.grants()
        .in_model(&a)
        .give_permission_to(["reports.export"])
        .await?;
    app.get("/reports").acting_as(&user).await.assert_forbidden();
    user.give_permission_to(["reports.export"]).await?;
    app.get("/reports").acting_as(&user).await.assert_ok();
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn the_middleware_fails_on_a_route_without_the_scope_parameter(app: Application) -> laravel::Result<()> {
    let Fixture { user, .. } = seed().await?;
    app.get("/misconfigured").acting_as(&user).await.assert_status(500);
    let message = permissions_for_rust_laravel::PermissionsError::MissingScopeParameter("project".to_owned());
    assert!(
        message
            .to_string()
            .starts_with("The route parameter \"project\" is missing")
    );
    Ok(())
}
