//! Scoped and time-boxed assignments (the PHP `ScopedAssignmentsTest`,
//! `TimeBoxedAssignmentsTest` and `FlagOffTest`).

// Integer-keyed fixtures and PHP vectors: string-key builds run `string_keys.rs`.
#![cfg(not(any(
    feature = "uuid-keys",
    feature = "ulid-keys",
    feature = "uuid-scope-keys",
    feature = "ulid-scope-keys"
)))]

mod common;

use common::{Project, User, at, of};
use laravel::db::{self, col};
use laravel::testing::prelude::*;
use laravel::time::{SignedDuration, Timestamp};
use package_toolkit_for_rust_laravel::reference::ModelRef;
use permissions_for_rust_laravel::{
    AssignmentContext, GrantMode, HasRoles, Holder, PermissionsError, RoleAssignment, grants, owner, permissions, scope,
};

const HOUR: i64 = 3600;
const DAY: i64 = 24 * HOUR;

fn later(seconds: i64) -> Timestamp {
    laravel::now().timestamp() + SignedDuration::from_secs(seconds)
}

struct Fixture {
    user: User,
    a: Project,
    b: Project,
}

async fn seed(app: &Application) -> laravel::Result<Fixture> {
    app.travel_to(at("2026-11-09 12:00:00"));
    let api = permissions().await?;
    for name in ["posts.edit", "posts.view", "posts.publish", "reports.export"] {
        api.permission(name).await?;
    }
    api.role("editor")
        .await?
        .give_permission_to(["posts.edit", "posts.view"])
        .await?;
    api.role("reviewer")
        .await?
        .give_permission_to(["posts.publish"])
        .await?;
    api.role("viewer").await?.give_permission_to(["posts.view"]).await?;
    Ok(Fixture {
        user: common::user("ada").await?,
        a: common::project("A", None).await?,
        b: common::project("B", None).await?,
    })
}

async fn count(table: &str) -> laravel::Result<u64> {
    db::table(table).count().await
}

fn disabled<T>(outcome: &Result<T, PermissionsError>) -> bool {
    matches!(outcome, Err(PermissionsError::AssignmentsDisabled))
}

fn sorted(mut names: Vec<String>) -> Vec<String> {
    names.sort();
    names
}

#[laravel::test(app = common::create_assignments)]
async fn it_holds_several_roles_inside_one_scope(app: Application) -> laravel::Result<()> {
    let Fixture { user, a, .. } = seed(&app).await?;
    user.grants()
        .in_model(&a)
        .assign_role(["editor", "editor", "reviewer"])
        .await?;
    let here = user.grants().in_model(&a);
    assert!(here.has_role(["editor"]).await?);
    assert!(here.has_role(["reviewer"]).await?);
    assert!(here.has_any_role(["ghost", "reviewer"]).await?);
    assert!(!here.has_role(["viewer"]).await?);
    assert!(here.has_permission_to("posts.publish").await?);
    assert_eq!(sorted(here.role_names().await?), ["editor", "reviewer"]);
    assert_eq!(
        sorted(here.permission_names().await?),
        ["posts.edit", "posts.publish", "posts.view"]
    );
    assert_eq!(count("role_assignments").await?, 2);
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn a_grant_in_one_scope_is_invisible_elsewhere_and_unscoped(app: Application) -> laravel::Result<()> {
    let Fixture { user, a, b } = seed(&app).await?;
    user.grants().in_model(&a).assign_role(["editor"]).await?;
    user.grants()
        .in_model(&a)
        .give_permission_to(["reports.export"])
        .await?;
    assert!(!user.grants().in_model(&b).has_role(["editor"]).await?);
    assert!(!user.grants().in_model(&b).has_permission_to("reports.export").await?);
    assert!(user.grants().in_model(&a).has_permission_to("reports.export").await?);

    // A scoped grant never answers an unscoped check.
    assert!(!user.has_role(["editor"]).await?);
    assert!(!user.has_permission_to("posts.edit").await?);
    assert!(!user.has_permission_to("reports.export").await?);
    assert_eq!(
        permissions_for_rust_laravel::gate::check(&user, "posts.edit").await?,
        None
    );

    // Two scopes with the same key but another model stay apart.
    let same_key = ModelRef::new("team", a.id);
    assert!(!user.grants().in_scope(same_key.clone()).has_role(["editor"]).await?);
    user.grants().in_scope(same_key.clone()).assign_role(["viewer"]).await?;
    assert!(user.grants().in_scope(same_key).has_role(["viewer"]).await?);
    assert!(!user.grants().in_model(&a).has_role(["viewer"]).await?);
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn a_check_in_several_scopes_answers_as_any_of_them(app: Application) -> laravel::Result<()> {
    let Fixture { user, a, b } = seed(&app).await?;
    user.grants().in_model(&b).assign_role(["editor"]).await?;
    let both = vec![of(&a), of(&b)];
    assert!(
        user.grants()
            .in_scope(both.clone())
            .has_permission_to("posts.edit")
            .await?
    );
    assert!(user.has_role_in(both, ["editor"]).await?);
    assert!(!user.has_role_in(of(&a), ["editor"]).await?);
    assert!(user.has_permission_in(of(&b), "posts.view").await?);
    assert!(!user.has_permission_in(of(&b), "reports.export").await?);
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn global_grants_apply_inside_every_scope_by_default(app: Application) -> laravel::Result<()> {
    let Fixture { user, a, .. } = seed(&app).await?;
    user.assign_role(["editor"]).await?;
    user.grants()
        .until(later(DAY))
        .give_permission_to(["reports.export"])
        .await?;
    let here = user.grants().in_model(&a);
    assert!(here.has_role(["editor"]).await?);
    assert!(here.has_permission_to("posts.edit").await?);
    assert!(here.has_permission_to("reports.export").await?);
    Ok(())
}

#[laravel::test(app = common::create_strict_scopes)]
async fn global_grants_stay_out_of_scopes_when_strict(app: Application) -> laravel::Result<()> {
    let Fixture { user, a, .. } = seed(&app).await?;
    user.assign_role(["editor"]).await?;
    user.grants()
        .until(later(DAY))
        .give_permission_to(["reports.export"])
        .await?;
    user.grants().in_model(&a).assign_role(["viewer"]).await?;
    let here = user.grants().in_model(&a);
    assert!(!here.has_role(["editor"]).await?);
    assert!(!here.has_permission_to("posts.edit").await?);
    assert!(!here.has_permission_to("reports.export").await?);
    assert!(here.has_role(["viewer"]).await?);
    assert_eq!(here.role_names().await?, ["viewer"]);
    assert!(user.has_role(["editor"]).await?, "unscoped checks still see them");
    assert!(user.has_permission_to("reports.export").await?);
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn the_same_assignment_twice_is_one_row(app: Application) -> laravel::Result<()> {
    let Fixture { user, a, .. } = seed(&app).await?;
    for _ in 0..2 {
        user.grants().in_model(&a).assign_role(["editor", "editor"]).await?;
        user.grants()
            .in_model(&a)
            .give_permission_to(["reports.export"])
            .await?;
    }
    assert_eq!(count("role_assignments").await?, 1);
    assert_eq!(count("permission_assignments").await?, 1);
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn a_sync_replaces_the_set_of_one_scope_only(app: Application) -> laravel::Result<()> {
    let Fixture { user, a, b } = seed(&app).await?;
    user.grants().in_model(&a).assign_role(["editor", "reviewer"]).await?;
    user.grants().in_model(&b).assign_role(["editor"]).await?;
    user.assign_role(["reviewer"]).await?;
    user.grants().in_model(&a).sync_roles(["viewer"]).await?;
    assert_eq!(
        sorted(user.grants().in_model(&a).role_names().await?),
        ["reviewer", "viewer"]
    );
    assert!(user.grants().in_model(&b).has_role(["editor"]).await?);
    assert!(user.has_role(["reviewer"]).await?);

    user.grants()
        .in_model(&a)
        .give_permission_to(["posts.edit", "posts.publish"])
        .await?;
    user.grants().in_model(&b).give_permission_to(["posts.edit"]).await?;
    user.grants().in_model(&a).sync_permissions(["reports.export"]).await?;
    let direct_a = db::table("permission_assignments")
        .filter(col("scope_id").eq(a.id))
        .count()
        .await?;
    assert_eq!(direct_a, 1);
    assert!(user.grants().in_model(&b).has_permission_to("posts.edit").await?);
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn removals_follow_the_scope_and_clear_every_window(app: Application) -> laravel::Result<()> {
    let Fixture { user, a, b } = seed(&app).await?;
    user.grants().in_model(&a).assign_role(["editor"]).await?;
    user.grants()
        .in_model(&a)
        .until(later(7 * DAY))
        .assign_role(["editor"])
        .await?;
    user.grants().in_model(&b).assign_role(["editor"]).await?;
    user.grants().in_model(&a).remove_role(["editor"]).await?;
    assert!(!user.grants().in_model(&a).has_role(["editor"]).await?);
    assert!(user.grants().in_model(&b).has_role(["editor"]).await?);
    assert_eq!(count("role_assignments").await?, 1);

    user.grants()
        .in_model(&a)
        .give_permission_to(["reports.export"])
        .await?;
    user.grants()
        .in_model(&b)
        .give_permission_to(["reports.export"])
        .await?;
    user.grants()
        .in_model(&a)
        .revoke_permission_to(["reports.export"])
        .await?;
    assert!(!user.grants().in_model(&a).has_permission_to("reports.export").await?);
    assert!(user.grants().in_model(&b).has_permission_to("reports.export").await?);
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn it_forgets_one_scope_or_the_holder_everywhere(app: Application) -> laravel::Result<()> {
    let Fixture { user, a, b } = seed(&app).await?;
    user.grants().in_model(&a).assign_role(["editor"]).await?;
    user.grants()
        .in_model(&a)
        .give_permission_to(["reports.export"])
        .await?;
    user.grants().in_model(&b).assign_role(["editor"]).await?;
    user.grants().until(later(DAY)).assign_role(["viewer"]).await?;
    user.assign_role(["reviewer"]).await?;

    user.grants().in_model(&a).forget_all_authorization().await?;
    assert!(!user.grants().in_model(&a).has_permission_to("reports.export").await?);
    assert!(user.grants().in_model(&b).has_role(["editor"]).await?);
    assert!(user.has_role(["viewer"]).await?);

    user.forget_all_authorization().await?;
    assert_eq!(count("role_assignments").await?, 0);
    assert_eq!(count("permission_assignments").await?, 0);
    assert_eq!(count("model_roles").await?, 0);
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn the_unscoped_verbs_clear_unscoped_rows_but_never_scoped_ones(app: Application) -> laravel::Result<()> {
    let Fixture { user, a, .. } = seed(&app).await?;
    user.grants().until(later(DAY)).assign_role(["editor"]).await?;
    user.grants().in_model(&a).assign_role(["editor"]).await?;
    user.grants()
        .until(later(DAY))
        .give_permission_to(["reports.export"])
        .await?;
    user.grants()
        .in_model(&a)
        .give_permission_to(["reports.export"])
        .await?;
    user.remove_role(["editor"]).await?;
    user.revoke_permission_to(["reports.export"]).await?;
    assert!(!user.has_role(["editor"]).await?);
    assert!(!user.has_permission_to("reports.export").await?);
    assert!(user.grants().in_model(&a).has_role(["editor"]).await?);
    assert!(user.grants().in_model(&a).has_permission_to("reports.export").await?);

    user.grants().until(later(DAY)).assign_role(["reviewer"]).await?;
    user.grants()
        .until(later(DAY))
        .give_permission_to(["posts.publish"])
        .await?;
    user.sync_roles(["viewer"]).await?;
    user.sync_permissions(Vec::<&str>::new()).await?;
    assert!(!user.has_role(["reviewer"]).await?);
    assert!(user.has_role(["viewer"]).await?);
    assert_eq!(user.direct_permission_names().await?, [] as [std::string::String; 0]);
    let unscoped = |table: &'static str| db::table(table).filter(col("scope_type").is_null()).count();
    assert_eq!(unscoped("role_assignments").await?, 0);
    assert_eq!(unscoped("permission_assignments").await?, 0);
    assert_eq!(count("role_assignments").await?, 1);
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn an_unscoped_time_boxed_sync_is_the_complete_unscoped_set(app: Application) -> laravel::Result<()> {
    let Fixture { user, .. } = seed(&app).await?;
    user.assign_role(["editor"]).await?;
    user.give_permission_to(["posts.edit"]).await?;
    user.grants().until(later(DAY)).sync_roles(["viewer"]).await?;
    user.grants()
        .until(later(DAY))
        .sync_permissions(["reports.export"])
        .await?;
    assert!(
        user.role_names().await?.is_empty(),
        "role_names lists the 2.0 links only"
    );
    assert!(!user.has_role(["editor"]).await?);
    assert!(user.has_role(["viewer"]).await?);
    assert!(!user.has_permission_to("posts.edit").await?);
    assert!(user.has_permission_to("reports.export").await?);
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn the_role_in_condition_finds_holders_inside_a_scope(app: Application) -> laravel::Result<()> {
    let Fixture { user, a, b } = seed(&app).await?;
    let other = common::user("bob").await?;
    let global = common::user("cy").await?;
    let expired = common::user("dee").await?;
    user.grants().in_model(&a).assign_role(["editor"]).await?;
    other.grants().in_model(&b).assign_role(["editor"]).await?;
    global.assign_role(["editor"]).await?;
    expired
        .grants()
        .in_model(&a)
        .until(later(HOUR))
        .assign_role(["editor"])
        .await?;
    app.travel_to(later(2 * HOUR));

    let names: Vec<String> = User::query()
        .filter(User::with_role_in(of(&a), ["editor"])?)
        .order_by(User::name.asc())
        .pluck(User::name)
        .await?;
    assert_eq!(names, ["ada", "cy"]);
    assert_eq!(
        User::query()
            .filter(User::with_role_in(vec![of(&a), of(&b)], ["editor"])?)
            .count()
            .await?,
        3
    );
    assert_eq!(
        User::query()
            .filter(User::with_role_in(of(&a), ["viewer"])?)
            .count()
            .await?,
        0
    );

    // The 2.0 condition stays on global roles.
    user.grants().in_model(&a).assign_role(["reviewer"]).await?;
    assert_eq!(User::query().filter(User::with_role(["editor"])).count().await?, 1);
    assert_eq!(User::query().filter(User::with_role(["reviewer"])).count().await?, 0);
    Ok(())
}

#[laravel::test(app = common::create_strict_scopes)]
async fn the_role_in_condition_skips_global_roles_when_strict(app: Application) -> laravel::Result<()> {
    let Fixture { user, a, .. } = seed(&app).await?;
    let global = common::user("cy").await?;
    user.grants().in_model(&a).assign_role(["editor"]).await?;
    global.assign_role(["editor"]).await?;
    let names: Vec<String> = User::query()
        .filter(User::with_role_in(of(&a), ["editor"])?)
        .pluck(User::name)
        .await?;
    assert_eq!(names, ["ada"]);
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn it_refuses_malformed_scopes_and_windows(app: Application) -> laravel::Result<()> {
    let Fixture { user, a, b } = seed(&app).await?;
    let error = user
        .grants()
        .in_scope(vec![of(&a), of(&b)])
        .assign_role(["editor"])
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "A scoped write needs exactly one scope, 2 given; only checks accept several."
    );
    let error = user
        .grants()
        .in_scope(Vec::<ModelRef>::new())
        .has_role(["editor"])
        .await
        .unwrap_err();
    assert!(matches!(error, PermissionsError::EmptyScope));
    assert!(matches!(
        scope(Vec::<ModelRef>::new()),
        Err(PermissionsError::EmptyScope)
    ));
    let error = user
        .grants()
        .in_scope(ModelRef::new("project", "01"))
        .has_role(["editor"])
        .await
        .unwrap_err();
    assert!(matches!(error, PermissionsError::UnsupportedKey(_)), "{error}");

    let error = user
        .grants()
        .between(later(DAY), later(DAY))
        .assign_role(["editor"])
        .await
        .unwrap_err();
    assert!(matches!(error, PermissionsError::InvalidWindow { .. }));
    assert!(error.to_string().contains("must end after it starts"), "{error}");
    let error = user
        .grants()
        .from(later(2 * DAY))
        .until(later(DAY))
        .assign_role(["editor"])
        .await
        .unwrap_err();
    assert!(matches!(error, PermissionsError::InvalidWindow { .. }));

    let error = user.grants().until(later(0)).assign_role(["editor"]).await.unwrap_err();
    assert!(error.to_string().contains("already over"), "{error}");
    let error = user
        .grants()
        .between(later(-2 * DAY), later(-DAY))
        .give_permission_to(["reports.export"])
        .await
        .unwrap_err();
    assert!(matches!(error, PermissionsError::WindowAlreadyEnded(_)));

    // A role holds permissions only.
    let role = permissions().await?.find_role("editor").await?.expect("the role");
    let error = grants(&role)
        .in_model(&a)
        .has_permission_to("posts.edit")
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("cannot hold scoped or time-boxed grants"),
        "{error}"
    );
    assert!(grants(&role).has_permission_to("posts.edit").await?);
    assert_eq!(
        sorted(grants(&role).permission_names().await?),
        ["posts.edit", "posts.view"]
    );

    // Unknown names fail before anything is written.
    assert!(matches!(
        user.grants().in_model(&a).assign_role(["editor", "ghost"]).await,
        Err(PermissionsError::RoleDoesNotExist(_))
    ));
    assert!(matches!(
        user.grants().in_model(&a).give_permission_to(["ghost"]).await,
        Err(PermissionsError::PermissionDoesNotExist(_))
    ));
    assert!(matches!(
        user.grants().in_model(&a).remove_role(["ghost"]).await,
        Err(PermissionsError::RoleDoesNotExist(_))
    ));
    assert_eq!(count("role_assignments").await?, 0);
    assert_eq!(count("permission_assignments").await?, 0);
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn unscoped_goes_back_to_the_two_point_oh_path(app: Application) -> laravel::Result<()> {
    let Fixture { user, a, .. } = seed(&app).await?;
    user.assign_role(["editor"]).await?;
    let handle = user.grants().in_model(&a).unscoped();
    assert!(handle.has_role(["editor"]).await?);
    handle.assign_role(["viewer"]).await?;
    assert_eq!(count("model_roles").await?, 2);
    assert_eq!(count("role_assignments").await?, 0);
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn a_window_opens_inclusive_and_closes_exclusive(app: Application) -> laravel::Result<()> {
    let Fixture { user, a, .. } = seed(&app).await?;
    let from = at("2026-11-10 09:00:00");
    let until = at("2026-11-10 17:00:00");
    user.grants()
        .in_model(&a)
        .between(from, until)
        .assign_role(["editor"])
        .await?;
    user.grants()
        .between(from, until)
        .give_permission_to(["reports.export"])
        .await?;
    let second = SignedDuration::from_secs(1);

    app.travel_to(from - second);
    assert!(!user.grants().in_model(&a).has_permission_to("posts.edit").await?);
    assert!(!user.has_permission_to("reports.export").await?);
    app.travel_to(from);
    assert!(user.grants().in_model(&a).has_permission_to("posts.edit").await?);
    assert_eq!(
        permissions_for_rust_laravel::gate::check(&user, "reports.export").await?,
        Some(true)
    );
    app.travel_to(until - second);
    assert!(user.grants().in_model(&a).has_permission_to("posts.edit").await?);
    app.travel_to(until);
    assert!(!user.grants().in_model(&a).has_permission_to("posts.edit").await?);
    assert_eq!(
        permissions_for_rust_laravel::gate::check(&user, "reports.export").await?,
        None
    );
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn it_answers_as_of_another_moment(app: Application) -> laravel::Result<()> {
    let Fixture { user, a, .. } = seed(&app).await?;
    user.grants()
        .in_model(&a)
        .until(later(DAY))
        .assign_role(["editor"])
        .await?;
    let handle = user.grants().in_model(&a);
    assert!(handle.clone().at(later(23 * HOUR)).has_role(["editor"]).await?);
    assert!(!handle.clone().at(later(DAY)).has_role(["editor"]).await?);
    assert!(handle.at(later(DAY)).at(None).has_role(["editor"]).await?);
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn separate_windows_keep_separate_rows(app: Application) -> laravel::Result<()> {
    let Fixture { user, a, .. } = seed(&app).await?;
    let handle = user.grants().in_model(&a);
    handle
        .clone()
        .between(later(DAY), later(2 * DAY))
        .assign_role(["editor"])
        .await?;
    handle
        .clone()
        .between(later(5 * DAY), later(6 * DAY))
        .assign_role(["editor"])
        .await?;
    handle
        .clone()
        .between(later(5 * DAY), later(6 * DAY))
        .assign_role(["editor"])
        .await?;
    assert_eq!(count("role_assignments").await?, 2);
    app.travel_to(later(DAY));
    assert!(handle.has_role(["editor"]).await?);
    app.travel_to(later(2 * DAY));
    assert!(!handle.has_role(["editor"]).await?);
    app.travel_to(later(2 * DAY));
    assert!(handle.has_role(["editor"]).await?);
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn windows_compose_in_either_order_and_store_utc_wall_time(app: Application) -> laravel::Result<()> {
    let Fixture { user, a, .. } = seed(&app).await?;
    user.grants()
        .until(later(2 * DAY))
        .from(later(DAY))
        .assign_role(["editor"])
        .await?;
    let row = RoleAssignment::query().first().await?.expect("the row");
    let wall = |value: Option<laravel::time::civil::DateTime>| value.map(|value| value.to_string());
    assert_eq!(wall(row.valid_from).as_deref(), Some("2026-11-10T12:00:00"));
    assert_eq!(wall(row.valid_until).as_deref(), Some("2026-11-11T12:00:00"));

    // Sub-second input is cut to the whole second, and the stored wall time is UTC.
    let precise = at("2026-11-12 14:30:15") + SignedDuration::from_millis(750);
    user.grants()
        .in_model(&a)
        .until(precise)
        .assign_role(["viewer"])
        .await?;
    let entry = user
        .grants()
        .assignments()
        .await?
        .into_iter()
        .find(|entry| entry.name == "viewer")
        .expect("the entry");
    assert_eq!(entry.valid_until, Some(at("2026-11-12 14:30:15")));
    app.travel_to(at("2026-11-12 14:30:14"));
    assert!(user.grants().in_model(&a).has_role(["viewer"]).await?);
    app.travel_to(at("2026-11-12 14:30:15"));
    assert!(!user.grants().in_model(&a).has_role(["viewer"]).await?);
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn it_prunes_ended_rows_only_with_a_grace_period(app: Application) -> laravel::Result<()> {
    let Fixture { user, a, .. } = seed(&app).await?;
    user.grants().until(later(HOUR)).assign_role(["editor"]).await?;
    user.grants()
        .in_model(&a)
        .until(later(40 * DAY))
        .assign_role(["editor"])
        .await?;
    user.grants()
        .until(later(2 * HOUR))
        .give_permission_to(["reports.export"])
        .await?;
    user.grants().in_model(&a).assign_role(["editor"]).await?;
    app.travel_to(later(3 * HOUR));
    let api = permissions().await?;
    assert_eq!(api.prune_expired(Some(later(-30 * DAY))).await?, 0);
    assert_eq!(api.prune_expired(None).await?, 2);
    assert_eq!(count("role_assignments").await?, 2);
    assert_eq!(count("permission_assignments").await?, 0);
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn assignments_list_every_row_with_its_scope_and_window(app: Application) -> laravel::Result<()> {
    let Fixture { user, a, .. } = seed(&app).await?;
    user.assign_role(["viewer"]).await?;
    user.grants()
        .in_model(&a)
        .until(later(DAY))
        .assign_role(["editor"])
        .await?;
    user.grants()
        .from(later(DAY))
        .give_permission_to(["reports.export"])
        .await?;
    let entries = user.grants().assignments().await?;
    let json = serde_json::to_value(&entries)?;
    let text = json.to_string();
    assert!(!text.contains("Project") && !text.contains("::"), "{text}");
    assert_eq!(entries.len(), 3);
    let editor = entries.iter().find(|entry| entry.name == "editor").expect("editor");
    assert_eq!(editor.scope, Some(of(&a)));
    assert!(editor.is_active);
    let export = entries
        .iter()
        .find(|entry| entry.name == "reports.export")
        .expect("export");
    assert!(!export.is_active);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn every_scoped_or_time_boxed_call_is_refused_while_assignments_are_off(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let api = permissions().await?;
    api.role("editor").await?;
    api.permission("posts.edit").await?;
    let user = common::user("ada").await?;
    let project = common::project("A", None).await?;

    assert!(disabled(&user.grants().in_model(&project).has_role(["editor"]).await));
    assert!(disabled(&user.grants().until(later(DAY)).assign_role(["editor"]).await));
    assert!(disabled(&user.grants().from(later(0)).assign_role(["editor"]).await));
    assert!(disabled(
        &user
            .grants()
            .between(later(0), later(DAY))
            .assign_role(["editor"])
            .await
    ));
    assert!(disabled(&user.grants().at(later(0)).has_role(["editor"]).await));
    assert!(disabled(&owner(of(&project)).map(|_| ())));
    assert!(disabled(&scope(of(&project)).map(|_| ())));
    assert!(disabled(&api.forget_scope(of(&project)).await));
    assert!(disabled(&api.prune_expired(None).await));
    assert!(disabled(&user.has_role_in(of(&project), ["editor"]).await));
    assert!(disabled(&user.has_permission_in(of(&project), "posts.edit").await));
    assert!(disabled(&User::with_role_in(of(&project), ["editor"]).map(|_| ())));
    assert!(disabled(&api.owned_role(of(&project), "editor").await.map(|_| ())));
    let holder = Holder::roles(of(&user));
    let context = AssignmentContext {
        scope: Some(of(&project)),
        ..AssignmentContext::default()
    };
    assert!(disabled(
        &api.grant_assigned_roles(
            holder.clone(),
            vec!["editor".into()],
            GrantMode::Additive,
            context.clone()
        )
        .await
    ));
    assert!(disabled(
        &api.grant_assigned_permissions(holder.clone(), Vec::new(), GrantMode::Additive, context)
            .await
    ));
    assert!(disabled(
        &api.remove_assigned_roles(holder.clone(), vec!["editor".into()], of(&project))
            .await
    ));
    assert!(disabled(
        &api.revoke_assigned_permissions(holder.clone(), Vec::new(), of(&project))
            .await
    ));
    assert!(disabled(&api.forget_assigned_authorization(holder, of(&project)).await));

    let error = PermissionsError::AssignmentsDisabled.to_string();
    assert!(
        error.starts_with("Scoped and time-boxed assignments are off"),
        "{error}"
    );

    // Reads through the handle stay on the 2.0 grants.
    user.assign_role(["editor"]).await?;
    assert!(user.grants().has_role(["editor"]).await?);
    assert_eq!(user.grants().role_names().await?, ["editor"]);
    let names: Vec<String> = user
        .grants()
        .assignments()
        .await?
        .into_iter()
        .map(|entry| entry.name)
        .collect();
    assert_eq!(names, ["editor"]);
    Ok(())
}
