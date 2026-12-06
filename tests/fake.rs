//! The recording fake (the PHP `FakeTest` and the fake cases of `FacadeAndFakeTest`).

// Integer-keyed fixtures and PHP vectors: string-key builds run `string_keys.rs`.
#![cfg(not(any(
    feature = "uuid-keys",
    feature = "ulid-keys",
    feature = "uuid-scope-keys",
    feature = "ulid-scope-keys"
)))]

mod common;

use std::sync::Arc;

use common::{User, of};
use laravel::testing::prelude::*;
use laravel::time::SignedDuration;
use permissions_for_rust_laravel::{
    HasRoles, PermissionsApi, PermissionsFake, Recorded, owner, permissions, scope_resolver,
};

fn swap(app: &Application) -> Arc<PermissionsFake> {
    let fake = Arc::new(PermissionsFake::new());
    app.swap_as(fake.clone() as Arc<dyn PermissionsApi>);
    fake
}

async fn seed() -> laravel::Result<User> {
    let api = permissions().await?;
    api.permission("posts.edit").await?;
    api.permission("posts.view").await?;
    api.role("editor").await?.give_permission_to(["posts.edit"]).await?;
    api.role("viewer").await?;
    common::user("ada").await
}

#[laravel::test(app = common::create)]
async fn it_records_and_still_performs(app: Application) -> laravel::Result<()> {
    let user = seed().await?;
    let fake = swap(&app);
    let ada = of(&user);
    fake.assert_no_role_assigned();

    user.assign_role(["editor"]).await?;
    assert!(user.has_role(["editor"]).await?, "the write still happened");
    fake.assert_role_assigned(&ada, Some("editor"), None);
    fake.assert_role_assigned(&ada, None, None);

    user.remove_role(["editor"]).await?;
    fake.assert_role_removed(&ada, Some("editor"), None);
    user.sync_roles(["viewer", "editor"]).await?;
    fake.assert_roles_synced(&ada, Some(&["editor", "viewer"]), None);
    fake.assert_roles_synced(&ada, None, None);

    user.give_permission_to(["posts.view"]).await?;
    fake.assert_permission_granted(&ada, Some("posts.view"), None);
    user.revoke_permission_to(["posts.view"]).await?;
    fake.assert_permission_revoked(&ada, Some("posts.view"), None);
    user.sync_permissions(["posts.edit"]).await?;
    fake.assert_permissions_synced(&ada, Some(&["posts.edit"]), None);
    user.forget_all_authorization().await?;
    fake.assert_authorization_forgotten(&ada, None);

    // A role is a holder too.
    let role = permissions().await?.role("viewer").await?;
    fake.assert_role_registered("viewer", None);
    role.give_permission_to(["posts.view"]).await?;
    fake.assert_permission_granted(&of(&role), Some("posts.view"), None);

    permissions().await?.permission("posts.publish").await?;
    fake.assert_permission_registered("posts.publish");
    permissions()
        .await?
        .sync_from(vec!["reports.export".to_owned()])
        .await?;
    fake.assert_synced_from("reports.export");
    permissions().await?.prune_orphans().await?;
    fake.assert_orphans_pruned();
    permissions().await?.forget_cache().await?;
    fake.assert_cache_forgotten();
    assert_eq!(fake.recorded().len(), 13);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_package_s_own_invalidation_is_never_recorded(app: Application) -> laravel::Result<()> {
    let user = seed().await?;
    let fake = swap(&app);
    user.assign_role(["editor"]).await?;
    fake.assert_cache_not_forgotten();
    fake.assert_no_permission_registered();
    fake.assert_nothing_synced_from();
    fake.assert_no_orphans_pruned();
    fake.assert_no_scope_forgotten();
    fake.assert_no_expired_pruned();
    fake.assert_no_role_removed();
    fake.assert_no_roles_synced();
    fake.assert_no_permission_granted();
    fake.assert_no_permission_revoked();
    fake.assert_no_permissions_synced();
    fake.assert_no_authorization_forgotten();
    fake.assert_no_role_registered();
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_refused_write_records_nothing(app: Application) -> laravel::Result<()> {
    let user = seed().await?;
    let fake = swap(&app);
    assert!(user.assign_role(["ghost"]).await.is_err());
    assert!(user.give_permission_to(["ghost"]).await.is_err());
    assert_eq!(fake.recorded(), [] as [permissions_for_rust_laravel::RecordedCall; 0]);
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn it_records_scoped_and_time_boxed_writes(app: Application) -> laravel::Result<()> {
    app.travel_to(common::at("2026-11-09 12:00:00"));
    let user = seed().await?;
    let project = common::project("A", None).await?;
    let fake = swap(&app);
    let ada = of(&user);
    let until = laravel::now().timestamp() + SignedDuration::from_hours(24);

    user.grants()
        .in_model(&project)
        .until(until)
        .assign_role(["editor"])
        .await?;
    fake.assert_role_assigned(&ada, Some("editor"), Some(&of(&project)));
    let call = fake.recorded().pop().expect("a call");
    assert_eq!(call.kind, Recorded::RoleAssigned);
    assert_eq!(call.until, Some(until));
    assert_eq!(call.from, None);

    user.grants().in_model(&project).sync_roles(["viewer"]).await?;
    fake.assert_roles_synced(&ada, Some(&["viewer"]), Some(&of(&project)));
    user.grants().in_model(&project).remove_role(["viewer"]).await?;
    fake.assert_role_removed(&ada, Some("viewer"), Some(&of(&project)));
    user.grants()
        .in_model(&project)
        .give_permission_to(["posts.view"])
        .await?;
    user.grants()
        .in_model(&project)
        .sync_permissions(["posts.edit"])
        .await?;
    user.grants()
        .in_model(&project)
        .revoke_permission_to(["posts.edit"])
        .await?;
    fake.assert_permission_granted(&ada, Some("posts.view"), Some(&of(&project)));
    fake.assert_permissions_synced(&ada, Some(&["posts.edit"]), Some(&of(&project)));
    fake.assert_permission_revoked(&ada, Some("posts.edit"), Some(&of(&project)));
    user.grants().in_model(&project).forget_all_authorization().await?;
    fake.assert_authorization_forgotten(&ada, Some(&of(&project)));

    owner(of(&project))?.role("reviewer").await?;
    fake.assert_role_registered("reviewer", Some(&of(&project)));
    owner(of(&project))?.sync_roles_from(vec!["lead".to_owned()]).await?;
    fake.assert_synced_from("lead");
    permissions().await?.forget_scope(of(&project)).await?;
    fake.assert_scope_forgotten(Some(&of(&project)));
    permissions().await?.prune_expired(None).await?;
    fake.assert_expired_pruned();
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn the_host_resolvers_survive_a_fake_swap(app: Application) -> laravel::Result<()> {
    let user = seed().await?;
    let project = common::project("A", None).await?;
    user.grants().in_model(&project).assign_role(["editor"]).await?;
    let scope = of(&project);
    permissions()
        .await?
        .resolve_scope_using(Some(scope_resolver(move |_, _| Some(vec![scope.clone()]))))
        .await?;
    let fake = swap(&app);
    assert_eq!(
        permissions_for_rust_laravel::gate::check(&user, "posts.edit").await?,
        Some(true)
    );
    fake.resolve_scope_using(None).await?;
    assert_eq!(
        permissions_for_rust_laravel::gate::check(&user, "posts.edit").await?,
        None
    );
    fake.resolve_role_owner_using(None).await?;
    assert!(fake.find_role("editor").await?.is_some());
    assert_eq!(fake.roles().await?.len(), 2);
    assert!(fake.find_permission("posts.edit").await?.is_some());
    assert_eq!(fake.permissions().await?.len(), 2);
    assert!(fake.exists("posts.edit").await?);
    Ok(())
}

#[laravel::test(app = common::create)]
#[should_panic(expected = "] naming [editor].")]
async fn an_assertion_names_what_was_missing(app: Application) {
    let user = seed().await.expect("seeded");
    let fake = swap(&app);
    fake.assert_role_assigned(&of(&user), Some("editor"), None);
}

#[laravel::test(app = common::create)]
#[should_panic(expected = "Expected no RoleAssigned call, but it happened 1 time(s).")]
async fn a_negative_assertion_counts_what_happened(app: Application) {
    let user = seed().await.expect("seeded");
    let fake = swap(&app);
    user.assign_role(["editor"]).await.expect("assigned");
    fake.assert_no_role_assigned();
}

#[laravel::test(app = common::create)]
#[should_panic(expected = "] to be synced to [viewer].")]
async fn a_sync_assertion_matches_the_exact_set(app: Application) {
    let user = seed().await.expect("seeded");
    let fake = swap(&app);
    user.sync_roles(["viewer", "editor"]).await.expect("synced");
    fake.assert_roles_synced(&of(&user), Some(&["viewer"]), None);
}
