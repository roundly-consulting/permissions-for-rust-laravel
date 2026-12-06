//! The README's usage example, run as written.

// Integer-keyed fixtures and PHP vectors: string-key builds run `string_keys.rs`.
#![cfg(not(any(
    feature = "uuid-keys",
    feature = "ulid-keys",
    feature = "uuid-scope-keys",
    feature = "ulid-scope-keys"
)))]

mod common;

use common::at;
use laravel::testing::prelude::*;
use laravel::time::SignedDuration;
use package_toolkit_for_rust_laravel::reference::ModelRef;
use permissions_for_rust_laravel::{HasRoles, permissions};

#[laravel::test(app = common::create_assignments)]
async fn the_readme_example_works(app: Application) -> laravel::Result<()> {
    app.travel_to(at("2026-11-09 12:00:00"));
    let user = common::user("ada").await?;
    let project = common::project("A", None).await?;
    let next_week = laravel::now().timestamp() + SignedDuration::from_hours(7 * 24);

    let api = permissions().await?;
    api.permission("posts.edit").await?;
    api.role("editor").await?.give_permission_to(["posts.edit"]).await?;

    user.assign_role(["editor"]).await?;
    assert!(user.has_role(["editor"]).await?);
    assert!(user.has_permission_to("posts.edit").await?);

    user.grants()
        .in_model(&project)
        .until(next_week)
        .assign_role(["editor"])
        .await?;
    assert!(user.has_permission_in(ModelRef::of(&project), "posts.edit").await?);

    app.get("/before/posts.edit").acting_as(&user).await.assert_see("allow");
    Ok(())
}
