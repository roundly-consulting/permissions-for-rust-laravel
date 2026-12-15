//! Findings from the claude.ai chat review (2026-12-15), each pinned by the scenario that showed it.

// Integer-keyed fixtures: string-key builds run `string_keys.rs`.
#![cfg(not(any(
    feature = "uuid-keys",
    feature = "ulid-keys",
    feature = "uuid-scope-keys",
    feature = "ulid-scope-keys"
)))]

mod common;

use std::sync::{Arc, Mutex};

use common::of;
use laravel::testing::prelude::*;
use package_toolkit_for_rust_laravel::reference::ModelRef;
use permissions_for_rust_laravel::{
    HasRoles, Holder, PermissionArg, PermissionsError, RoleArg, grants, owner, permissions,
};

fn on_sqlite() -> bool {
    std::env::var("DB_CONNECTION").map_or(true, |connection| connection == "sqlite")
}

/// The SQL `work` runs, lower-cased.
async fn statements(work: impl Future<Output = laravel::Result<()>>) -> laravel::Result<Vec<String>> {
    let queries = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen = Arc::clone(&queries);
    laravel::db::listen(move |query| {
        if let Ok(mut seen) = seen.lock() {
            seen.push(query.sql.to_lowercase());
        }
    });
    work.await?;
    let queries = queries.lock().map_or_else(|_| Vec::new(), |queries| queries.clone());
    Ok(queries)
}

fn locked_before_the_write(queries: &[String], holder_table: &str, pivot: &str) -> bool {
    let locked = queries
        .iter()
        .position(|sql| sql.contains(holder_table) && sql.contains("for update"));
    let written = queries
        .iter()
        .position(|sql| (sql.starts_with("delete") || sql.starts_with("insert")) && sql.contains(pivot));
    matches!((locked, written), (Some(locked), Some(written)) if locked < written)
}

#[laravel::test(app = common::create)]
async fn an_authoritative_sync_locks_the_holder_first(app: Application) -> laravel::Result<()> {
    let _ = &app;
    if on_sqlite() {
        return Ok(()); // SQLite compiles no row locks.
    }
    let api = permissions().await?;
    api.permission("posts.edit").await?;
    let editor = api.role("editor").await?;
    let user = common::user("ada").await?;
    let roles = statements(async { Ok(user.sync_roles(["editor"]).await?) }).await?;
    assert!(locked_before_the_write(&roles, "users", "model_roles"), "{roles:#?}");
    let permissions = statements(async { Ok(editor.sync_permissions(["posts.edit"]).await?) }).await?;
    assert!(
        locked_before_the_write(&permissions, "roles", "permission_role"),
        "{permissions:#?}"
    );
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn a_forged_role_argument_is_checked_against_the_stored_role(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let acme = common::tenant("acme").await?;
    let tenant_role = owner(of(&acme))?.role("reviewer").await?;
    let user = common::user("ada").await?;
    let forged = RoleArg::Role {
        id: tenant_role.id,
        name: tenant_role.name.clone(),
        owner_key: String::new(),
    };
    let error = user.assign_role([forged]).await.expect_err("the stored role is owned");
    assert!(matches!(error, PermissionsError::RoleOutsideOwner(_)), "{error}");

    let missing = RoleArg::Role {
        id: 999_999,
        name: "ghost".to_owned(),
        owner_key: String::new(),
    };
    let error = user.assign_role([missing]).await.expect_err("no such role");
    assert!(matches!(error, PermissionsError::RoleDoesNotExist(_)), "{error}");

    let missing = PermissionArg::Permission {
        id: 999_999,
        name: "ghost".to_owned(),
    };
    let error = user
        .give_permission_to([missing])
        .await
        .expect_err("no such permission");
    assert!(matches!(error, PermissionsError::PermissionDoesNotExist(_)), "{error}");
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn an_assignment_serializes_no_morph_type(app: Application) -> laravel::Result<()> {
    let _ = &app;
    permissions().await?.role("editor").await?;
    let user = common::user("ada").await?;
    let project = common::project("p", None).await?;
    user.grants().in_model(&project).assign_role(["editor"]).await?;
    let assignments = user.grants().in_model(&project).assignments().await?;
    let json = serde_json::to_value(&assignments)?;
    assert_eq!(json[0]["scope"], serde_json::json!(project.id), "{json}");
    testing_for_rust_laravel::json::assert_no_class_names(&json);
    assert!(!json.to_string().contains("\"type\""), "{json}");
    Ok(())
}

#[laravel::test(app = common::create)]
async fn without_assignments_a_role_by_name_is_the_global_one(app: Application) -> laravel::Result<()> {
    let _ = &app;
    laravel::db::table("roles")
        .insert(laravel::db::values! { name: "reviewer", owner_key: "tenant:1" })
        .await?;
    let role = permissions().await?.role("reviewer").await?;
    assert_eq!(role.owner_key, "", "the global role, not the tenant's");
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_negative_integer_holder_key_is_refused(app: Application) -> laravel::Result<()> {
    let _ = &app;
    permissions().await?.role("editor").await?;
    let error = grants(Holder::roles(ModelRef::new("user", -5_i64)))
        .assign_role(["editor"])
        .await
        .expect_err("not a canonical key");
    assert!(matches!(error, PermissionsError::UnsupportedKey { .. }), "{error}");
    Ok(())
}
