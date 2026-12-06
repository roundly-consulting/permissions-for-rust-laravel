//! The PHP twin's contract fixtures: the schema, the authorization verdicts of one scenario, the
//! stored rows, the fingerprints and the messages.

// Integer-keyed fixtures and PHP vectors: string-key builds run `string_keys.rs`.
#![cfg(not(any(
    feature = "uuid-keys",
    feature = "ulid-keys",
    feature = "uuid-scope-keys",
    feature = "ulid-scope-keys"
)))]

mod common;

use common::{DIR, Project, User, at, of};
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::reference::{ModelRef, RefKey};
use permissions_for_rust_laravel::{
    Assignment, HasRoles, PermissionsError, Role, RoleAssignment, gate, owner, permissions, role_owner_resolver, scope,
};
use serde_json::{Value, json};

const TABLES: [&str; 7] = [
    "permissions",
    "roles",
    "permission_role",
    "model_roles",
    "model_permissions",
    "role_assignments",
    "permission_assignments",
];

#[laravel::test(app = common::create_assignments)]
async fn the_schema_matches_the_php_twin(app: Application) -> laravel::Result<()> {
    let _ = &app;
    // The golden is the PHP twin's SQLite schema; the PostgreSQL leg checks behaviour only.
    if laravel::db::default_connection()?.driver() != laravel::db::Driver::Sqlite {
        return Ok(());
    }
    testing_for_rust_laravel::schema::assert_matches_golden(DIR, "contract/schema.sqlite.json", &TABLES).await
}

struct Scene {
    users: Vec<(&'static str, User)>,
    scopes: Vec<(&'static str, Option<Vec<ModelRef>>)>,
    project_one: ModelRef,
}

/// The PHP scenario, write for write (so every key matches).
async fn scenario(app: &Application) -> laravel::Result<Scene> {
    app.travel_to(at("2026-03-10 12:00:00"));
    let api = permissions().await?;
    for name in [
        "posts.view",
        "posts.edit",
        "posts.delete",
        "reports.export",
        "billing.manage",
    ] {
        api.permission(name).await?;
    }
    api.role("viewer").await?.give_permission_to(["posts.view"]).await?;
    api.role("editor")
        .await?
        .give_permission_to(["posts.view", "posts.edit"])
        .await?;
    api.role("admin")
        .await?
        .give_permission_to([
            "posts.view",
            "posts.edit",
            "posts.delete",
            "reports.export",
            "billing.manage",
        ])
        .await?;

    let tenant_one = common::tenant("one").await?;
    let tenant_two = common::tenant("two").await?;
    let project_one = common::project("one", Some(&tenant_one)).await?;
    let project_two = common::project("two", Some(&tenant_two)).await?;
    let team = common::team("same id as project one").await?;

    owner(of(&tenant_one))?
        .role("reviewer")
        .await?
        .give_permission_to(["posts.delete"])
        .await?;
    owner(of(&tenant_two))?
        .role("reviewer")
        .await?
        .give_permission_to(["reports.export"])
        .await?;
    api.resolve_role_owner_using(Some(role_owner_resolver(|scope: ModelRef| async move {
        let RefKey::Int(id) = scope.id else {
            return Ok(None);
        };
        if scope.kind != "project" {
            return Ok(None);
        }
        let project = Project::query().filter(Project::id.eq(id)).first().await?;
        Ok(project
            .and_then(|project| project.tenant_id)
            .map(|tenant| ModelRef::new("tenant", tenant)))
    })))
    .await?;

    let ada = common::user("ada").await?;
    let bob = common::user("bob").await?;
    let cy = common::user("cy").await?;

    ada.assign_role(["viewer"]).await?;
    ada.give_permission_to(["reports.export"]).await?;
    ada.grants()
        .in_model(&project_one)
        .until(at("2026-03-11 00:00:00"))
        .assign_role(["editor"])
        .await?;
    ada.grants()
        .in_model(&team)
        .from(at("2026-03-12 00:00:00"))
        .assign_role(["admin"])
        .await?;
    ada.grants()
        .between(at("2026-03-01 00:00:00"), at("2026-03-15 00:00:00"))
        .give_permission_to(["billing.manage"])
        .await?;

    bob.grants().in_model(&project_one).assign_role(["reviewer"]).await?;
    bob.grants().in_model(&tenant_two).assign_role(["reviewer"]).await?;
    bob.grants()
        .until(at("2026-03-10 13:00:00"))
        .assign_role(["editor"])
        .await?;
    bob.grants()
        .in_model(&project_two)
        .give_permission_to(["billing.manage"])
        .await?;

    Ok(Scene {
        users: vec![("ada", ada), ("bob", bob), ("cy", cy)],
        scopes: vec![
            ("unscoped", None),
            ("project_one", Some(vec![of(&project_one)])),
            ("project_two", Some(vec![of(&project_two)])),
            ("team", Some(vec![of(&team)])),
            ("tenant_one", Some(vec![of(&tenant_one)])),
            ("tenant_two", Some(vec![of(&tenant_two)])),
            ("project_two_or_team", Some(vec![of(&project_two), of(&team)])),
        ],
        project_one: of(&project_one),
    })
}

const INSTANTS: [&str; 4] = [
    "2026-03-10 12:00:00",
    "2026-03-10 14:00:00",
    "2026-03-12 00:00:00",
    "2026-03-20 00:00:00",
];

const ABILITIES: [&str; 6] = [
    "posts.view",
    "posts.edit",
    "posts.delete",
    "reports.export",
    "billing.manage",
    "unknown.ability",
];

fn sorted(mut names: Vec<String>) -> Vec<String> {
    names.sort();
    names
}

/// Every check of the scenario at every instant, as the PHP fixture lists them.
async fn checks(app: &Application, scene: &Scene, global: bool) -> laravel::Result<Vec<Value>> {
    let mut checks = Vec::new();
    for instant in INSTANTS {
        let moment = at(instant);
        app.travel_to(moment);
        for (user_name, user) in &scene.users {
            for (scope_name, scopes) in &scene.scopes {
                let mut handle = user.grants().at(moment);
                if let Some(scopes) = scopes {
                    handle = handle.in_scope(scopes.clone());
                }
                let mut gate_map = serde_json::Map::new();
                for ability in ABILITIES {
                    let verdict = match scopes {
                        None => gate::check(user, ability).await?,
                        Some(scopes) => gate::check_in(user, ability, &scope(scopes.clone())?).await?,
                    };
                    gate_map.insert(ability.to_owned(), json!(verdict == Some(true)));
                }
                checks.push(json!({
                    "global_applies_in_scope": global,
                    "at": instant,
                    "user": user_name,
                    "scope": scope_name,
                    "roles": sorted(handle.role_names().await?),
                    "permissions": sorted(handle.permission_names().await?),
                    "gate": Value::Object(gate_map),
                }));
            }
        }
    }
    Ok(checks)
}

fn wall(value: Option<Timestamp>) -> Value {
    value.map_or(Value::Null, |value| {
        json!(value.strftime("%Y-%m-%d %H:%M:%S").to_string())
    })
}

/// The entry in the PHP fixture's shape, and its PHP `json_encode` form (the sort key).
fn entry(assignment: &Assignment) -> (String, Value) {
    let scope = assignment.scope.as_ref().map(|scope| {
        let RefKey::Int(id) = scope.id else { unreachable!() };
        (scope.kind.clone(), id)
    });
    let quoted = |value: &Value| value.to_string();
    let key = format!(
        r#"{{"kind":"{}","name":"{}","scope":{},"valid_from":{},"valid_until":{},"is_active":{}}}"#,
        assignment.kind.as_str(),
        assignment.name,
        scope.as_ref().map_or_else(
            || "null".to_owned(),
            |(kind, id)| format!(r#"{{"type":"{kind}","id":{id}}}"#)
        ),
        quoted(&wall(assignment.valid_from)),
        quoted(&wall(assignment.valid_until)),
        assignment.is_active,
    );
    let value = json!({
        "kind": assignment.kind.as_str(),
        "name": assignment.name,
        "scope": scope.map(|(kind, id)| json!({"type": kind, "id": id})),
        "valid_from": wall(assignment.valid_from),
        "valid_until": wall(assignment.valid_until),
        "is_active": assignment.is_active,
    });
    (key, value)
}

async fn traits(scene: &Scene) -> laravel::Result<Value> {
    let mut traits = serde_json::Map::new();
    for (name, user) in &scene.users {
        let in_project = |role: &'static str| {
            User::query()
                .filter(User::with_role_in(scene.project_one.clone(), [role]).expect("assignments are on"))
                .filter(User::id.eq(user.id))
                .exists()
        };
        traits.insert(
            (*name).to_owned(),
            json!({
                "has_role_viewer": user.has_role(["viewer"]).await?,
                "has_role_editor": user.has_role(["editor"]).await?,
                "has_role_reviewer": user.has_role(["reviewer"]).await?,
                "has_permission_billing": user.has_permission_to("billing.manage").await?,
                "has_permission_edit": user.has_permission_to("posts.edit").await?,
                "role_names": sorted(user.role_names().await?),
                "direct_permissions": sorted(user.direct_permission_names().await?),
                "all_permissions": sorted(user.all_permission_names().await?),
                "role_in_project_one": in_project("reviewer").await?,
                "editor_in_project_one": in_project("editor").await?,
                "viewer_query": User::query()
                    .filter(User::with_role(["viewer"]))
                    .filter(User::id.eq(user.id))
                    .exists()
                    .await?,
            }),
        );
    }
    Ok(Value::Object(traits))
}

async fn assignments(scene: &Scene) -> laravel::Result<Value> {
    let mut all = serde_json::Map::new();
    for (name, user) in &scene.users {
        let mut entries: Vec<(String, Value)> = user.grants().assignments().await?.iter().map(entry).collect();
        entries.sort_by(|left, right| left.0.cmp(&right.0));
        all.insert(
            (*name).to_owned(),
            Value::Array(entries.into_iter().map(|(_, value)| value).collect()),
        );
    }
    Ok(Value::Object(all))
}

fn create_strict() -> Application {
    common::create_strict_scopes()
}

#[laravel::test(app = common::create_assignments)]
async fn the_verdicts_rows_and_assignments_match_the_php_twin(app: Application) -> laravel::Result<()> {
    // The goldens carry the ids SQLite hands out from a fresh database (as the PHP twin's
    // fixture test does, which runs on SQLite only).
    if laravel::db::default_connection()?.driver() != laravel::db::Driver::Sqlite {
        return Ok(());
    }
    let scene = scenario(&app).await?;
    let mut checks_all = checks(&app, &scene, true).await?;

    // The PHP fixture flips `global_applies_in_scope` mid-test; here a second application with
    // it off runs the same scenario.
    let strict = create_strict();
    let strict_checks = strict
        .scope(async || {
            let scene = scenario(&strict).await?;
            checks(&strict, &scene, false).await
        })
        .await?;
    checks_all.extend(strict_checks);

    app.travel_to(at("2026-03-10 12:00:00"));
    let verdicts = json!({
        "checks": checks_all,
        "traits": traits(&scene).await?,
        "assignments": assignments(&scene).await?,
    });
    testing_for_rust_laravel::goldens::assert_json_matches(DIR, "contract/verdicts.json", &verdicts);

    let mut roles = Vec::new();
    for role in Role::query()
        .order_by(Role::owner_key.asc())
        .order_by(Role::name.asc())
        .get()
        .await?
    {
        roles.push(json!({
            "name": role.name,
            "owner_type": role.owner_type,
            "owner_id": role.owner_id,
            "owner_key": role.owner_key,
        }));
    }
    let role_names: std::collections::HashMap<i64, String> = Role::query()
        .get()
        .await?
        .into_iter()
        .map(|role| (role.id, role.name))
        .collect();
    let permission_names: std::collections::HashMap<i64, String> = permissions_for_rust_laravel::Permission::query()
        .get()
        .await?
        .into_iter()
        .map(|permission| (permission.id, permission.name))
        .collect();
    let holders: std::collections::HashMap<i64, &str> =
        scene.users.iter().map(|(name, user)| (user.id, *name)).collect();
    let civil = |value: Option<laravel::time::civil::DateTime>| {
        value.map_or(Value::Null, |value| {
            json!(value.strftime("%Y-%m-%d %H:%M:%S").to_string())
        })
    };

    let mut role_rows = Vec::new();
    for row in RoleAssignment::query()
        .order_by(RoleAssignment::fingerprint.asc())
        .get()
        .await?
    {
        role_rows.push(json!({
            "grant": role_names[&row.role_id],
            "model_type": row.model_type,
            "holder": holders[&row.model_id],
            "scope_type": row.scope_type,
            "scope_id": row.scope_id,
            "valid_from": civil(row.valid_from),
            "valid_until": civil(row.valid_until),
            "fingerprint": row.fingerprint.trim_end(),
        }));
    }
    let mut permission_rows = Vec::new();
    for row in permissions_for_rust_laravel::PermissionAssignment::query()
        .order_by(permissions_for_rust_laravel::PermissionAssignment::fingerprint.asc())
        .get()
        .await?
    {
        permission_rows.push(json!({
            "grant": permission_names[&row.permission_id],
            "model_type": row.model_type,
            "holder": holders[&row.model_id],
            "scope_type": row.scope_type,
            "scope_id": row.scope_id,
            "valid_from": civil(row.valid_from),
            "valid_until": civil(row.valid_until),
            "fingerprint": row.fingerprint.trim_end(),
        }));
    }
    testing_for_rust_laravel::goldens::assert_json_matches(
        DIR,
        "contract/rows.json",
        &json!({
            "roles": roles,
            "role_assignments": role_rows,
            "permission_assignments": permission_rows,
        }),
    );
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn the_sync_before_gives_the_same_unscoped_verdicts(app: Application) -> laravel::Result<()> {
    let scene = scenario(&app).await?;
    let golden = testing_for_rust_laravel::goldens::json(DIR, "contract/verdicts.json");
    for instant in INSTANTS {
        app.travel_to(at(instant));
        for (user_name, user) in &scene.users {
            let expected = golden["checks"]
                .as_array()
                .expect("checks")
                .iter()
                .find(|check| {
                    check["global_applies_in_scope"] == json!(true)
                        && check["at"] == json!(instant)
                        && check["user"] == json!(user_name)
                        && check["scope"] == json!("unscoped")
                })
                .expect("the unscoped check");
            for ability in ABILITIES {
                // `before` reads the request's snapshot, which `LoadPermissions` took.
                let verdict = app.get(format!("/before/{ability}")).acting_as(user).await.text() == "allow";
                assert_eq!(
                    json!(verdict),
                    expected["gate"][ability],
                    "{user_name} {ability} at {instant}"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn the_messages_match_the_php_twin() {
    let golden = testing_for_rust_laravel::goldens::json(DIR, "contract/messages.json");
    let cases = [
        (
            "role_does_not_exist",
            PermissionsError::RoleDoesNotExist("ghost".to_owned()),
        ),
        (
            "permission_does_not_exist",
            PermissionsError::PermissionDoesNotExist("posts.ghost".to_owned()),
        ),
        (
            "invalid_window",
            PermissionsError::InvalidWindow {
                from: at("2026-03-10 12:00:00"),
                until: at("2026-03-10 11:00:00"),
            },
        ),
        (
            "window_already_ended",
            PermissionsError::WindowAlreadyEnded(at("2026-03-09 00:00:00")),
        ),
        ("one_scope_to_write_0", PermissionsError::OneScopeToWrite(0)),
        ("one_scope_to_write_2", PermissionsError::OneScopeToWrite(2)),
        ("empty_scope", PermissionsError::EmptyScope),
        (
            "role_outside_owner",
            PermissionsError::RoleOutsideOwner("reviewer".to_owned()),
        ),
        (
            "missing_scope_parameter",
            PermissionsError::MissingScopeParameter("project".to_owned()),
        ),
        (
            "invalid_stored_date",
            PermissionsError::InvalidStoredDate("valid_until"),
        ),
    ];
    for (key, error) in &cases {
        assert_eq!(json!(error.to_string()), golden[key], "{key}");
    }
    // The one deliberate difference: PHP's message names its config key and the publish step;
    // Rust names the setting a Rust host actually sets.
    let php = golden["assignments_disabled"].as_str().expect("message");
    assert_eq!(
        php,
        "Scoped and time-boxed assignments are off; publish and run the permissions migrations, then set \
         permissions.assignments.enabled."
    );
    assert_eq!(
        PermissionsError::AssignmentsDisabled.to_string(),
        "Scoped and time-boxed assignments are off; run the permissions migrations, then set \
         PERMISSIONS_ASSIGNMENTS=true."
    );
    // The type system rules these out: a grant argument is a name or a saved row.
    let unrepresentable = [
        "invalid_type_role",
        "invalid_type_permission",
        "unsaved_model_role",
        "unsaved_model_permission",
    ];
    let covered = cases.len() + unrepresentable.len() + 1;
    assert_eq!(golden.as_object().expect("messages").len(), covered);
}
