//! Tenant-owned roles (the PHP `OwnedRolesTest`).

// Integer-keyed fixtures and PHP vectors: string-key builds run `string_keys.rs`.
#![cfg(not(any(
    feature = "uuid-keys",
    feature = "ulid-keys",
    feature = "uuid-scope-keys",
    feature = "ulid-scope-keys"
)))]

mod common;

use common::{Project, Tenant, User, of};
use laravel::db;
use laravel::model::create;
use laravel::testing::prelude::*;
use package_toolkit_for_rust_laravel::reference::{ModelRef, RefKey};
use permissions_for_rust_laravel::{HasRoles, PermissionsError, Role, owner, permissions, role_owner_resolver};

struct Fixture {
    acme: Tenant,
    globex: Tenant,
    user: User,
}

async fn seed() -> laravel::Result<Fixture> {
    let api = permissions().await?;
    for name in ["posts.edit", "posts.review", "posts.view"] {
        api.permission(name).await?;
    }
    Ok(Fixture {
        acme: common::tenant("acme").await?,
        globex: common::tenant("globex").await?,
        user: common::user("ada").await?,
    })
}

async fn count(table: &str) -> laravel::Result<u64> {
    db::table(table).count().await
}

/// Projects use their tenant's roles.
async fn tenant_of_project() -> laravel::Result<()> {
    permissions()
        .await?
        .resolve_role_owner_using(Some(role_owner_resolver(|scope: ModelRef| async move {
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
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn two_owners_each_define_a_role_of_the_same_name(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let Fixture { acme, globex, .. } = seed().await?;
    let api = permissions().await?;
    let global = api.role("editor").await?;
    let acme_editor = owner(of(&acme))?.role("editor").await?;
    let globex_editor = owner(of(&globex))?.role("editor").await?;
    assert_ne!(global.id, acme_editor.id);
    assert_ne!(acme_editor.id, globex_editor.id);
    assert!(acme_editor.is_owned());
    assert!(!global.is_owned());
    assert_eq!(acme_editor.owner(), Some(of(&acme)));
    assert_eq!(owner(of(&acme))?.role("editor").await?.id, acme_editor.id);
    assert_eq!(
        owner(of(&acme))?.find_role("editor").await?.map(|role| role.id),
        Some(acme_editor.id)
    );
    assert!(owner(of(&acme))?.find_role("ghost").await?.is_none());
    assert_eq!(api.find_role("editor").await?.map(|role| role.id), Some(global.id));
    let names: Vec<String> = api.roles().await?.into_iter().map(|role| role.name).collect();
    assert_eq!(names, ["editor"]);
    assert_eq!(api.role("editor").await?.id, global.id);
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn a_name_resolves_to_the_owner_role_before_the_global_one(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let Fixture { acme, globex, user } = seed().await?;
    permissions()
        .await?
        .role("editor")
        .await?
        .give_permission_to(["posts.view"])
        .await?;
    owner(of(&acme))?
        .role("editor")
        .await?
        .give_permission_to(["posts.edit"])
        .await?;
    user.grants().in_model(&acme).assign_role(["editor"]).await?;
    let here = user.grants().in_model(&acme);
    assert!(here.has_permission_to("posts.edit").await?);
    assert!(!here.has_permission_to("posts.view").await?);
    assert!(!user.grants().in_model(&globex).has_role(["editor"]).await?);

    // No owned role of that name: the global one.
    permissions()
        .await?
        .role("viewer")
        .await?
        .give_permission_to(["posts.view"])
        .await?;
    user.grants().in_model(&acme).assign_role(["viewer"]).await?;
    assert!(user.grants().in_model(&acme).has_permission_to("posts.view").await?);
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn an_owned_role_never_leaves_its_owner(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let Fixture { acme, globex, user } = seed().await?;
    let reviewer = owner(of(&acme))?.role("reviewer").await?;
    let project = common::project("p", Some(&acme)).await?;
    let outside = |outcome: Result<(), PermissionsError>| {
        let error = outcome.unwrap_err();
        assert!(matches!(error, PermissionsError::RoleOutsideOwner(_)), "{error}");
        assert!(error.to_string().contains("belongs to another owner"), "{error}");
    };
    outside(user.grants().in_model(&globex).assign_role([&reviewer]).await);
    outside(user.grants().in_model(&project).assign_role([&reviewer]).await);
    outside(user.assign_role([&reviewer]).await);
    outside(
        user.grants()
            .until(laravel::now().timestamp() + laravel::time::SignedDuration::from_hours(24))
            .assign_role([&reviewer])
            .await,
    );
    assert!(matches!(
        user.grants().in_model(&project).assign_role(["reviewer"]).await,
        Err(PermissionsError::RoleDoesNotExist(_))
    ));
    assert_eq!(count("role_assignments").await?, 0);
    assert_eq!(count("model_roles").await?, 0);

    // Inside its owner it is fine.
    user.grants().in_model(&acme).assign_role([&reviewer]).await?;
    assert!(user.grants().in_model(&acme).has_role(["reviewer"]).await?);
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn the_role_owner_resolver_widens_roles_to_sub_scopes(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let Fixture { acme, globex, user } = seed().await?;
    owner(of(&acme))?
        .role("reviewer")
        .await?
        .give_permission_to(["posts.review"])
        .await?;
    let project = common::project("p", Some(&acme)).await?;
    let foreign = common::project("f", Some(&globex)).await?;
    tenant_of_project().await?;
    user.grants().in_model(&project).assign_role(["reviewer"]).await?;
    assert!(
        user.grants()
            .in_model(&project)
            .has_permission_to("posts.review")
            .await?
    );
    assert!(matches!(
        user.grants().in_model(&foreign).assign_role(["reviewer"]).await,
        Err(PermissionsError::RoleDoesNotExist(_))
    ));

    permissions().await?.resolve_role_owner_using(None).await?;
    assert!(matches!(
        user.grants().in_model(&project).assign_role(["reviewer"]).await,
        Err(PermissionsError::RoleDoesNotExist(_))
    ));

    // An owner reference whose key isn't canonical is refused, never aliased.
    permissions()
        .await?
        .resolve_role_owner_using(Some(role_owner_resolver(|_| async {
            Ok(Some(ModelRef::new("tenant", "01")))
        })))
        .await?;
    permissions().await?.role("viewer").await?;
    assert!(matches!(
        user.grants().in_model(&project).assign_role(["viewer"]).await,
        Err(PermissionsError::UnsupportedKey(_))
    ));
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn removing_a_name_removes_every_role_it_can_mean(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let Fixture { acme, user, .. } = seed().await?;
    let global = permissions().await?.role("editor").await?;
    owner(of(&acme))?.role("editor").await?;
    user.grants()
        .in_model(&acme)
        .assign_role(vec![
            permissions_for_rust_laravel::RoleArg::from("editor"),
            (&global).into(),
        ])
        .await?;
    assert_eq!(count("role_assignments").await?, 2);
    user.grants().in_model(&acme).remove_role(["editor"]).await?;
    assert_eq!(count("role_assignments").await?, 0);
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn owners_list_and_sync_their_roles_without_duplicates(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let Fixture { acme, globex, .. } = seed().await?;
    let names = vec!["administrator".to_owned(), "editor".to_owned()];
    let result = owner(of(&acme))?.sync_roles_from(names.clone()).await?;
    let again = owner(of(&acme))?.sync_roles_from(names.clone()).await?;
    permissions().await?.sync_roles_from(names).await?;
    assert_eq!(result.created, ["administrator", "editor"]);
    assert_eq!(again.created, [] as [std::string::String; 0]);
    assert_eq!(again.existing, ["administrator", "editor"]);
    let listed: Vec<String> = owner(of(&acme))?
        .roles()
        .await?
        .into_iter()
        .map(|role| role.name)
        .collect();
    assert_eq!(listed, ["administrator", "editor"]);
    assert!(owner(of(&globex))?.roles().await?.is_empty());
    let global: Vec<String> = permissions()
        .await?
        .roles()
        .await?
        .into_iter()
        .map(|role| role.name)
        .collect();
    assert_eq!(global, ["administrator", "editor"]);
    assert_eq!(Role::query().count().await?, 4);
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn the_schema_keeps_one_role_name_per_owner(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let Fixture { acme, .. } = seed().await?;
    owner(of(&acme))?.role("editor").await?;
    let duplicate = create!(Role {
        name: "editor".to_owned(),
        owner_type: Some("tenant".to_owned()),
        owner_id: Some(acme.id),
        owner_key: format!("tenant:{}", acme.id),
    })
    .await;
    assert!(duplicate.is_err());
    create!(Role {
        name: "admin".to_owned()
    })
    .await?;
    assert!(
        create!(Role {
            name: "admin".to_owned()
        })
        .await
        .is_err()
    );
    Ok(())
}

#[laravel::test(app = common::create_assignments)]
async fn an_owned_role_never_serializes_its_owner_type(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let Fixture { acme, .. } = seed().await?;
    let role = owner(of(&acme))?.role("editor").await?;
    let json = serde_json::to_value(Role::query().filter(Role::id.eq(role.id)).first().await?)?;
    let object = json.as_object().expect("an object");
    assert!(
        !object.contains_key("owner_type") && !object.contains_key("owner_key"),
        "{json}"
    );
    assert_eq!(object["owner_id"], serde_json::json!(acme.id));
    assert!(!json.to_string().contains("tenant"), "{json}");
    Ok(())
}
