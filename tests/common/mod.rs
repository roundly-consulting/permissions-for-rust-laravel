//! Host fixtures: users, tenants, projects and teams, with the morph names the PHP contract
//! scenario maps (`user`, `tenant`, `project`, `team`), and the test application.

#![allow(dead_code)]

use laravel::auth::{Authenticatable, RememberToken};
use laravel::foundation::ApplicationBuilder;
use laravel::hash::PasswordHash;
use laravel::http::Request;
use laravel::model::{create, model};
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::reference::ModelRef;
use package_toolkit_for_rust_laravel::reference::RefKey;
use permissions_for_rust_laravel::{
    EnsurePermission, HasPermissions, HasRoles, HostKey, LoadPermissions, PermissionsServiceProvider, ScopeKey, gate,
    host_key_type, scope_key_type,
};

laravel::db::migrations!(fn fixture_migrations = "tests/migrations");

pub const DIR: &str = env!("CARGO_MANIFEST_DIR");

#[model(table = "users", morph = "user")]
#[derive(Authenticatable)]
pub struct User {
    pub id: HostKey,
    #[default]
    #[auth(username)]
    pub name: String,
    #[serde(skip)]
    pub password: PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

impl HasRoles for User {}

#[model(table = "tenants", morph = "tenant")]
pub struct Tenant {
    pub id: ScopeKey,
    #[default]
    pub name: String,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

/// A host model holding direct permissions only.
impl HasPermissions for Tenant {}

#[model(table = "projects", morph = "project")]
pub struct Project {
    pub id: ScopeKey,
    #[default]
    pub name: String,
    pub tenant_id: Option<ScopeKey>,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

#[model(table = "teams", morph = "team")]
pub struct Team {
    pub id: ScopeKey,
    #[default]
    pub name: String,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

pub fn provider() -> PermissionsServiceProvider {
    PermissionsServiceProvider::new()
        .with_morph::<User>()
        .with_morph::<Tenant>()
        .with_morph::<Project>()
        .with_morph::<Team>()
}

/// The test application with extra environment.
pub fn configure_with(envs: &[(&str, &str)]) -> ApplicationBuilder {
    configure_provider(envs, provider())
}

/// The test application with extra environment and a provider of its own.
pub fn configure_provider(envs: &[(&str, &str)], provider: PermissionsServiceProvider) -> ApplicationBuilder {
    let mut all = vec![
        (
            "DB_CONNECTION".to_owned(),
            std::env::var("DB_CONNECTION").unwrap_or_else(|_| "sqlite".to_owned()),
        ),
        (
            "DATABASE_URL".to_owned(),
            std::env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite::memory:".to_owned()),
        ),
        // The key types this build stores (the fixture models are keyed the same way).
        ("PERMISSIONS_KEY_TYPE".to_owned(), host_key_type().to_owned()),
        ("PERMISSIONS_SCOPE_KEY_TYPE".to_owned(), scope_key_type().to_owned()),
    ];
    all.extend(envs.iter().map(|(key, value)| ((*key).to_owned(), (*value).to_owned())));
    testing_for_rust_laravel::app::configure(DIR, provider)
        .with_envs(all)
        .with_migrations(fixture_migrations())
        .with_providers(|providers| {
            providers.add(translatable_for_rust_laravel::TranslatableServiceProvider);
        })
        .refresh_database()
        .with_auth(|auth, _| {
            auth.session::<laravel::model::Users<User>>();
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route
                    .get("/before/{ability}", before)
                    .middleware(LoadPermissions::<User>::new());
                route.get("/before-unloaded/{ability}", before);
                route
                    .get("/before-after-grant/{ability}", before_after_grant)
                    .middleware(LoadPermissions::<User>::new());
                route
                    .get("/before-rolled-back/{ability}", before_rolled_back)
                    .middleware(LoadPermissions::<User>::new());
                route
                    .get("/before-committed/{ability}", before_committed)
                    .middleware(LoadPermissions::<User>::new());
                route
                    .get("/before-in-task/{ability}", before_in_task)
                    .middleware(LoadPermissions::<User>::new());
                route
                    .get("/reports", ok)
                    .middleware(EnsurePermission::<User>::new("reports.export"));
                route
                    .get("/projects/{project}/posts", ok)
                    .middleware(EnsurePermission::<User>::new("posts.view").in_route::<Project>("project"));
                route
                    .get("/misconfigured", ok)
                    .middleware(EnsurePermission::<User>::new("posts.view").in_route::<Project>("project"));
            });
        })
}

/// What `gate::before` answers for the signed-in user inside the request.
async fn before(request: Request) -> laravel::Result<String> {
    let ability = request.route("ability").unwrap_or_default().to_owned();
    let Some(user) = request.user::<User>().await? else {
        return Ok("guest".to_owned());
    };
    Ok(verdict(gate::before(&user, &ability)))
}

fn verdict(answer: Option<bool>) -> String {
    match answer {
        Some(true) => "allow",
        Some(false) => "deny",
        None => "none",
    }
    .to_owned()
}

/// Grants the ability inside the request, then asks `gate::before`: the write refreshes the
/// request's snapshot.
async fn before_after_grant(request: Request) -> laravel::Result<String> {
    let ability = request.route("ability").unwrap_or_default().to_owned();
    let Some(user) = request.user::<User>().await? else {
        return Ok("guest".to_owned());
    };
    let first = verdict(gate::before(&user, &ability));
    user.give_permission_to([ability.as_str()]).await?;
    Ok(format!("{first} {}", verdict(gate::before(&user, &ability))))
}

/// Grants the ability inside a transaction that rolls back, then asks `gate::before` and the
/// database: the rolled-back grant must not stay in the snapshot.
async fn before_rolled_back(request: Request) -> laravel::Result<String> {
    let ability = request.route("ability").unwrap_or_default().to_owned();
    let Some(user) = request.user::<User>().await? else {
        return Ok("guest".to_owned());
    };
    let first = verdict(gate::before(&user, &ability));
    let granted = user.clone();
    let name = ability.clone();
    let rolled_back = laravel::db::transaction(async move |_| -> laravel::Result<()> {
        granted.give_permission_to([name.as_str()]).await?;
        Err(laravel::Error::msg("roll back"))
    })
    .await;
    assert!(rolled_back.is_err());
    let held = user.has_permission_to(ability.as_str()).await?;
    Ok(format!("{first} {} db={held}", verdict(gate::before(&user, &ability))))
}

/// Grants the ability inside a transaction that commits, then asks `gate::before`.
async fn before_committed(request: Request) -> laravel::Result<String> {
    let ability = request.route("ability").unwrap_or_default().to_owned();
    let Some(user) = request.user::<User>().await? else {
        return Ok("guest".to_owned());
    };
    let first = verdict(gate::before(&user, &ability));
    let granted = user.clone();
    let name = ability.clone();
    laravel::db::transaction(async move |_| -> laravel::Result<()> {
        granted.give_permission_to([name.as_str()]).await?;
        Ok(())
    })
    .await?;
    Ok(format!("{first} {}", verdict(gate::before(&user, &ability))))
}

/// Asks `gate::before` from a task the request spawns (as a queued job would run): the
/// request's snapshot never reaches it.
async fn before_in_task(request: Request) -> laravel::Result<String> {
    let ability = request.route("ability").unwrap_or_default().to_owned();
    let Some(user) = request.user::<User>().await? else {
        return Ok("guest".to_owned());
    };
    let here = verdict(gate::before(&user, &ability));
    let context = laravel::context::Context::current().expect("a request context");
    let task = tokio::spawn(context.scope(async move { verdict(gate::before(&user, &ability)) }));
    let there = task.await.map_err(|error| laravel::Error::msg(error.to_string()))?;
    Ok(format!("{here} {there}"))
}

async fn ok() -> laravel::Result<&'static str> {
    Ok("ok")
}

/// Assignments off (the 2.0 behaviour).
pub fn create() -> Application {
    configure_with(&[]).create()
}

/// Assignments on.
pub fn create_assignments() -> Application {
    configure_with(&[("PERMISSIONS_ASSIGNMENTS", "true")]).create()
}

/// Assignments on, with only `User` registered (the README's setup).
pub fn create_users_only() -> Application {
    configure_provider(
        &[("PERMISSIONS_ASSIGNMENTS", "true")],
        PermissionsServiceProvider::new().with_morph::<User>(),
    )
    .create()
}

/// Assignments on, unscoped grants not counting inside a scope.
pub fn create_strict_scopes() -> Application {
    configure_with(&[
        ("PERMISSIONS_ASSIGNMENTS", "true"),
        ("PERMISSIONS_GLOBAL_APPLIES_IN_SCOPE", "false"),
    ])
    .create()
}

pub async fn user(name: &str) -> laravel::Result<User> {
    create!(User {
        name: name.to_owned(),
        password: "secret",
    })
    .await
}

pub async fn tenant(name: &str) -> laravel::Result<Tenant> {
    create!(Tenant { name: name.to_owned() }).await
}

pub async fn project(name: &str, tenant: Option<&Tenant>) -> laravel::Result<Project> {
    create!(Project {
        name: name.to_owned(),
        tenant_id: tenant.map(|tenant| tenant.id),
    })
    .await
}

pub async fn team(name: &str) -> laravel::Result<Team> {
    create!(Team { name: name.to_owned() }).await
}

pub fn of<M>(model: &M) -> ModelRef
where
    M: laravel::model::Model<Key: Into<RefKey>>,
{
    ModelRef::of(model)
}

/// A UTC instant from `Y-m-d H:i:s`.
pub fn at(text: &str) -> Timestamp {
    format!("{}Z", text.replace(' ', "T")).parse().expect("a valid instant")
}
