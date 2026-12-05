//! The service provider: config, the API, the resolvers, the catalog invalidation, the commands
//! and the migrations.

use std::sync::Arc;

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::event::{Dispatcher, Event};
use laravel::foundation::ServiceProvider;
use laravel::model::{Created, Deleted, Model, Updated};

use crate::config::PermissionsConfig;
use crate::contract::PermissionsApi;
use crate::error::PermissionsError;
use crate::manager::PermissionsManager;
use crate::models::{Permission, Role};
use crate::support::catalog;
use crate::support::morphs::{MorphTable, MorphTables};
use crate::support::resolvers::ScopeResolvers;

laravel::db::migrations!(fn migrations = "database/migrations");

/// Registers the package: its config, the [`PermissionsApi`], the scope resolvers, the catalog
/// invalidation on every role and permission write, the `permissions:*` commands and the
/// migrations. The settings are checked at boot, so a typo stops the boot.
///
/// ```ignore
/// providers.add(PermissionsServiceProvider::new().with_morph::<User>().with_morph::<Project>());
/// ```
#[derive(Debug, Clone, Default)]
pub struct PermissionsServiceProvider {
    morphs: Vec<MorphTable>,
}

impl PermissionsServiceProvider {
    /// The provider.
    pub const fn new() -> Self {
        Self { morphs: Vec::new() }
    }

    /// Registers `M`'s table under its morph name, for
    /// [`prune_orphans`](crate::PermissionsApi::prune_orphans).
    #[must_use]
    pub fn with_morph<M: Model>(mut self) -> Self {
        self.morphs.push(MorphTable::of::<M>());
        self
    }
}

/// Invalidates the catalog after a role or permission row changes, once the write commits.
async fn invalidate() -> laravel::Result<()> {
    catalog::forget_after_commit().await?;
    Ok(())
}

fn listen(events: &mut Dispatcher) {
    events
        .listen_at_dispatch(async |_: Event<Created<Role>>| invalidate().await)
        .listen_at_dispatch(async |_: Event<Updated<Role>>| invalidate().await)
        .listen_at_dispatch(async |_: Event<Deleted<Role>>| invalidate().await)
        .listen_at_dispatch(async |_: Event<Created<Permission>>| invalidate().await)
        .listen_at_dispatch(async |_: Event<Updated<Permission>>| invalidate().await)
        .listen_at_dispatch(async |_: Event<Deleted<Permission>>| invalidate().await);
}

impl ServiceProvider for PermissionsServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        package_toolkit_for_rust_laravel::configure(config, env);
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.instance_as(Arc::new(PermissionsManager) as Arc<dyn PermissionsApi>);
        app.instance(ScopeResolvers::default());
        app.instance(MorphTables::new(&self.morphs));
        app.discover(env!("CARGO_CRATE_NAME"));
        listen(app.events());
        if app.config().section::<PermissionsConfig>().run_migrations {
            app.migrations().add(migrations());
        }
    }

    // The trait's method is async; checking the settings needs no await.
    #[allow(clippy::unused_async_trait_impl)]
    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        app.config()
            .section::<PermissionsConfig>()
            .validate()
            .map_err(PermissionsError::InvalidConfiguration)?;
        Ok(())
    }
}
