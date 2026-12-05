//! The host's two optional callbacks (the PHP `ScopeResolvers`), kept in the container rather
//! than on the manager, so a swapped-in fake keeps what the host registered at boot.

use std::fmt;
use std::pin::Pin;
use std::sync::{Arc, PoisonError, RwLock};

use package_toolkit_for_rust_laravel::reference::ModelRef;

/// The ambient scope(s) of a scope-less gate check: `(user, ability)` → the scopes, or `None`
/// for an unscoped check. Synchronous, because a policy's `before` is.
pub type ScopeResolver = Arc<dyn Fn(&ModelRef, &str) -> Option<Vec<ModelRef>> + Send + Sync>;

/// The future a [`RoleOwnerResolver`] returns.
pub type RoleOwnerFuture = Pin<Box<dyn Future<Output = laravel::Result<Option<ModelRef>>> + Send>>;

/// The extra owner whose roles a scope may also use (a project uses its tenant's roles), or
/// `None`.
pub type RoleOwnerResolver = Arc<dyn Fn(ModelRef) -> RoleOwnerFuture + Send + Sync>;

/// The registered resolvers.
#[derive(Default)]
pub struct ScopeResolvers {
    scope: RwLock<Option<ScopeResolver>>,
    role_owner: RwLock<Option<RoleOwnerResolver>>,
}

impl fmt::Debug for ScopeResolvers {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ScopeResolvers")
            .field("scope", &self.scope().is_some())
            .field("role_owner", &self.role_owner().is_some())
            .finish()
    }
}

impl ScopeResolvers {
    pub(crate) fn set_scope(&self, resolver: Option<ScopeResolver>) {
        *self.scope.write().unwrap_or_else(PoisonError::into_inner) = resolver;
    }

    pub(crate) fn set_role_owner(&self, resolver: Option<RoleOwnerResolver>) {
        *self.role_owner.write().unwrap_or_else(PoisonError::into_inner) = resolver;
    }

    pub(crate) fn scope(&self) -> Option<ScopeResolver> {
        self.scope.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    pub(crate) fn role_owner(&self) -> Option<RoleOwnerResolver> {
        self.role_owner.read().unwrap_or_else(PoisonError::into_inner).clone()
    }
}

/// The application's resolvers, or `None` when the provider didn't register them.
pub(crate) async fn current() -> Option<laravel::container::Inject<ScopeResolvers>> {
    laravel::context::Context::current()?;
    laravel::resolve::<ScopeResolvers>().await.ok()
}

/// Wraps an async closure as a [`RoleOwnerResolver`].
pub fn role_owner_resolver<F, Fut>(resolver: F) -> RoleOwnerResolver
where
    F: Fn(ModelRef) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = laravel::Result<Option<ModelRef>>> + Send + 'static,
{
    Arc::new(move |scope| Box::pin(resolver(scope)))
}

/// Wraps a closure as a [`ScopeResolver`].
pub fn scope_resolver<F>(resolver: F) -> ScopeResolver
where
    F: Fn(&ModelRef, &str) -> Option<Vec<ModelRef>> + Send + Sync + 'static,
{
    Arc::new(resolver)
}
