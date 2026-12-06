//! The route middleware: [`EnsurePermission`] (the PHP `EnsurePermission`) and
//! [`LoadPermissions`], which takes the snapshot a policy's synchronous `before` reads.

use std::fmt;
use std::marker::PhantomData;

use laravel::auth::Authenticatable;
use laravel::http::{Middleware, Next, Request, Response};
use laravel::model::Model;
use package_toolkit_for_rust_laravel::reference::{ModelRef, RefKey};

use crate::keys::{self, ScopeKey};

use crate::error::PermissionsError;
use crate::gate;
use crate::traits::HasRoles;

/// Takes the signed-in user's permission snapshot for the request, so
/// [`gate::before`](crate::gate::before) can answer in a policy. Guests pass untouched.
///
/// ```ignore
/// route.middleware(LoadPermissions::<User>::new()).group(|route| { /* ... */ });
/// ```
pub struct LoadPermissions<U> {
    user: PhantomData<fn() -> U>,
}

impl<U> LoadPermissions<U> {
    /// The middleware.
    pub const fn new() -> Self {
        Self { user: PhantomData }
    }
}

impl<U> Default for LoadPermissions<U> {
    fn default() -> Self {
        Self::new()
    }
}

impl<U> Clone for LoadPermissions<U> {
    fn clone(&self) -> Self {
        Self::new()
    }
}

impl<U> fmt::Debug for LoadPermissions<U> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("LoadPermissions").finish()
    }
}

impl<U> Middleware for LoadPermissions<U>
where
    U: HasRoles + Authenticatable,
{
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let user = request.user::<U>().await?;
        gate::scope(async move {
            if let Some(user) = user {
                gate::remember(&user).await?;
            }
            Ok(next.run(request).await)
        })
        .await
    }
}

type Finder = fn(ScopeKey) -> std::pin::Pin<Box<dyn Future<Output = laravel::Result<Option<ModelRef>>> + Send>>;

/// Lets a request through only when the signed-in user holds a permission, optionally inside
/// the model a route parameter names (`403` otherwise, also for guests).
///
/// ```ignore
/// route.get("/reports", reports::index).middleware(EnsurePermission::<User>::new("reports.view"));
/// route
///     .get("/projects/{project}/posts", posts::index)
///     .middleware(EnsurePermission::<User>::new("posts.view").in_route::<Project>("project"));
/// ```
///
/// The route parameter must be the model's key ([`ScopeKey`]) in its canonical form: `05` or
/// `+5` never alias the model `5`, an upper-case UUID or a lower-case ULID never alias the stored
/// one (`404`, as an unknown key). A route without the parameter fails
/// with [`PermissionsError::MissingScopeParameter`].
pub struct EnsurePermission<U> {
    permission: String,
    scope: Option<(String, Finder)>,
    user: PhantomData<fn() -> U>,
}

impl<U> EnsurePermission<U> {
    /// The middleware for `permission`, unscoped.
    pub fn new(permission: impl Into<String>) -> Self {
        Self {
            permission: permission.into(),
            scope: None,
            user: PhantomData,
        }
    }

    /// Checks the permission inside the `M` model the route parameter `parameter` names.
    #[must_use]
    pub fn in_route<M>(mut self, parameter: impl Into<String>) -> Self
    where
        M: Model<Key = ScopeKey>,
    {
        fn find<M: Model<Key = ScopeKey>>(
            id: ScopeKey,
        ) -> std::pin::Pin<Box<dyn Future<Output = laravel::Result<Option<ModelRef>>> + Send>> {
            Box::pin(async move {
                let found = laravel::db::table(M::META.table)
                    .filter(laravel::db::col(M::META.key.name()).eq(id))
                    .exists()
                    .await?;
                Ok(found.then(|| ModelRef::new(M::META.morph, keys::to_ref(&id, keys::scope_key_type()))))
            })
        }
        self.scope = Some((parameter.into(), find::<M>));
        self
    }
}

impl<U> Clone for EnsurePermission<U> {
    fn clone(&self) -> Self {
        Self {
            permission: self.permission.clone(),
            scope: self.scope.clone(),
            user: PhantomData,
        }
    }
}

impl<U> fmt::Debug for EnsurePermission<U> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EnsurePermission")
            .field("permission", &self.permission)
            .field("scope", &self.scope.as_ref().map(|(parameter, _)| parameter))
            .finish()
    }
}

impl<U> Middleware for EnsurePermission<U>
where
    U: HasRoles + Authenticatable,
    U::Key: Into<RefKey>,
{
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let Some(user) = request.user::<U>().await? else {
            return Err(laravel::abort(403));
        };
        let mut grants = user.grants();
        if let Some((parameter, find)) = &self.scope {
            let Some(value) = request.route(parameter) else {
                return Err(PermissionsError::MissingScopeParameter(parameter.clone()).into());
            };
            let Some(id) = keys::scope(&RefKey::String(value.to_owned())) else {
                return Err(laravel::abort(404));
            };
            let Some(scope) = find(id).await? else {
                return Err(laravel::abort(404));
            };
            grants = grants.in_scope(scope);
        }
        if !grants.has_permission_to(self.permission.as_str()).await? {
            return Err(laravel::abort(403));
        }
        Ok(next.run(request).await)
    }
}
