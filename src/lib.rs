//! Roles and permissions for Laravel Rust: an additive grant registry with scoped and time-boxed
//! assignments, tenant-owned roles, a cached permission catalog and policy helpers. The Rust twin
//! of `permissions-for-laravel`: the same tables, the same verdicts.
//!
//! The public API comes in three layers that run the same code:
//!
//! - [`permissions()`]: the facade stand-in, resolving the [`PermissionsApi`] contract from the
//!   container (a test can swap in [`PermissionsFake`]), with the handles [`grants`], [`owner`]
//!   and [`scope`];
//! - [`PermissionsManager`]: the contract's implementation, for dependency injection;
//! - [`actions`]: the use cases themselves.
//!
//! Host models get the PHP traits' methods with `impl HasRoles for User {}`. Roles and
//! permissions sit on top of `#[policy]`: call [`gate::before`] from a policy's `before`, or
//! [`gate::check`] from an async ability method.
//!
//! ```ignore
//! Application::configure().with_providers(|providers| {
//!     providers.add(PermissionsServiceProvider::new().with_morph::<User>());
//! });
//! ```

use laravel::container::Inject;

pub mod actions;
mod commands;
mod config;
mod contract;
pub mod data;
mod enums;
mod error;
mod fake;
pub mod gate;
mod handle;
mod keys;
mod manager;
mod middleware;
mod models;
mod provider;
mod support;
mod traits;

pub use config::{Flag, PermissionsConfig};
pub use contract::PermissionsApi;
pub use data::{
    Assignment, AssignmentContext, CatalogEntry, Holder, HolderKind, PermissionArg, PrunedOrphans, RoleArg,
    SkippedMorph, SyncResult,
};
pub use enums::{AssignmentKind, GrantMode};
pub use error::{PermissionsError, Result};
pub use fake::{PermissionsFake, Recorded, RecordedCall};
pub use handle::{HolderGrants, OwnedRoles, PermissionScope, Scopes, grants, model_ref, owner, scope};
pub use keys::{HostKey, ScopeKey, host_key_type, scope_key_type};
pub use manager::PermissionsManager;
pub use middleware::{EnsurePermission, LoadPermissions};
pub use models::{Permission, PermissionAssignment, PermissionFactory, Role, RoleAssignment, RoleFactory};
pub use provider::PermissionsServiceProvider;
pub use support::morphs::{MorphTables, register_morph};
pub use support::resolvers::{
    RoleOwnerFuture, RoleOwnerResolver, ScopeResolver, ScopeResolvers, role_owner_resolver, scope_resolver,
};
pub use traits::{HasPermissions, HasRoles};

// Hosts pass holders and scopes (`ModelRef`), implement the contract (`async_trait`) and read the
// enums' labels (`Helpers`, also the derive for their own permission enums) without adding the
// toolkit themselves.
pub use enums_for_rust_laravel::Helpers;
pub use package_toolkit_for_rust_laravel::async_trait;
pub use package_toolkit_for_rust_laravel::reference::{ModelRef, RefKey};

/// The package's API, as registered in the container: the manager, or a fake in tests.
///
/// # Errors
///
/// [`NoApplication`](package_toolkit_for_rust_laravel::app::NoApplication) outside a running
/// application (never a panic), or the container's error when the provider isn't registered.
pub async fn permissions() -> laravel::Result<Inject<dyn PermissionsApi>> {
    package_toolkit_for_rust_laravel::app::resolve::<dyn PermissionsApi>().await
}

/// The values of a field-less enum, as names for [`PermissionsApi::sync_from`] (the PHP
/// `syncFrom(MyEnum::class)`): each case's `#[helpers(value)]` or serde name.
pub fn enum_names<E: enums_for_rust_laravel::Helpers>() -> Vec<String> {
    E::values().iter().map(ToString::to_string).collect()
}
