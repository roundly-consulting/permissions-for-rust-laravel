//! Policy helpers: roles and permissions as a layer on top of `#[policy]` (the PHP
//! `Gate::before` hook).
//!
//! Laravel Rust has no `Gate::before` and no string abilities, and a policy's `before` is
//! synchronous. So the verdict comes in two forms with PHP's rules (an exact permission name;
//! `Some(true)` or `None`, never `Some(false)`; the ambient scope resolver; the
//! `register_gate_check` switch):
//!
//! - [`before`]: synchronous, for a policy's `before`. It answers from the request's snapshot,
//!   which the [`LoadPermissions`](crate::LoadPermissions) middleware (or [`remember`]) takes.
//!   Without a snapshot for this user it answers `None`, so the ability method decides.
//! - [`check`] / [`check_in`]: asynchronous and live, for an async ability method.
//!
//! ```ignore
//! #[policy]
//! impl PostPolicy {
//!     fn before(user: &User, ability: &str) -> Option<bool> {
//!         permissions_for_rust_laravel::gate::before(user, &format!("posts.{ability}"))
//!     }
//!     // ...
//! }
//! ```
//!
//! Use `before` only in a policy whose abilities take no record: PHP lets a record-scoped check
//! (`can('update', $post)`) through to the policy, so a coarse permission never overrides
//! ownership. The snapshot is the request's own: it never reaches a job the request dispatches,
//! and this crate's writes in the request refresh it. A write inside a transaction clears the
//! snapshot at once and re-takes it when the transaction commits; when it rolls back, `before`
//! answers `None` until the next write or [`remember`], so a rolled-back grant never allows.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use laravel::context::Context;
use laravel::db;
use laravel::model::Model;
use package_toolkit_for_rust_laravel::reference::{ModelRef, RefKey};

use crate::config::PermissionsConfig;
use crate::data::{Holder, HolderKind};
use crate::error::{PermissionsError, Result};
use crate::handle::PermissionScope;
use crate::keys::HostKey;
use crate::support::catalog;
use crate::support::grants::GrantSet;
use crate::support::keys::{ScopeRef, key_of, scopes_of};
use crate::support::resolvers::{self, ScopeResolver};
use crate::support::time::now;
use crate::traits::HasRoles;

/// What `before` answers from: the user, the catalog and the user's grants.
struct Snapshot {
    holder: Holder,
    key: HostKey,
    catalog: HashSet<String>,
    grants: GrantSet,
    scope: Option<ScopeResolver>,
    config: PermissionsConfig,
}

/// The request's snapshot, and whose it is (kept while the snapshot is cleared for a pending
/// transaction).
#[derive(Default)]
struct Slot(RwLock<SlotState>);

#[derive(Default)]
struct SlotState {
    holder: Option<Holder>,
    snapshot: Option<Arc<Snapshot>>,
}

impl Slot {
    fn holder(&self) -> Option<Holder> {
        self.0.read().unwrap_or_else(PoisonError::into_inner).holder.clone()
    }

    fn snapshot(&self) -> Option<Arc<Snapshot>> {
        self.0.read().unwrap_or_else(PoisonError::into_inner).snapshot.clone()
    }

    fn fill(&self, holder: Holder, snapshot: Option<Arc<Snapshot>>) {
        let mut state = self.0.write().unwrap_or_else(PoisonError::into_inner);
        state.holder = Some(holder);
        state.snapshot = snapshot;
    }

    fn clear(&self) {
        self.0.write().unwrap_or_else(PoisonError::into_inner).snapshot = None;
    }
}

tokio::task_local! {
    // The request's slot: a task-local, so a queued job (another task) never sees it.
    static SLOT: Arc<Slot>;
}

/// The current request's slot. Code a request runs in another context (a job dispatched with
/// `dispatch_sync`) has none.
fn slot() -> Option<Arc<Slot>> {
    if !Context::current()?.is_request() {
        return None;
    }
    SLOT.try_with(Arc::clone).ok()
}

/// Runs `future` with a snapshot slot of its own: what [`remember`] fills and [`before`] reads.
/// The [`LoadPermissions`](crate::LoadPermissions) middleware runs the rest of the request in one.
pub async fn scope<F: Future>(future: F) -> F::Output {
    SLOT.scope(Arc::new(Slot::default()), future).await
}

async fn take(holder: Holder) -> Result<Option<Snapshot>> {
    let Some(_) = Context::current() else {
        return Ok(None);
    };
    let config = PermissionsConfig::current();
    let key = key_of(&holder.model)?;
    let catalog = catalog::entries().await?.into_iter().map(|entry| entry.name).collect();
    let grants = GrantSet::load(&holder, &config).await?;
    let scope = resolvers::current().await.and_then(|resolvers| resolvers.scope());
    Ok(Some(Snapshot {
        holder,
        key,
        catalog,
        grants,
        scope,
        config,
    }))
}

/// Takes the snapshot of `user` for the rest of the request, so [`before`] can answer for them.
/// The [`LoadPermissions`](crate::LoadPermissions) middleware calls it.
///
/// # Errors
///
/// A key that isn't a canonical integer, or a cache or database failure.
pub async fn remember<U>(user: &U) -> Result<()>
where
    U: HasRoles,
{
    remember_holder(user.holder()).await
}

/// [`remember`] for a holder by reference.
///
/// # Errors
///
/// As [`remember`].
pub async fn remember_holder(holder: Holder) -> Result<()> {
    let Some(slot) = slot() else {
        return Ok(());
    };
    let snapshot = take(holder.clone()).await?.map(Arc::new);
    slot.fill(holder, snapshot);
    Ok(())
}

/// Re-takes the request's snapshot, if it has one (after a write).
///
/// The write may sit in an open transaction, so the snapshot is cleared now (`before` answers
/// `None`) and re-taken once the transaction commits, or right away without one (the PHP memo
/// flush on `TransactionRolledBack`). A rollback discards the re-take and leaves it cleared.
pub(crate) async fn refresh() -> Result<()> {
    let Some(slot) = slot() else {
        return Ok(());
    };
    let Some(holder) = slot.holder() else {
        return Ok(());
    };
    slot.clear();
    // The re-take runs inline without a transaction, where its error is the caller's; after a
    // commit it runs in a task of its own, where a failure would turn the committed transaction
    // into an error, so it is reported and the snapshot stays cleared (the policy decides).
    let inline = Arc::new(AtomicBool::new(true));
    let running_inline = Arc::clone(&inline);
    let registered = db::after_commit(move || async move {
        match take(holder.clone()).await {
            Ok(snapshot) => {
                slot.fill(holder, snapshot.map(Arc::new));
                Ok(())
            }
            Err(error) if running_inline.load(Ordering::SeqCst) => Err(laravel::Error::from(error)),
            Err(error) => {
                laravel::report(error);
                Ok(())
            }
        }
    })
    .await;
    inline.store(false, Ordering::SeqCst);
    registered.map_err(PermissionsError::lift)
}

/// Whether the permission check grants `ability`: `scopes` (`None` = unscoped) at the check time.
fn grants(grants: &GrantSet, scopes: Option<&[ScopeRef]>, ability: &str, config: &PermissionsConfig) -> bool {
    grants
        .permission_names(scopes, now(), true, config.global_applies_in_scope())
        .iter()
        .any(|name| name == ability)
}

/// The verdict for a policy's synchronous `before`: `Some(true)` when the user holds the
/// permission named `ability` (in the ambient scope, when a resolver gives one), otherwise
/// `None`. Never `Some(false)`: an unknown ability or a missing grant falls through to the
/// ability method.
///
/// It answers `None` without a snapshot of this user in the current request (see
/// [`LoadPermissions`](crate::LoadPermissions)), outside an application, while
/// `PERMISSIONS_REGISTER_GATE_CHECK` is off, and for an ambient scope while assignments are off.
pub fn before<U>(user: &U, ability: &str) -> Option<bool>
where
    U: Model<Key: Into<RefKey>>,
{
    let me = ModelRef::of(user);
    let slot = slot()?;
    let snapshot = slot.snapshot()?;
    if snapshot.holder.model.kind != me.kind || key_of(&me).ok()? != snapshot.key {
        return None;
    }
    if !snapshot.config.register_gate_check.0 || !snapshot.catalog.contains(ability) {
        return None;
    }
    let ambient = snapshot.scope.as_ref().and_then(|resolver| resolver(&me, ability));
    let verdict = match ambient.filter(|scopes| !scopes.is_empty()) {
        None => grants(&snapshot.grants, None, ability, &snapshot.config),
        Some(models) => {
            if !snapshot.config.assignments_enabled() || snapshot.holder.kind != HolderKind::Roles {
                return None;
            }
            let scopes = scopes_of(&models).ok()?;
            grants(&snapshot.grants, Some(&scopes), ability, &snapshot.config)
        }
    };
    verdict.then_some(true)
}

/// The verdict, read live: as [`before`], for an async ability method.
///
/// # Errors
///
/// [`AssignmentsDisabled`](crate::PermissionsError::AssignmentsDisabled) when the ambient
/// resolver gives a scope while assignments are off, a key that isn't a canonical integer, or a
/// cache or database failure.
pub async fn check<U>(user: &U, ability: &str) -> Result<Option<bool>>
where
    U: HasRoles,
{
    check_holder(user.holder(), ability, None).await
}

/// The verdict of a scoped check, read live (the PHP `$user->can($ability,
/// Permissions::scope($project))`).
///
/// # Errors
///
/// As [`check`].
pub async fn check_in<U>(user: &U, ability: &str, scope: &PermissionScope) -> Result<Option<bool>>
where
    U: HasRoles,
{
    check_holder(user.holder(), ability, Some(scope)).await
}

/// [`check`] / [`check_in`] for a holder by reference.
///
/// # Errors
///
/// As [`check`].
pub async fn check_holder(holder: Holder, ability: &str, scope: Option<&PermissionScope>) -> Result<Option<bool>> {
    let config = PermissionsConfig::current();
    if !config.register_gate_check.0 || !catalog::exists(ability).await? {
        return Ok(None);
    }
    let scopes = match scope {
        Some(scope) => Some(scope.models().to_vec()),
        None => match resolvers::current().await.and_then(|resolvers| resolvers.scope()) {
            Some(resolver) => resolver(&holder.model, ability).filter(|scopes| !scopes.is_empty()),
            None => None,
        },
    };
    let handle = crate::handle::grants(holder);
    let handle = match scopes {
        Some(scopes) => handle.in_scope(scopes),
        None => handle,
    };
    Ok(handle.has_permission_to(ability).await?.then_some(true))
}
