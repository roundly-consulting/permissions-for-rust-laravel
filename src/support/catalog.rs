//! The cached permission catalog (`id` + `name`), and its invalidation (the PHP
//! `PermissionRegistrar` instance side).
//!
//! Invalidation follows the transaction, not the write: the shared store serves processes that
//! can't see an uncommitted row, so it's dropped once the outermost transaction commits. Until
//! then this context reads the catalog live and caches nothing (it sees its own write; a rollback
//! leaves nothing behind). There's no in-process memo: every read asks the store.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use laravel::cache::{self, Repository};
use laravel::context::Context;
use laravel::db;
use laravel::time::SignedDuration;

use crate::config::PermissionsConfig;
use crate::data::CatalogEntry;
use crate::error::{PermissionsError, Result};
use crate::models::Permission;

/// Catalog writes of this context whose transaction hasn't ended yet.
#[derive(Default)]
struct Pending(AtomicUsize);

/// Holds one pending write until its after-commit callback runs or is discarded (a rollback).
struct PendingGuard(Arc<Pending>);

impl Drop for PendingGuard {
    fn drop(&mut self) {
        self.0.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// This context's counter (none outside an application).
async fn pending() -> Option<Arc<Pending>> {
    Context::current()?;
    Some(laravel::context::once(|| async { Arc::new(Pending::default()) }).await)
}

fn store(config: &PermissionsConfig) -> Result<Repository> {
    crate::support::inside()?;
    let manager = cache::manager();
    let store = match config.cache_store_name() {
        Some(name) => manager.store(name),
        None => manager.default_store(),
    };
    Ok(store?)
}

/// Every permission, `id` + `name`, by key.
async fn load() -> laravel::Result<Vec<CatalogEntry>> {
    let rows = Permission::query().order_by(Permission::id.asc()).get().await?;
    Ok(rows
        .into_iter()
        .map(|permission| CatalogEntry {
            id: permission.id,
            name: permission.name,
        })
        .collect())
}

/// The catalog: from the store, or live while this context has an uncommitted catalog write.
///
/// A payload this version can't read (another release, a PHP app sharing the store) is a miss,
/// and the catalog is rebuilt.
pub(crate) async fn entries() -> Result<Vec<CatalogEntry>> {
    let config = PermissionsConfig::current();
    let store = store(&config)?;
    if pending()
        .await
        .is_some_and(|pending| pending.0.load(Ordering::SeqCst) > 0)
    {
        return Ok(load().await?);
    }
    let ttl = SignedDuration::from_secs(config.cache_ttl);
    Ok(store.remember(config.cache_key(), ttl, load).await?)
}

/// Whether a permission of this name is in the catalog.
pub(crate) async fn exists(name: &str) -> Result<bool> {
    Ok(entries().await?.iter().any(|entry| entry.name == name))
}

/// Drops the catalog from the store now.
async fn drop_now() -> Result<()> {
    let config = PermissionsConfig::current();
    store(&config)?.forget(config.cache_key()).await?;
    Ok(())
}

/// Invalidates after a catalog write: now outside a transaction, otherwise once the outermost
/// one commits (forgetting inside it would let another request re-cache the old catalog for
/// the whole lifetime). Until then this context reads live.
pub(crate) async fn forget_after_commit() -> Result<()> {
    crate::support::inside()?;
    let Some(pending) = pending().await else {
        return Ok(());
    };
    pending.0.fetch_add(1, Ordering::SeqCst);
    let guard = PendingGuard(pending);
    db::after_commit(move || async move {
        let _guard = guard;
        drop_now().await.map_err(laravel::Error::from)
    })
    .await
    .map_err(PermissionsError::lift)
}

/// Drops the catalog now, and again when the open transaction commits (the PHP
/// `Permissions::cache()->forget()`).
pub(crate) async fn forget() -> Result<()> {
    drop_now().await?;
    forget_after_commit().await
}
