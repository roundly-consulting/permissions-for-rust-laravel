//! The host tables behind morph names, for [`PruneOrphans`](crate::actions::PruneOrphans) (the
//! PHP morph map).

use std::collections::HashMap;
use std::sync::{PoisonError, RwLock};

use laravel::model::Model;

/// A morph name's table and key column.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MorphTable {
    pub(crate) morph: &'static str,
    pub(crate) table: &'static str,
    pub(crate) key: &'static str,
}

impl MorphTable {
    pub(crate) fn of<M: Model>() -> Self {
        Self {
            morph: M::META.morph,
            table: M::META.table,
            key: M::META.key.name(),
        }
    }
}

/// The registered morph tables, in the container.
#[derive(Debug, Default)]
pub struct MorphTables(RwLock<HashMap<String, (&'static str, &'static str)>>);

impl MorphTables {
    pub(crate) fn new(tables: &[MorphTable]) -> Self {
        let registry = Self::default();
        for table in tables {
            registry.add(table);
        }
        registry
    }

    pub(crate) fn add(&self, table: &MorphTable) {
        self.0
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(table.morph.to_owned(), (table.table, table.key));
    }

    fn snapshot(&self) -> HashMap<String, (&'static str, &'static str)> {
        self.0.read().unwrap_or_else(PoisonError::into_inner).clone()
    }
}

/// The registered tables by morph name (none outside an application).
pub(crate) async fn registered() -> HashMap<String, (&'static str, &'static str)> {
    if laravel::context::Context::current().is_none() {
        return HashMap::new();
    }
    match laravel::resolve::<MorphTables>().await {
        Ok(tables) => tables.snapshot(),
        Err(_) => HashMap::new(),
    }
}

/// Registers the table of `M`'s morph name, so
/// [`prune_orphans`](crate::PermissionsApi::prune_orphans) can tell its live rows from orphans.
/// [`PermissionsServiceProvider::with_morph`](crate::PermissionsServiceProvider::with_morph)
/// does the same at boot.
///
/// # Errors
///
/// Outside an application, or when the provider isn't registered.
pub async fn register_morph<M: Model>() -> laravel::Result<()> {
    crate::support::inside()?;
    laravel::resolve::<MorphTables>().await?.add(&MorphTable::of::<M>());
    Ok(())
}
