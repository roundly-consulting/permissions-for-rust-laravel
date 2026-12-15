//! Writes over the two assignment tables, shared by the write actions (the PHP
//! `AssignmentRows`).

use laravel::db::{self, Builder, col, values};
use laravel::time::Timestamp;

use crate::data::{AssignmentContext, Holder};
use crate::error::{PermissionsError, Result};
use crate::keys::HostKey;
use crate::support::fingerprint::fingerprint;
use crate::support::keys::{HolderKey, ScopeRef};
use crate::support::time::{now, wall, whole_seconds};

/// The role assignment table.
pub(crate) const ROLE_ASSIGNMENTS: &str = "role_assignments";
/// The permission assignment table.
pub(crate) const PERMISSION_ASSIGNMENTS: &str = "permission_assignments";

/// A window must end after it starts.
pub(crate) fn assert_window(from: Option<Timestamp>, until: Option<Timestamp>) -> Result<()> {
    if let (Some(from), Some(until)) = (from, until)
        && from >= until
    {
        return Err(PermissionsError::InvalidWindow { from, until });
    }
    Ok(())
}

/// A write's window ends after it starts and isn't already over.
pub(crate) fn assert_writable(context: &AssignmentContext) -> Result<()> {
    assert_window(context.valid_from, context.valid_until)?;
    if let Some(until) = context.valid_until
        && until <= now()
    {
        return Err(PermissionsError::WindowAlreadyEnded(until));
    }
    Ok(())
}

/// The window edges as stored: whole seconds.
pub(crate) fn normalize(context: AssignmentContext) -> AssignmentContext {
    AssignmentContext {
        scope: context.scope,
        valid_from: context.valid_from.map(whole_seconds),
        valid_until: context.valid_until.map(whole_seconds),
    }
}

/// The holder's rows of one table.
pub(crate) fn of_holder(table: &'static str, holder: &Holder, key: HostKey) -> Builder {
    db::table(table)
        .filter(col("model_type").eq(holder.model.kind.clone()))
        .filter(col("model_id").eq(key))
}

/// Narrows to exactly one scope; `None` narrows to the unscoped rows only.
pub(crate) fn in_scope(query: Builder, scope: Option<&ScopeRef>) -> Builder {
    match scope {
        None => query
            .filter(col("scope_type").is_null())
            .filter(col("scope_id").is_null()),
        Some(scope) => query
            .filter(col("scope_type").eq(scope.kind.clone()))
            .filter(col("scope_id").eq(scope.id)),
    }
}

/// One row per grant, with its fingerprint.
pub(crate) fn build(
    holder: &Holder,
    key: HostKey,
    column: &'static str,
    grants: &[i64],
    scope: Option<&ScopeRef>,
    context: &AssignmentContext,
) -> Vec<(String, db::Values)> {
    let stamp = now();
    grants
        .iter()
        .map(|grant| {
            let print = fingerprint(
                &holder.model.kind,
                key,
                *grant,
                scope,
                context.valid_from,
                context.valid_until,
            );
            let row = values! {
                model_type: holder.model.kind.clone(),
                model_id: key,
                scope_type: scope.map(|scope| scope.kind.clone()),
                scope_id: scope.map(|scope| scope.id),
                valid_from: context.valid_from.map(wall),
                valid_until: context.valid_until.map(wall),
                fingerprint: print.clone(),
                created_at: stamp,
                updated_at: stamp,
            }
            .set(column, *grant);
            (print, row)
        })
        .collect()
}

/// Serializes concurrent authoritative writes for one holder: a row lock on the holder itself,
/// held to the end of the surrounding transaction (nothing on SQLite, which serializes writers
/// anyway). A holder known only by reference has no table to lock.
pub(crate) async fn lock_holder(holder: &Holder, key: HostKey) -> Result<()> {
    if let Some((table, column)) = holder.table() {
        let _: Vec<HostKey> = db::table(table)
            .filter(col(column).eq(key))
            .lock_for_update()
            .pluck(column)
            .await?;
    }
    Ok(())
}

/// [`lock_holder`] for a holder of direct permissions: a role locks its own `roles` row.
pub(crate) async fn lock_permission_holder(holder: &Holder, key: HolderKey) -> Result<()> {
    match key {
        HolderKey::Role(id) => {
            let _: Vec<i64> = db::table("roles")
                .filter(col("id").eq(id))
                .lock_for_update()
                .pluck("id")
                .await?;
            Ok(())
        }
        HolderKey::Model(key) => lock_holder(holder, key).await,
    }
}
