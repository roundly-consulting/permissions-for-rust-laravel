//! Role arguments of scoped writes, with owned roles (the PHP `ScopedRoles`).
//!
//! Inside a scope a name resolves to the scope's own role first, then to the role of the extra
//! owner the role-owner resolver names for that scope, then to the global role. An owned role
//! passed as a row is accepted only inside one of those owners' scopes; without a scope, only
//! global roles resolve.

use std::collections::HashSet;

use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::data::RoleArg;
use crate::error::{PermissionsError, Result};
use crate::models::Role;
use crate::support::grants;
use crate::support::keys::ScopeRef;
use crate::support::resolvers;

/// The owner keys whose roles count in this scope, closest first, global (`""`) last.
pub(crate) async fn owner_keys(scope: Option<&ModelRef>) -> Result<Vec<String>> {
    let Some(scope) = scope else {
        return Ok(vec![String::new()]);
    };
    let mut keys = vec![ScopeRef::of(scope)?.owner_key()];
    if let Some(resolver) = resolvers::current().await.and_then(|resolvers| resolvers.role_owner())
        && let Some(owner) = resolver(scope.clone()).await?
    {
        keys.push(ScopeRef::of(&owner)?.owner_key());
    }
    keys.push(String::new());
    let mut seen = HashSet::new();
    keys.retain(|key| seen.insert(key.clone()));
    Ok(keys)
}

/// Each argument as one role (the closest owner wins), or every role a name can mean here
/// (`every_match`, what a removal clears).
pub(crate) async fn resolve(args: &[RoleArg], scope: Option<&ModelRef>, every_match: bool) -> Result<Vec<i64>> {
    let keys = owner_keys(scope).await?;
    let stored = grants::stored_roles(args).await?;
    let mut ids = Vec::new();
    let mut names: Vec<String> = Vec::new();
    for arg in args {
        match arg {
            RoleArg::Role { id, .. } => {
                let role = grants::stored_role(&stored, arg, *id)?;
                if !keys.contains(&role.owner_key) {
                    return Err(PermissionsError::RoleOutsideOwner(role.name.clone()));
                }
                ids.push(*id);
            }
            RoleArg::Name(name) => {
                if !names.contains(name) {
                    names.push(name.clone());
                }
            }
        }
    }
    if !names.is_empty() {
        let found = Role::query()
            .filter(Role::name.is_in(names.clone()))
            .filter(Role::owner_key.is_in(keys.clone()))
            .order_by(Role::id.asc())
            .get()
            .await?;
        for name in &names {
            let mut candidates: Vec<&Role> = found.iter().filter(|role| &role.name == name).collect();
            candidates.sort_by_key(|role| keys.iter().position(|key| key == &role.owner_key));
            if candidates.is_empty() {
                return Err(PermissionsError::RoleDoesNotExist(name.clone()));
            }
            let take = if every_match { candidates.len() } else { 1 };
            ids.extend(candidates.into_iter().take(take).map(|role| role.id));
        }
    }
    let mut seen = HashSet::new();
    ids.retain(|id| seen.insert(*id));
    Ok(ids)
}
