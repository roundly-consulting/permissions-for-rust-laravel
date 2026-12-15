//! A holder's grants and the rules that read them (the PHP `Grants`, `GrantRow`,
//! `GrantResolver`, `EffectiveGrants` and `AssignmentList`).
//!
//! Everything is read fresh for each check: the rows keep their windows, and every check filters
//! them against the clock at check time, so nothing can serve a grant whose window has ended.

use std::collections::{HashMap, HashSet};

use laravel::db::{self, col};
use laravel::time::Timestamp;

use crate::config::PermissionsConfig;
use crate::data::{Assignment, Holder, HolderKind, PermissionArg, RoleArg};
use crate::enums::AssignmentKind;
use crate::error::{PermissionsError, Result};
use crate::keys::HostKey;
use crate::models::{Permission, PermissionAssignment, Role, RoleAssignment};
use crate::support::keys::{HolderKey, ScopeRef, key_of};
use crate::support::time::from_wall;

/// The 2.0 holder ↔ role pivot.
pub(crate) const MODEL_ROLES: &str = "model_roles";
/// The 2.0 holder ↔ permission pivot.
pub(crate) const MODEL_PERMISSIONS: &str = "model_permissions";
/// The role ↔ permission pivot.
pub(crate) const PERMISSION_ROLE: &str = "permission_role";

/// The holder's key, refusing a holder that can't hold roles.
pub(crate) fn roles_of(holder: &Holder) -> Result<HostKey> {
    if !holder.holds_roles() {
        return Err(cannot_hold(holder, "roles", "HasRoles"));
    }
    key_of(&holder.model)
}

/// The holder's key, for a holder of direct permissions (every kind): a role's own integer id,
/// or a host model's key.
pub(crate) fn permissions_of(holder: &Holder) -> Result<HolderKey> {
    match holder.kind {
        HolderKind::Role => holder
            .model
            .int_key()
            .map(HolderKey::Role)
            .ok_or_else(|| PermissionsError::UnsupportedKey(holder.model.clone())),
        HolderKind::Roles | HolderKind::Permissions => key_of(&holder.model).map(HolderKey::Model),
    }
}

pub(crate) fn cannot_hold(holder: &Holder, what: &'static str, with: &'static str) -> PermissionsError {
    PermissionsError::CannotHold {
        morph: holder.model.kind.clone(),
        what,
        with,
    }
}

/// Refuses a scoped or time-boxed call while assignments are off.
pub(crate) fn assert_enabled(config: &PermissionsConfig) -> Result<()> {
    if config.assignments_enabled() {
        Ok(())
    } else {
        Err(PermissionsError::AssignmentsDisabled)
    }
}

fn unique(names: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut seen = HashSet::new();
    names.into_iter().filter(|name| seen.insert(name.clone())).collect()
}

/// The stored roles the [`RoleArg::Role`] arguments name, by key. A role argument's fields are
/// public, so its owner and name are never trusted: every check reads the stored row, and an
/// unknown key fails with [`RoleDoesNotExist`](PermissionsError::RoleDoesNotExist).
pub(crate) async fn stored_roles(args: &[RoleArg]) -> Result<HashMap<i64, Role>> {
    let ids: Vec<i64> = args
        .iter()
        .filter_map(|arg| match arg {
            RoleArg::Role { id, .. } => Some(*id),
            RoleArg::Name(_) => None,
        })
        .collect();
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let found = Role::query().filter(Role::id.is_in(ids)).get().await?;
    Ok(found.into_iter().map(|role| (role.id, role)).collect())
}

/// The stored role for `arg` (keyed `id`), or [`RoleDoesNotExist`](PermissionsError::RoleDoesNotExist).
pub(crate) fn stored_role<'a>(stored: &'a HashMap<i64, Role>, arg: &RoleArg, id: i64) -> Result<&'a Role> {
    stored
        .get(&id)
        .ok_or_else(|| PermissionsError::RoleDoesNotExist(arg.name().to_owned()))
}

/// The global roles the arguments name (with assignments off, every role of the name), in
/// argument order. An unknown name fails; an owned role fails (it exists only inside its owner's
/// scope).
pub(crate) async fn resolve_roles(args: &[RoleArg], config: &PermissionsConfig) -> Result<Vec<i64>> {
    let stored = stored_roles(args).await?;
    let mut ids = Vec::new();
    let mut names = Vec::new();
    for arg in args {
        match arg {
            RoleArg::Role { id, .. } => {
                let role = stored_role(&stored, arg, *id)?;
                if !role.owner_key.is_empty() {
                    return Err(PermissionsError::RoleOutsideOwner(role.name.clone()));
                }
                ids.push(*id);
            }
            RoleArg::Name(name) => names.push(name.clone()),
        }
    }
    let names = unique(names);
    if !names.is_empty() {
        let mut query = Role::query().filter(Role::name.is_in(names.clone()));
        if config.assignments_enabled() {
            query = query.filter(Role::owner_key.eq(""));
        }
        let found = query.order_by(Role::id.asc()).get().await?;
        if let Some(missing) = names.iter().find(|name| !found.iter().any(|role| &role.name == *name)) {
            return Err(PermissionsError::RoleDoesNotExist(missing.clone()));
        }
        ids.extend(found.iter().map(|role| role.id));
    }
    let mut seen = HashSet::new();
    ids.retain(|id| seen.insert(*id));
    Ok(ids)
}

/// The permissions the arguments name, in argument order. An unknown name fails.
pub(crate) async fn resolve_permissions(args: &[PermissionArg]) -> Result<Vec<i64>> {
    let given: Vec<i64> = args
        .iter()
        .filter_map(|arg| match arg {
            PermissionArg::Permission { id, .. } => Some(*id),
            PermissionArg::Name(_) => None,
        })
        .collect();
    let stored: HashSet<i64> = if given.is_empty() {
        HashSet::new()
    } else {
        Permission::query()
            .filter(Permission::id.is_in(given))
            .pluck(Permission::id)
            .await?
            .into_iter()
            .collect()
    };
    let mut ids = Vec::new();
    let mut names = Vec::new();
    for arg in args {
        match arg {
            // The row is read back: a permission argument's fields are public, so a forged or
            // deleted id fails instead of writing a dangling grant.
            PermissionArg::Permission { id, name } => {
                if !stored.contains(id) {
                    return Err(PermissionsError::PermissionDoesNotExist(name.clone()));
                }
                ids.push(*id);
            }
            PermissionArg::Name(name) => names.push(name.clone()),
        }
    }
    let names = unique(names);
    if !names.is_empty() {
        let found = Permission::query()
            .filter(Permission::name.is_in(names.clone()))
            .order_by(Permission::id.asc())
            .get()
            .await?;
        if let Some(missing) = names
            .iter()
            .find(|name| !found.iter().any(|permission| &permission.name == *name))
        {
            return Err(PermissionsError::PermissionDoesNotExist(missing.clone()));
        }
        ids.extend(found.iter().map(|permission| permission.id));
    }
    let mut seen = HashSet::new();
    ids.retain(|id| seen.insert(*id));
    Ok(ids)
}

/// One assignment row as a check reads it: never a precomputed yes/no, always the row with its
/// window, so every check is decided against the clock at check time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GrantRow {
    pub(crate) kind: AssignmentKind,
    pub(crate) name: String,
    pub(crate) scope: Option<ScopeRef>,
    pub(crate) valid_from: Option<Timestamp>,
    pub(crate) valid_until: Option<Timestamp>,
    /// For a role row: the permissions the role carries.
    pub(crate) permissions: Vec<String>,
}

impl GrantRow {
    /// Inclusive start, exclusive end.
    pub(crate) fn active_at(&self, at: Timestamp) -> bool {
        self.valid_from.is_none_or(|from| from <= at) && self.valid_until.is_none_or(|until| at < until)
    }

    /// Whether the row counts for a check in these scopes (`None` = an unscoped check). A scoped
    /// row never satisfies an unscoped check; an unscoped row satisfies a scoped check only while
    /// `global_applies_in_scope` is on.
    pub(crate) fn applies_in(&self, scopes: Option<&[ScopeRef]>, global_applies_in_scope: bool) -> bool {
        match (&self.scope, scopes) {
            (None, None) => true,
            (None, Some(_)) => global_applies_in_scope,
            (Some(_), None) => false,
            (Some(scope), Some(scopes)) => scope.is_in(scopes),
        }
    }
}

/// Everything a holder has: the 2.0 grants and (with assignments on) every assignment row, any
/// scope and any window, so a check in the past or the future still answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GrantSet {
    pub(crate) kind: HolderKind,
    /// The 2.0 roles.
    pub(crate) legacy_roles: Vec<String>,
    /// The 2.0 direct permissions (a role's own permissions for a role holder).
    pub(crate) legacy_direct: Vec<String>,
    /// The permissions the 2.0 roles carry.
    pub(crate) legacy_via_roles: Vec<String>,
    /// The assignment rows.
    pub(crate) rows: Vec<GrantRow>,
}

async fn permission_names(ids: &[i64]) -> Result<HashMap<i64, String>> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows = Permission::query()
        .filter(Permission::id.is_in(ids.to_vec()))
        .get()
        .await?;
    Ok(rows
        .into_iter()
        .map(|permission| (permission.id, permission.name))
        .collect())
}

/// One `permission_role` row.
#[derive(db::FromRow)]
struct Link {
    role_id: i64,
    permission_id: i64,
}

/// The keys of the holder's 2.0 direct permissions (a role's own, for a role holder).
async fn direct_permission_ids(morph: &str, key: HolderKey) -> Result<Vec<i64>> {
    let ids = match key {
        HolderKey::Role(key) => {
            db::table(PERMISSION_ROLE)
                .filter(col("role_id").eq(key))
                .order_by(col("permission_id").asc())
                .pluck("permission_id")
                .await?
        }
        HolderKey::Model(key) => {
            db::table(MODEL_PERMISSIONS)
                .filter(col("model_type").eq(morph.to_owned()))
                .filter(col("model_id").eq(key))
                .order_by(col("permission_id").asc())
                .pluck("permission_id")
                .await?
        }
    };
    Ok(ids)
}

/// The holder's assignment rows (none while assignments are off).
async fn assignment_rows(
    morph: &str,
    key: HostKey,
    config: &PermissionsConfig,
) -> Result<(Vec<RoleAssignment>, Vec<PermissionAssignment>)> {
    if !config.assignments_enabled() {
        return Ok((Vec::new(), Vec::new()));
    }
    let roles = RoleAssignment::query()
        .filter(RoleAssignment::model_type.eq(morph.to_owned()))
        .filter(RoleAssignment::model_id.eq(key))
        .order_by(RoleAssignment::id.asc())
        .get()
        .await?;
    let permissions = PermissionAssignment::query()
        .filter(PermissionAssignment::model_type.eq(morph.to_owned()))
        .filter(PermissionAssignment::model_id.eq(key))
        .order_by(PermissionAssignment::id.asc())
        .get()
        .await?;
    Ok((roles, permissions))
}

/// The permissions each role carries, by permission key, in key order.
async fn role_permissions(role_ids: &[i64]) -> Result<HashMap<i64, Vec<String>>> {
    if role_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let links: Vec<Link> = db::table(PERMISSION_ROLE)
        .select(["role_id", "permission_id"])
        .filter(col("role_id").is_in(role_ids.to_vec()))
        .order_by(col("permission_id").asc())
        .get()
        .await?;
    let ids: Vec<i64> = links.iter().map(|link| link.permission_id).collect();
    let names = permission_names(&ids).await?;
    let mut carried: HashMap<i64, Vec<String>> = HashMap::new();
    for link in links {
        if let Some(name) = names.get(&link.permission_id) {
            carried.entry(link.role_id).or_default().push(name.clone());
        }
    }
    Ok(carried)
}

impl GrantSet {
    /// Loads every grant of the holder.
    pub(crate) async fn load(holder: &Holder, config: &PermissionsConfig) -> Result<Self> {
        crate::support::inside()?;
        let morph = holder.model.kind.clone();

        let mut set = Self {
            kind: holder.kind,
            legacy_roles: Vec::new(),
            legacy_direct: Vec::new(),
            legacy_via_roles: Vec::new(),
            rows: Vec::new(),
        };

        let direct_ids = direct_permission_ids(&morph, permissions_of(holder)?).await?;
        let direct_names = permission_names(&direct_ids).await?;
        set.legacy_direct = direct_ids
            .iter()
            .filter_map(|id| direct_names.get(id).cloned())
            .collect();

        if !holder.holds_roles() {
            return Ok(set);
        }
        let key = roles_of(holder)?;

        let role_ids: Vec<i64> = db::table(MODEL_ROLES)
            .filter(col("model_type").eq(morph.clone()))
            .filter(col("model_id").eq(key))
            .order_by(col("role_id").asc())
            .pluck("role_id")
            .await?;

        let (assigned_roles, assigned_permissions) = assignment_rows(&morph, key, config).await?;

        let mut every_role: Vec<i64> = role_ids.clone();
        every_role.extend(assigned_roles.iter().map(|row| row.role_id));
        let roles: HashMap<i64, String> = if every_role.is_empty() {
            HashMap::new()
        } else {
            Role::query()
                .filter(Role::id.is_in(every_role.clone()))
                .get()
                .await?
                .into_iter()
                .map(|role| (role.id, role.name))
                .collect()
        };
        let carried = role_permissions(&every_role).await?;

        for id in &role_ids {
            if let Some(name) = roles.get(id) {
                set.legacy_roles.push(name.clone());
                set.legacy_via_roles
                    .extend(carried.get(id).cloned().unwrap_or_default());
            }
        }

        for row in assigned_roles {
            let Some(name) = roles.get(&row.role_id) else {
                continue;
            };
            set.rows.push(GrantRow {
                kind: AssignmentKind::Role,
                name: name.clone(),
                scope: ScopeRef::from_columns(row.scope_type, row.scope_id),
                valid_from: row.valid_from.map(|at| from_wall(at, "valid_from")).transpose()?,
                valid_until: row.valid_until.map(|at| from_wall(at, "valid_until")).transpose()?,
                permissions: carried.get(&row.role_id).cloned().unwrap_or_default(),
            });
        }

        let assigned_ids: Vec<i64> = assigned_permissions.iter().map(|row| row.permission_id).collect();
        let assigned_names = permission_names(&assigned_ids).await?;
        for row in assigned_permissions {
            let Some(name) = assigned_names.get(&row.permission_id) else {
                continue;
            };
            set.rows.push(GrantRow {
                kind: AssignmentKind::Permission,
                name: name.clone(),
                scope: ScopeRef::from_columns(row.scope_type, row.scope_id),
                valid_from: row.valid_from.map(|at| from_wall(at, "valid_from")).transpose()?,
                valid_until: row.valid_until.map(|at| from_wall(at, "valid_until")).transpose()?,
                permissions: Vec::new(),
            });
        }

        Ok(set)
    }

    fn active_rows<'a>(
        &'a self,
        scopes: Option<&'a [ScopeRef]>,
        at: Timestamp,
        global: bool,
    ) -> impl Iterator<Item = &'a GrantRow> + 'a {
        self.rows
            .iter()
            .filter(move |row| row.active_at(at) && row.applies_in(scopes, global))
    }

    /// The role names the holder has in these scopes (`None` = unscoped) at `at`.
    pub(crate) fn role_names(
        &self,
        scopes: Option<&[ScopeRef]>,
        at: Timestamp,
        include_legacy: bool,
        global: bool,
    ) -> Vec<String> {
        let mut names = Vec::new();
        if include_legacy && (scopes.is_none() || global) {
            names.extend(self.legacy_roles.iter().cloned());
        }
        names.extend(
            self.active_rows(scopes, at, global)
                .filter(|row| row.kind == AssignmentKind::Role)
                .map(|row| row.name.clone()),
        );
        unique(names)
    }

    /// The permission names the holder has in these scopes at `at`: direct and through roles.
    pub(crate) fn permission_names(
        &self,
        scopes: Option<&[ScopeRef]>,
        at: Timestamp,
        include_legacy: bool,
        global: bool,
    ) -> Vec<String> {
        let mut names = Vec::new();
        if include_legacy && (scopes.is_none() || global) {
            names.extend(self.legacy_direct.iter().cloned());
            names.extend(self.legacy_via_roles.iter().cloned());
        }
        for row in self.active_rows(scopes, at, global) {
            match row.kind {
                AssignmentKind::Permission => names.push(row.name.clone()),
                AssignmentKind::Role => names.extend(row.permissions.iter().cloned()),
            }
        }
        unique(names)
    }

    /// The 2.0 permissions, direct then through roles, each once.
    pub(crate) fn legacy_permissions(&self) -> Vec<String> {
        unique(self.legacy_direct.iter().chain(&self.legacy_via_roles).cloned())
    }

    /// One entry per grant: unscoped (`None`) lists the 2.0 grants and every row; scoped lists
    /// the rows in those scopes only.
    pub(crate) fn assignments(&self, scopes: Option<&[ScopeRef]>, at: Timestamp) -> Vec<Assignment> {
        let mut entries = Vec::new();
        if scopes.is_none() {
            if self.kind == HolderKind::Roles {
                entries.extend(self.legacy_roles.iter().map(|name| legacy(AssignmentKind::Role, name)));
            }
            entries.extend(
                self.legacy_direct
                    .iter()
                    .map(|name| legacy(AssignmentKind::Permission, name)),
            );
        }
        let rows = self.rows.iter().filter(|row| match scopes {
            None => true,
            Some(scopes) => row.scope.as_ref().is_some_and(|scope| scope.is_in(scopes)),
        });
        let mut roles: Vec<&GrantRow> = rows.collect();
        // Role rows first, then permission rows, as the PHP twin lists them.
        roles.sort_by_key(|row| row.kind != AssignmentKind::Role);
        entries.extend(roles.into_iter().map(|row| Assignment {
            kind: row.kind,
            name: row.name.clone(),
            scope: row.scope.as_ref().map(ScopeRef::to_model_ref),
            valid_from: row.valid_from,
            valid_until: row.valid_until,
            is_active: row.active_at(at),
        }));
        entries
    }
}

fn legacy(kind: AssignmentKind, name: &str) -> Assignment {
    Assignment {
        kind,
        name: name.to_owned(),
        scope: None,
        valid_from: None,
        valid_until: None,
        is_active: true,
    }
}
