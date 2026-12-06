//! A recording, still-performing test double (the PHP `Permissions::fake()`).

use std::sync::{Mutex, PoisonError};

use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::async_trait;
use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::contract::PermissionsApi;
use crate::data::{AssignmentContext, CatalogEntry, Holder, PermissionArg, PrunedOrphans, RoleArg, SyncResult};
use crate::enums::GrantMode;
use crate::error::PermissionsError;
use crate::manager::PermissionsManager;
use crate::models::{Permission, Role};
use crate::support::keys::{ScopeRef, key_of};
use crate::support::resolvers::{RoleOwnerResolver, ScopeResolver};

/// What a recorded call did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recorded {
    /// A role was found or created (global or owned).
    RoleRegistered,
    /// A permission was found or created.
    PermissionRegistered,
    /// A catalog sync ran.
    SyncedFrom,
    /// Orphans were pruned.
    OrphansPruned,
    /// A scope was forgotten.
    ScopeForgotten,
    /// Expired rows were pruned.
    ExpiredPruned,
    /// Roles were assigned additively.
    RoleAssigned,
    /// Roles were synced.
    RolesSynced,
    /// Roles were removed.
    RoleRemoved,
    /// Direct permissions were granted additively.
    PermissionGranted,
    /// Direct permissions were synced.
    PermissionsSynced,
    /// Direct permissions were revoked.
    PermissionRevoked,
    /// A holder's grants were forgotten.
    AuthorizationForgotten,
    /// The catalog cache was dropped.
    CacheForgotten,
}

/// One recorded call (the PHP fake's record).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedCall {
    /// What it did.
    pub kind: Recorded,
    /// The holder, for a grant write.
    pub holder: Option<ModelRef>,
    /// The role or permission names it named (the sync's names for a sync).
    pub names: Vec<String>,
    /// The scope (or role owner).
    pub scope: Option<ModelRef>,
    /// The window start.
    pub from: Option<Timestamp>,
    /// The window end.
    pub until: Option<Timestamp>,
}

/// Whether two references name the same model: the same canonical key (as a holder or as a
/// scope), or the same raw key.
fn same(left: &ModelRef, right: &ModelRef) -> bool {
    left.kind == right.kind
        && match (key_of(left), key_of(right)) {
            (Ok(left), Ok(right)) => left == right,
            _ => match (ScopeRef::of(left), ScopeRef::of(right)) {
                (Ok(left), Ok(right)) => left == right,
                _ => left.id == right.id,
            },
        }
}

/// The package's API for host tests: every call still runs against the database (so checks read
/// real state) and is recorded once it completes, names normalised, for the `assert_*` helpers.
/// A call the package refuses fails before it is recorded.
///
/// ```ignore
/// let fake = Arc::new(PermissionsFake::new());
/// app.swap_as(fake.clone() as Arc<dyn PermissionsApi>);
/// user.assign_role(["editor"]).await?;
/// fake.assert_role_assigned(&ModelRef::of(&user), Some("editor"), None);
/// ```
#[derive(Debug, Default)]
pub struct PermissionsFake {
    manager: PermissionsManager,
    recorded: Mutex<Vec<RecordedCall>>,
}

impl PermissionsFake {
    /// An empty fake.
    pub fn new() -> Self {
        Self::default()
    }

    /// Every recorded call, in order.
    pub fn recorded(&self) -> Vec<RecordedCall> {
        self.recorded.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn record(&self, kind: Recorded, holder: Option<&Holder>, names: Vec<String>, context: &AssignmentContext) {
        self.recorded
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(RecordedCall {
                kind,
                holder: holder.map(|holder| holder.model.clone()),
                names,
                scope: context.scope.clone(),
                from: context.valid_from,
                until: context.valid_until,
            });
    }

    fn simple(&self, kind: Recorded, names: Vec<String>, scope: Option<ModelRef>) {
        self.record(
            kind,
            None,
            names,
            &AssignmentContext {
                scope,
                ..AssignmentContext::default()
            },
        );
    }

    fn matching(
        &self,
        kind: Recorded,
        holder: Option<&ModelRef>,
        name: Option<&str>,
        scope: Option<&ModelRef>,
    ) -> Vec<RecordedCall> {
        self.recorded()
            .into_iter()
            .filter(|call| {
                call.kind == kind
                    && holder.is_none_or(|holder| call.holder.as_ref().is_some_and(|recorded| same(recorded, holder)))
                    && name.is_none_or(|name| call.names.iter().any(|recorded| recorded == name))
                    && scope.is_none_or(|scope| call.scope.as_ref().is_some_and(|recorded| same(recorded, scope)))
            })
            .collect()
    }

    fn assert_some(&self, kind: Recorded, holder: Option<&ModelRef>, name: Option<&str>, scope: Option<&ModelRef>) {
        assert!(
            !self.matching(kind, holder, name, scope).is_empty(),
            "Expected a {kind:?} call{}{}{}.",
            holder.map_or_else(String::new, |holder| format!(" for [{}#{}]", holder.kind, holder.id)),
            name.map_or_else(String::new, |name| format!(" naming [{name}]")),
            scope.map_or_else(String::new, |scope| format!(" in [{}#{}]", scope.kind, scope.id)),
        );
    }

    fn assert_none(&self, kind: Recorded) {
        let count = self.matching(kind, None, None, None).len();
        assert!(
            count == 0,
            "Expected no {kind:?} call, but it happened {count} time(s)."
        );
    }

    /// A role was registered: this one, when given; owned by this owner, when given.
    ///
    /// # Panics
    ///
    /// When it wasn't.
    pub fn assert_role_registered(&self, name: &str, owner: Option<&ModelRef>) {
        self.assert_some(Recorded::RoleRegistered, None, Some(name), owner);
    }

    /// No role was registered.
    ///
    /// # Panics
    ///
    /// When one was.
    pub fn assert_no_role_registered(&self) {
        self.assert_none(Recorded::RoleRegistered);
    }

    /// A permission was registered.
    ///
    /// # Panics
    ///
    /// When it wasn't.
    pub fn assert_permission_registered(&self, name: &str) {
        self.assert_some(Recorded::PermissionRegistered, None, Some(name), None);
    }

    /// No permission was registered.
    ///
    /// # Panics
    ///
    /// When one was.
    pub fn assert_no_permission_registered(&self) {
        self.assert_none(Recorded::PermissionRegistered);
    }

    /// A catalog sync named `name`.
    ///
    /// # Panics
    ///
    /// When none did.
    pub fn assert_synced_from(&self, name: &str) {
        self.assert_some(Recorded::SyncedFrom, None, Some(name), None);
    }

    /// No catalog sync ran.
    ///
    /// # Panics
    ///
    /// When one did.
    pub fn assert_nothing_synced_from(&self) {
        self.assert_none(Recorded::SyncedFrom);
    }

    /// The holder was assigned roles: this one, when given; in this scope, when given.
    ///
    /// # Panics
    ///
    /// When it wasn't.
    pub fn assert_role_assigned(&self, holder: &ModelRef, role: Option<&str>, scope: Option<&ModelRef>) {
        self.assert_some(Recorded::RoleAssigned, Some(holder), role, scope);
    }

    /// No role was assigned.
    ///
    /// # Panics
    ///
    /// When one was.
    pub fn assert_no_role_assigned(&self) {
        self.assert_none(Recorded::RoleAssigned);
    }

    /// The holder had roles removed: this one, when given; in this scope, when given.
    ///
    /// # Panics
    ///
    /// When it didn't.
    pub fn assert_role_removed(&self, holder: &ModelRef, role: Option<&str>, scope: Option<&ModelRef>) {
        self.assert_some(Recorded::RoleRemoved, Some(holder), role, scope);
    }

    /// No role was removed.
    ///
    /// # Panics
    ///
    /// When one was.
    pub fn assert_no_role_removed(&self) {
        self.assert_none(Recorded::RoleRemoved);
    }

    /// The holder's roles were synced: to exactly this set, when given; in this scope, when
    /// given.
    ///
    /// # Panics
    ///
    /// When they weren't.
    pub fn assert_roles_synced(&self, holder: &ModelRef, roles: Option<&[&str]>, scope: Option<&ModelRef>) {
        self.assert_synced_exactly(Recorded::RolesSynced, holder, roles, scope);
    }

    /// No roles were synced.
    ///
    /// # Panics
    ///
    /// When some were.
    pub fn assert_no_roles_synced(&self) {
        self.assert_none(Recorded::RolesSynced);
    }

    /// The holder was given direct permissions: this one, when given; in this scope, when given.
    ///
    /// # Panics
    ///
    /// When it wasn't.
    pub fn assert_permission_granted(&self, holder: &ModelRef, permission: Option<&str>, scope: Option<&ModelRef>) {
        self.assert_some(Recorded::PermissionGranted, Some(holder), permission, scope);
    }

    /// No permission was granted.
    ///
    /// # Panics
    ///
    /// When one was.
    pub fn assert_no_permission_granted(&self) {
        self.assert_none(Recorded::PermissionGranted);
    }

    /// The holder had direct permissions revoked.
    ///
    /// # Panics
    ///
    /// When it didn't.
    pub fn assert_permission_revoked(&self, holder: &ModelRef, permission: Option<&str>, scope: Option<&ModelRef>) {
        self.assert_some(Recorded::PermissionRevoked, Some(holder), permission, scope);
    }

    /// No permission was revoked.
    ///
    /// # Panics
    ///
    /// When one was.
    pub fn assert_no_permission_revoked(&self) {
        self.assert_none(Recorded::PermissionRevoked);
    }

    /// The holder's direct permissions were synced: to exactly this set, when given.
    ///
    /// # Panics
    ///
    /// When they weren't.
    pub fn assert_permissions_synced(&self, holder: &ModelRef, permissions: Option<&[&str]>, scope: Option<&ModelRef>) {
        self.assert_synced_exactly(Recorded::PermissionsSynced, holder, permissions, scope);
    }

    /// No permissions were synced.
    ///
    /// # Panics
    ///
    /// When some were.
    pub fn assert_no_permissions_synced(&self) {
        self.assert_none(Recorded::PermissionsSynced);
    }

    /// The holder's grants were forgotten (in this scope, when given).
    ///
    /// # Panics
    ///
    /// When they weren't.
    pub fn assert_authorization_forgotten(&self, holder: &ModelRef, scope: Option<&ModelRef>) {
        self.assert_some(Recorded::AuthorizationForgotten, Some(holder), None, scope);
    }

    /// No holder's grants were forgotten.
    ///
    /// # Panics
    ///
    /// When some were.
    pub fn assert_no_authorization_forgotten(&self) {
        self.assert_none(Recorded::AuthorizationForgotten);
    }

    /// Orphans were pruned.
    ///
    /// # Panics
    ///
    /// When they weren't.
    pub fn assert_orphans_pruned(&self) {
        self.assert_some(Recorded::OrphansPruned, None, None, None);
    }

    /// Orphans weren't pruned.
    ///
    /// # Panics
    ///
    /// When they were.
    pub fn assert_no_orphans_pruned(&self) {
        self.assert_none(Recorded::OrphansPruned);
    }

    /// A scope was forgotten: this one, when given.
    ///
    /// # Panics
    ///
    /// When none was.
    pub fn assert_scope_forgotten(&self, scope: Option<&ModelRef>) {
        self.assert_some(Recorded::ScopeForgotten, None, None, scope);
    }

    /// No scope was forgotten.
    ///
    /// # Panics
    ///
    /// When one was.
    pub fn assert_no_scope_forgotten(&self) {
        self.assert_none(Recorded::ScopeForgotten);
    }

    /// Expired rows were pruned.
    ///
    /// # Panics
    ///
    /// When they weren't.
    pub fn assert_expired_pruned(&self) {
        self.assert_some(Recorded::ExpiredPruned, None, None, None);
    }

    /// Expired rows weren't pruned.
    ///
    /// # Panics
    ///
    /// When they were.
    pub fn assert_no_expired_pruned(&self) {
        self.assert_none(Recorded::ExpiredPruned);
    }

    /// The catalog cache was dropped.
    ///
    /// # Panics
    ///
    /// When it wasn't.
    pub fn assert_cache_forgotten(&self) {
        self.assert_some(Recorded::CacheForgotten, None, None, None);
    }

    /// The catalog cache wasn't dropped.
    ///
    /// # Panics
    ///
    /// When it was.
    pub fn assert_cache_not_forgotten(&self) {
        self.assert_none(Recorded::CacheForgotten);
    }

    fn assert_synced_exactly(
        &self,
        kind: Recorded,
        holder: &ModelRef,
        names: Option<&[&str]>,
        scope: Option<&ModelRef>,
    ) {
        let calls = self.matching(kind, Some(holder), None, scope);
        let found = match names {
            None => !calls.is_empty(),
            Some(names) => {
                let mut wanted: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
                wanted.sort();
                calls.iter().any(|call| {
                    let mut recorded = call.names.clone();
                    recorded.sort();
                    recorded == wanted
                })
            }
        };
        assert!(
            found,
            "Expected the grants of [{}#{}] to be synced{}{}.",
            holder.kind,
            holder.id,
            names.map_or_else(String::new, |names| format!(" to [{}]", names.join(", "))),
            scope.map_or_else(String::new, |scope| format!(" in [{}#{}]", scope.kind, scope.id)),
        );
    }
}

fn role_names(roles: &[RoleArg]) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for role in roles {
        if !names.iter().any(|name| name == role.name()) {
            names.push(role.name().to_owned());
        }
    }
    names
}

fn permission_names(permissions: &[PermissionArg]) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for permission in permissions {
        if !names.iter().any(|name| name == permission.name()) {
            names.push(permission.name().to_owned());
        }
    }
    names
}

fn scoped(scope: ModelRef) -> AssignmentContext {
    AssignmentContext {
        scope: Some(scope),
        ..AssignmentContext::default()
    }
}

#[async_trait]
impl PermissionsApi for PermissionsFake {
    async fn role(&self, name: &str) -> Result<Role, PermissionsError> {
        let role = self.manager.role(name).await?;
        self.simple(Recorded::RoleRegistered, vec![role.name.clone()], None);
        Ok(role)
    }

    async fn find_role(&self, name: &str) -> Result<Option<Role>, PermissionsError> {
        self.manager.find_role(name).await
    }

    async fn roles(&self) -> Result<Vec<Role>, PermissionsError> {
        self.manager.roles().await
    }

    async fn permission(&self, name: &str) -> Result<Permission, PermissionsError> {
        let permission = self.manager.permission(name).await?;
        self.simple(Recorded::PermissionRegistered, vec![permission.name.clone()], None);
        Ok(permission)
    }

    async fn find_permission(&self, name: &str) -> Result<Option<Permission>, PermissionsError> {
        self.manager.find_permission(name).await
    }

    async fn permissions(&self) -> Result<Vec<CatalogEntry>, PermissionsError> {
        self.manager.permissions().await
    }

    async fn exists(&self, name: &str) -> Result<bool, PermissionsError> {
        self.manager.exists(name).await
    }

    async fn sync_from(&self, names: Vec<String>) -> Result<SyncResult, PermissionsError> {
        let result = self.manager.sync_from(names.clone()).await?;
        self.simple(Recorded::SyncedFrom, names, None);
        Ok(result)
    }

    async fn sync_roles_from(&self, names: Vec<String>) -> Result<SyncResult, PermissionsError> {
        let result = self.manager.sync_roles_from(names.clone()).await?;
        self.simple(Recorded::SyncedFrom, names, None);
        Ok(result)
    }

    async fn prune_orphans(&self) -> Result<PrunedOrphans, PermissionsError> {
        let pruned = self.manager.prune_orphans().await?;
        self.simple(Recorded::OrphansPruned, Vec::new(), None);
        Ok(pruned)
    }

    async fn forget_scope(&self, scope: ModelRef) -> Result<u64, PermissionsError> {
        let forgotten = self.manager.forget_scope(scope.clone()).await?;
        self.simple(Recorded::ScopeForgotten, Vec::new(), Some(scope));
        Ok(forgotten)
    }

    async fn prune_expired(&self, ended_before: Option<Timestamp>) -> Result<u64, PermissionsError> {
        let pruned = self.manager.prune_expired(ended_before).await?;
        self.simple(Recorded::ExpiredPruned, Vec::new(), None);
        Ok(pruned)
    }

    async fn forget_cache(&self) -> Result<(), PermissionsError> {
        self.manager.forget_cache().await?;
        self.simple(Recorded::CacheForgotten, Vec::new(), None);
        Ok(())
    }

    async fn resolve_scope_using(&self, resolver: Option<ScopeResolver>) -> Result<(), PermissionsError> {
        self.manager.resolve_scope_using(resolver).await
    }

    async fn resolve_role_owner_using(&self, resolver: Option<RoleOwnerResolver>) -> Result<(), PermissionsError> {
        self.manager.resolve_role_owner_using(resolver).await
    }

    async fn owned_role(&self, owner: ModelRef, name: &str) -> Result<Role, PermissionsError> {
        let role = self.manager.owned_role(owner.clone(), name).await?;
        self.simple(Recorded::RoleRegistered, vec![role.name.clone()], Some(owner));
        Ok(role)
    }

    async fn sync_owned_roles_from(&self, owner: ModelRef, names: Vec<String>) -> Result<SyncResult, PermissionsError> {
        let result = self.manager.sync_owned_roles_from(owner.clone(), names.clone()).await?;
        self.simple(Recorded::SyncedFrom, names, Some(owner));
        Ok(result)
    }

    async fn grant_roles(&self, holder: Holder, roles: Vec<RoleArg>, mode: GrantMode) -> Result<(), PermissionsError> {
        let names = role_names(&roles);
        self.manager.grant_roles(holder.clone(), roles, mode).await?;
        let kind = if mode.detaches() {
            Recorded::RolesSynced
        } else {
            Recorded::RoleAssigned
        };
        self.record(kind, Some(&holder), names, &AssignmentContext::default());
        Ok(())
    }

    async fn remove_roles(&self, holder: Holder, roles: Vec<RoleArg>) -> Result<(), PermissionsError> {
        let names = role_names(&roles);
        self.manager.remove_roles(holder.clone(), roles).await?;
        self.record(
            Recorded::RoleRemoved,
            Some(&holder),
            names,
            &AssignmentContext::default(),
        );
        Ok(())
    }

    async fn grant_permissions(
        &self,
        holder: Holder,
        permissions: Vec<PermissionArg>,
        mode: GrantMode,
    ) -> Result<(), PermissionsError> {
        let names = permission_names(&permissions);
        self.manager
            .grant_permissions(holder.clone(), permissions, mode)
            .await?;
        let kind = if mode.detaches() {
            Recorded::PermissionsSynced
        } else {
            Recorded::PermissionGranted
        };
        self.record(kind, Some(&holder), names, &AssignmentContext::default());
        Ok(())
    }

    async fn revoke_permissions(
        &self,
        holder: Holder,
        permissions: Vec<PermissionArg>,
    ) -> Result<(), PermissionsError> {
        let names = permission_names(&permissions);
        self.manager.revoke_permissions(holder.clone(), permissions).await?;
        self.record(
            Recorded::PermissionRevoked,
            Some(&holder),
            names,
            &AssignmentContext::default(),
        );
        Ok(())
    }

    async fn forget_authorization(&self, holder: Holder) -> Result<(), PermissionsError> {
        self.manager.forget_authorization(holder.clone()).await?;
        self.record(
            Recorded::AuthorizationForgotten,
            Some(&holder),
            Vec::new(),
            &AssignmentContext::default(),
        );
        Ok(())
    }

    async fn grant_assigned_roles(
        &self,
        holder: Holder,
        roles: Vec<RoleArg>,
        mode: GrantMode,
        context: AssignmentContext,
    ) -> Result<(), PermissionsError> {
        let names = role_names(&roles);
        self.manager
            .grant_assigned_roles(holder.clone(), roles, mode, context.clone())
            .await?;
        let kind = if mode.detaches() {
            Recorded::RolesSynced
        } else {
            Recorded::RoleAssigned
        };
        self.record(kind, Some(&holder), names, &context);
        Ok(())
    }

    async fn remove_assigned_roles(
        &self,
        holder: Holder,
        roles: Vec<RoleArg>,
        scope: ModelRef,
    ) -> Result<(), PermissionsError> {
        let names = role_names(&roles);
        self.manager
            .remove_assigned_roles(holder.clone(), roles, scope.clone())
            .await?;
        self.record(Recorded::RoleRemoved, Some(&holder), names, &scoped(scope));
        Ok(())
    }

    async fn grant_assigned_permissions(
        &self,
        holder: Holder,
        permissions: Vec<PermissionArg>,
        mode: GrantMode,
        context: AssignmentContext,
    ) -> Result<(), PermissionsError> {
        let names = permission_names(&permissions);
        self.manager
            .grant_assigned_permissions(holder.clone(), permissions, mode, context.clone())
            .await?;
        let kind = if mode.detaches() {
            Recorded::PermissionsSynced
        } else {
            Recorded::PermissionGranted
        };
        self.record(kind, Some(&holder), names, &context);
        Ok(())
    }

    async fn revoke_assigned_permissions(
        &self,
        holder: Holder,
        permissions: Vec<PermissionArg>,
        scope: ModelRef,
    ) -> Result<(), PermissionsError> {
        let names = permission_names(&permissions);
        self.manager
            .revoke_assigned_permissions(holder.clone(), permissions, scope.clone())
            .await?;
        self.record(Recorded::PermissionRevoked, Some(&holder), names, &scoped(scope));
        Ok(())
    }

    async fn forget_assigned_authorization(&self, holder: Holder, scope: ModelRef) -> Result<(), PermissionsError> {
        self.manager
            .forget_assigned_authorization(holder.clone(), scope.clone())
            .await?;
        self.record(
            Recorded::AuthorizationForgotten,
            Some(&holder),
            Vec::new(),
            &scoped(scope),
        );
        Ok(())
    }
}
