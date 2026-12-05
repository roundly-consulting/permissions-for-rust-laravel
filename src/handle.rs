//! The handles: one holder's grants (the PHP `HolderGrants`), one owner's roles (`OwnedRoles`)
//! and the scope of a gate check (`PermissionScope`).

use laravel::model::Model;
use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::reference::{ModelRef, RefKey};

use crate::config::PermissionsConfig;
use crate::data::{Assignment, AssignmentContext, Holder, PermissionArg, RoleArg, SyncResult};
use crate::enums::GrantMode;
use crate::error::{PermissionsError, Result};
use crate::models::Role;
use crate::permissions;
use crate::support::grants::{GrantSet, assert_enabled, cannot_hold};
use crate::support::keys::{ScopeRef, scopes_of};
use crate::support::rows::assert_window;
use crate::support::time::{now, whole_seconds};

/// One or more scope models: a check takes any number (any of them), a write exactly one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Scopes(pub Vec<ModelRef>);

impl From<ModelRef> for Scopes {
    fn from(scope: ModelRef) -> Self {
        Self(vec![scope])
    }
}

impl From<&ModelRef> for Scopes {
    fn from(scope: &ModelRef) -> Self {
        Self(vec![scope.clone()])
    }
}

impl From<Vec<ModelRef>> for Scopes {
    fn from(scopes: Vec<ModelRef>) -> Self {
        Self(scopes)
    }
}

impl From<&[ModelRef]> for Scopes {
    fn from(scopes: &[ModelRef]) -> Self {
        Self(scopes.to_vec())
    }
}

impl<const N: usize> From<[ModelRef; N]> for Scopes {
    fn from(scopes: [ModelRef; N]) -> Self {
        Self(scopes.to_vec())
    }
}

impl From<PermissionScope> for Scopes {
    fn from(scope: PermissionScope) -> Self {
        Self(scope.models)
    }
}

impl From<&PermissionScope> for Scopes {
    fn from(scope: &PermissionScope) -> Self {
        Self(scope.models.clone())
    }
}

/// The scope of a gate check ([`gate::check_in`](crate::gate::check_in)): several scopes mean
/// "in any of them". Build it with [`scope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionScope {
    models: Vec<ModelRef>,
}

impl PermissionScope {
    /// The scope models.
    pub fn models(&self) -> &[ModelRef] {
        &self.models
    }
}

/// The scope of a gate check (the PHP `Permissions::scope($project)`). Requires assignments on.
///
/// # Errors
///
/// [`PermissionsError::AssignmentsDisabled`], [`PermissionsError::EmptyScope`], or a key that
/// isn't a canonical integer.
pub fn scope(scopes: impl Into<Scopes>) -> Result<PermissionScope> {
    assert_enabled(&PermissionsConfig::current())?;
    let models = scopes.into().0;
    if models.is_empty() {
        return Err(PermissionsError::EmptyScope);
    }
    scopes_of(&models)?;
    Ok(PermissionScope { models })
}

/// The grants of one holder: a host model's (`grants(Holder::of(&user, HolderKind::Roles))`, or
/// `user.grants()` through [`HasRoles`](crate::HasRoles)) or a role's (`grants(&role)`).
pub fn grants(holder: impl Into<Holder>) -> HolderGrants {
    HolderGrants::new(holder.into())
}

/// The roles one owner (a tenant, a team) defines for itself (the PHP `Permissions::owner()`).
/// Requires assignments on.
///
/// # Errors
///
/// [`PermissionsError::AssignmentsDisabled`], or a key that isn't a canonical integer.
pub fn owner(owner: impl Into<ModelRef>) -> Result<OwnedRoles> {
    assert_enabled(&PermissionsConfig::current())?;
    let owner = owner.into();
    ScopeRef::of(&owner)?;
    Ok(OwnedRoles { owner })
}

/// The reference to a typed host model, for [`owner`] and the scope methods.
pub fn model_ref<M>(model: &M) -> ModelRef
where
    M: Model<Key: Into<RefKey>>,
{
    ModelRef::of(model)
}

/// Role and permission writes and checks scoped to one holder.
///
/// The immutable withers [`in_scope`](Self::in_scope), [`from`](Self::from),
/// [`until`](Self::until), [`between`](Self::between) and [`at`](Self::at) need a role holder
/// and assignments on; a refused wither surfaces as the error of the next call, before anything
/// is written. A write takes exactly one scope; a check takes any number (any of them). A handle
/// with no scope and no window writes through the 2.0 path. Removals follow the scope only and
/// clear every window.
///
/// Every write goes through [`permissions()`](crate::permissions), so a fake records it.
#[derive(Debug, Clone)]
pub struct HolderGrants {
    holder: Holder,
    scopes: Option<Vec<ModelRef>>,
    valid_from: Option<Timestamp>,
    valid_until: Option<Timestamp>,
    at: Option<Timestamp>,
    refused: Option<PermissionsError>,
}

impl HolderGrants {
    /// The unscoped handle of `holder`.
    pub const fn new(holder: Holder) -> Self {
        Self {
            holder,
            scopes: None,
            valid_from: None,
            valid_until: None,
            at: None,
            refused: None,
        }
    }

    /// The holder.
    pub const fn holder(&self) -> &Holder {
        &self.holder
    }

    fn assignable(mut self) -> Self {
        if self.refused.is_none() {
            if let Err(error) = assert_enabled(&PermissionsConfig::current()) {
                self.refused = Some(error);
            } else if !self.holder.holds_roles() {
                self.refused = Some(cannot_hold(&self.holder, "scoped or time-boxed grants", "HasRoles"));
            }
        }
        self
    }

    fn refuse(mut self, error: PermissionsError) -> Self {
        if self.refused.is_none() {
            self.refused = Some(error);
        }
        self
    }

    fn checked(&self) -> Result<()> {
        match &self.refused {
            Some(error) => Err(error.clone()),
            None => Ok(()),
        }
    }

    /// Scoped to one scope model (writes) or any of several (checks).
    #[must_use]
    pub fn in_scope(self, scopes: impl Into<Scopes>) -> Self {
        let mut handle = self.assignable();
        let models = scopes.into().0;
        if models.is_empty() {
            return handle.refuse(PermissionsError::EmptyScope);
        }
        if let Err(error) = scopes_of(&models) {
            return handle.refuse(error);
        }
        handle.scopes = Some(models);
        handle
    }

    /// Scoped to the typed host model `scope`.
    #[must_use]
    pub fn in_model<M>(self, scope: &M) -> Self
    where
        M: Model<Key: Into<RefKey>>,
    {
        self.in_scope(ModelRef::of(scope))
    }

    /// Back to unscoped.
    #[must_use]
    pub fn unscoped(self) -> Self {
        let mut handle = self.assignable();
        handle.scopes = None;
        handle
    }

    /// Writes start counting at `from` (inclusive); `None` leaves the start open.
    #[must_use]
    pub fn from(self, from: impl Into<Option<Timestamp>>) -> Self {
        let until = self.valid_until;
        self.between(from, until)
    }

    /// Writes stop counting at `until` (exclusive); `None` leaves the end open.
    #[must_use]
    pub fn until(self, until: impl Into<Option<Timestamp>>) -> Self {
        let from = self.valid_from;
        self.between(from, until)
    }

    /// Writes count from `from` (inclusive) until `until` (exclusive), whole seconds.
    #[must_use]
    pub fn between(self, from: impl Into<Option<Timestamp>>, until: impl Into<Option<Timestamp>>) -> Self {
        let mut handle = self.assignable();
        let from = from.into().map(whole_seconds);
        let until = until.into().map(whole_seconds);
        if let Err(error) = assert_window(from, until) {
            return handle.refuse(error);
        }
        handle.valid_from = from;
        handle.valid_until = until;
        handle
    }

    /// Checks answer as of `at` instead of now (reads only).
    #[must_use]
    pub fn at(self, at: impl Into<Option<Timestamp>>) -> Self {
        let mut handle = self.assignable();
        handle.at = at.into();
        handle
    }

    const fn is_plain(&self) -> bool {
        self.scopes.is_none() && self.valid_from.is_none() && self.valid_until.is_none()
    }

    fn write_scope(&self) -> Result<ModelRef> {
        match self.scopes.as_deref() {
            Some([scope]) => Ok(scope.clone()),
            other => Err(PermissionsError::OneScopeToWrite(other.map_or(0, <[ModelRef]>::len))),
        }
    }

    fn write_context(&self) -> Result<AssignmentContext> {
        Ok(AssignmentContext {
            scope: match self.scopes {
                None => None,
                Some(_) => Some(self.write_scope()?),
            },
            valid_from: self.valid_from,
            valid_until: self.valid_until,
        })
    }

    /// Additively assigns roles: never detaches a role another caller assigned.
    ///
    /// # Errors
    ///
    /// A refused wither, a holder that can't hold roles, an unknown role, or a database failure.
    pub async fn assign_role<I>(&self, roles: I) -> Result<()>
    where
        I: IntoIterator,
        I::Item: Into<RoleArg>,
    {
        self.write_roles(crate::data::roles(roles), GrantMode::Additive).await
    }

    /// Makes `roles` the complete set (inside a scope, of that scope only).
    ///
    /// # Errors
    ///
    /// As [`assign_role`](Self::assign_role).
    pub async fn sync_roles<I>(&self, roles: I) -> Result<()>
    where
        I: IntoIterator,
        I::Item: Into<RoleArg>,
    {
        self.write_roles(crate::data::roles(roles), GrantMode::Authoritative)
            .await
    }

    async fn write_roles(&self, roles: Vec<RoleArg>, mode: GrantMode) -> Result<()> {
        self.checked()?;
        let api = api().await?;
        if self.is_plain() {
            api.grant_roles(self.holder.clone(), roles, mode).await
        } else {
            api.grant_assigned_roles(self.holder.clone(), roles, mode, self.write_context()?)
                .await
        }
    }

    /// Removes roles; inside a scope, every window of them in that scope.
    ///
    /// # Errors
    ///
    /// As [`assign_role`](Self::assign_role).
    pub async fn remove_role<I>(&self, roles: I) -> Result<()>
    where
        I: IntoIterator,
        I::Item: Into<RoleArg>,
    {
        self.checked()?;
        let roles = crate::data::roles(roles);
        let api = api().await?;
        match self.scopes {
            None => api.remove_roles(self.holder.clone(), roles).await,
            Some(_) => {
                api.remove_assigned_roles(self.holder.clone(), roles, self.write_scope()?)
                    .await
            }
        }
    }

    /// Additively grants direct permissions.
    ///
    /// # Errors
    ///
    /// A refused wither, an unknown permission, or a database failure.
    pub async fn give_permission_to<I>(&self, permissions: I) -> Result<()>
    where
        I: IntoIterator,
        I::Item: Into<PermissionArg>,
    {
        self.write_permissions(crate::data::permissions(permissions), GrantMode::Additive)
            .await
    }

    /// Makes `permissions` the complete set of direct permissions (inside a scope, of that scope
    /// only).
    ///
    /// # Errors
    ///
    /// As [`give_permission_to`](Self::give_permission_to).
    pub async fn sync_permissions<I>(&self, permissions: I) -> Result<()>
    where
        I: IntoIterator,
        I::Item: Into<PermissionArg>,
    {
        self.write_permissions(crate::data::permissions(permissions), GrantMode::Authoritative)
            .await
    }

    async fn write_permissions(&self, permissions: Vec<PermissionArg>, mode: GrantMode) -> Result<()> {
        self.checked()?;
        let api = api().await?;
        if self.is_plain() {
            api.grant_permissions(self.holder.clone(), permissions, mode).await
        } else {
            api.grant_assigned_permissions(self.holder.clone(), permissions, mode, self.write_context()?)
                .await
        }
    }

    /// Revokes direct permissions; inside a scope, every window of them in that scope.
    ///
    /// # Errors
    ///
    /// As [`give_permission_to`](Self::give_permission_to).
    pub async fn revoke_permission_to<I>(&self, permissions: I) -> Result<()>
    where
        I: IntoIterator,
        I::Item: Into<PermissionArg>,
    {
        self.checked()?;
        let permissions = crate::data::permissions(permissions);
        let api = api().await?;
        match self.scopes {
            None => api.revoke_permissions(self.holder.clone(), permissions).await,
            Some(_) => {
                api.revoke_assigned_permissions(self.holder.clone(), permissions, self.write_scope()?)
                    .await
            }
        }
    }

    /// Detaches every role and direct permission, and with assignments on every scoped and
    /// time-boxed grant in every scope; inside a scope, that scope's grants only. Call it when
    /// the holder is deleted.
    ///
    /// # Errors
    ///
    /// A refused wither, a holder that can't hold roles, or a database failure.
    pub async fn forget_all_authorization(&self) -> Result<()> {
        self.checked()?;
        let api = api().await?;
        match self.scopes {
            None => api.forget_authorization(self.holder.clone()).await,
            Some(_) => {
                api.forget_assigned_authorization(self.holder.clone(), self.write_scope()?)
                    .await
            }
        }
    }

    async fn effective(&self) -> Result<(GrantSet, Option<Vec<ScopeRef>>, Timestamp, PermissionsConfig)> {
        self.checked()?;
        let config = PermissionsConfig::current();
        let set = GrantSet::load(&self.holder, &config).await?;
        let scopes = self.scopes.as_deref().map(scopes_of).transpose()?;
        Ok((set, scopes, self.at.unwrap_or_else(now), config))
    }

    /// The role names the holder has in the handle's scopes at the check time (2.0 roles
    /// included where they count).
    ///
    /// # Errors
    ///
    /// A refused wither, [`PermissionsError::CannotHold`] for a holder without roles, or a
    /// database failure.
    pub async fn role_names(&self) -> Result<Vec<String>> {
        assignable_holder_roles(&self.holder)?;
        let (set, scopes, at, config) = self.effective().await?;
        Ok(set.role_names(scopes.as_deref(), at, true, config.global_applies_in_scope()))
    }

    /// The permission names the holder has in the handle's scopes at the check time: direct and
    /// through roles.
    ///
    /// # Errors
    ///
    /// A refused wither, or a database failure.
    pub async fn permission_names(&self) -> Result<Vec<String>> {
        let (set, scopes, at, config) = self.effective().await?;
        Ok(set.permission_names(scopes.as_deref(), at, true, config.global_applies_in_scope()))
    }

    /// Whether the holder has any of these roles.
    ///
    /// # Errors
    ///
    /// As [`role_names`](Self::role_names).
    pub async fn has_role<I>(&self, roles: I) -> Result<bool>
    where
        I: IntoIterator,
        I::Item: Into<RoleArg>,
    {
        let wanted = crate::data::roles(roles);
        let held = self.role_names().await?;
        Ok(wanted.iter().any(|role| held.iter().any(|name| name == role.name())))
    }

    /// Whether the holder has at least one of these roles.
    ///
    /// # Errors
    ///
    /// As [`role_names`](Self::role_names).
    pub async fn has_any_role<I>(&self, roles: I) -> Result<bool>
    where
        I: IntoIterator,
        I::Item: Into<RoleArg>,
    {
        self.has_role(roles).await
    }

    /// Whether the holder has this permission, directly or through a role.
    ///
    /// # Errors
    ///
    /// As [`permission_names`](Self::permission_names).
    pub async fn has_permission_to(&self, permission: impl Into<PermissionArg>) -> Result<bool> {
        let permission = permission.into();
        Ok(self
            .permission_names()
            .await?
            .iter()
            .any(|name| name == permission.name()))
    }

    /// Every role and direct permission, one entry per grant (each window its own entry):
    /// unscoped lists everything, the 2.0 grants and every scope; scoped lists only those scopes.
    ///
    /// # Errors
    ///
    /// A refused wither, or a database failure.
    pub async fn assignments(&self) -> Result<Vec<Assignment>> {
        let (set, scopes, at, _) = self.effective().await?;
        Ok(set.assignments(scopes.as_deref(), at))
    }
}

fn assignable_holder_roles(holder: &Holder) -> Result<()> {
    if holder.holds_roles() {
        Ok(())
    } else {
        Err(cannot_hold(holder, "roles", "HasRoles"))
    }
}

async fn api() -> Result<laravel::container::Inject<dyn crate::PermissionsApi>> {
    permissions().await.map_err(PermissionsError::lift)
}

/// The roles one owner defines for itself (the PHP `OwnedRoles`): unique per owner, so two
/// tenants can each define their own `reviewer`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedRoles {
    owner: ModelRef,
}

impl OwnedRoles {
    /// The owner.
    pub const fn owner(&self) -> &ModelRef {
        &self.owner
    }

    fn owner_key(&self) -> Result<String> {
        Ok(ScopeRef::of(&self.owner)?.owner_key())
    }

    /// Finds or creates the owner's role `name`.
    ///
    /// # Errors
    ///
    /// [`PermissionsError::AssignmentsDisabled`], or a database failure.
    pub async fn role(&self, name: &str) -> Result<Role> {
        api().await?.owned_role(self.owner.clone(), name).await
    }

    /// The owner's role `name`, read live.
    ///
    /// # Errors
    ///
    /// [`PermissionsError::AssignmentsDisabled`], or a database failure.
    pub async fn find_role(&self, name: &str) -> Result<Option<Role>> {
        assert_enabled(&PermissionsConfig::current())?;
        Ok(Role::query()
            .filter(Role::owner_key.eq(self.owner_key()?))
            .filter(Role::name.eq(name.to_owned()))
            .first()
            .await?)
    }

    /// The owner's roles by name, read live.
    ///
    /// # Errors
    ///
    /// [`PermissionsError::AssignmentsDisabled`], or a database failure.
    pub async fn roles(&self) -> Result<Vec<Role>> {
        assert_enabled(&PermissionsConfig::current())?;
        Ok(Role::query()
            .filter(Role::owner_key.eq(self.owner_key()?))
            .order_by(Role::name.asc())
            .get()
            .await?)
    }

    /// Registers one owned role per name. Additive.
    ///
    /// # Errors
    ///
    /// [`PermissionsError::AssignmentsDisabled`], or a database failure.
    pub async fn sync_roles_from(&self, names: Vec<String>) -> Result<SyncResult> {
        api().await?.sync_owned_roles_from(self.owner.clone(), names).await
    }
}
