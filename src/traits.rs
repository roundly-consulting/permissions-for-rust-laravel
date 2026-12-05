//! Host-model traits (the PHP `HasRoles` / `HasPermissions`): one line (`impl HasRoles for User
//! {}`) and the model gets the PHP traits' methods. Writes go through
//! [`permissions()`](crate::permissions), so a fake records them; reads stay here.
//!
//! Implement one of the two: [`HasRoles`] already has every [`HasPermissions`] method.

use laravel::db::{self, Condition, col};
use laravel::model::Model;
use package_toolkit_for_rust_laravel::reference::RefKey;

use crate::config::PermissionsConfig;
use crate::data::{Holder, HolderKind, PermissionArg, RoleArg};
use crate::error::Result;
use crate::handle::{HolderGrants, Scopes};
use crate::support::grants::{GrantSet, MODEL_ROLES, assert_enabled};
use crate::support::keys::scopes_of;
use crate::support::rows::ROLE_ASSIGNMENTS;
use crate::support::time::{now, wall};

/// A model holding roles and direct permissions, with assignments on scoped and time-boxed
/// grants too (the PHP `HasRoles`).
pub trait HasRoles: Model<Key: Into<RefKey>> {
    /// This model as a holder.
    fn holder(&self) -> Holder {
        Holder::of(self, HolderKind::Roles)
    }

    /// The handle of this model's grants (the PHP `Permissions::for($user)`).
    fn grants(&self) -> HolderGrants {
        HolderGrants::new(self.holder())
    }

    /// Additively assigns roles.
    fn assign_role<I>(&self, roles: I) -> impl Future<Output = Result<()>> + Send
    where
        I: IntoIterator,
        I::Item: Into<RoleArg>,
    {
        let handle = self.grants();
        let roles = crate::data::roles(roles);
        async move { handle.assign_role(roles).await }
    }

    /// Removes roles (unscoped: the 2.0 links and every unscoped window).
    fn remove_role<I>(&self, roles: I) -> impl Future<Output = Result<()>> + Send
    where
        I: IntoIterator,
        I::Item: Into<RoleArg>,
    {
        let handle = self.grants();
        let roles = crate::data::roles(roles);
        async move { handle.remove_role(roles).await }
    }

    /// Makes `roles` the complete set.
    fn sync_roles<I>(&self, roles: I) -> impl Future<Output = Result<()>> + Send
    where
        I: IntoIterator,
        I::Item: Into<RoleArg>,
    {
        let handle = self.grants();
        let roles = crate::data::roles(roles);
        async move { handle.sync_roles(roles).await }
    }

    /// Additively grants direct permissions.
    fn give_permission_to<I>(&self, permissions: I) -> impl Future<Output = Result<()>> + Send
    where
        I: IntoIterator,
        I::Item: Into<PermissionArg>,
    {
        let handle = self.grants();
        let permissions = crate::data::permissions(permissions);
        async move { handle.give_permission_to(permissions).await }
    }

    /// Revokes direct permissions.
    fn revoke_permission_to<I>(&self, permissions: I) -> impl Future<Output = Result<()>> + Send
    where
        I: IntoIterator,
        I::Item: Into<PermissionArg>,
    {
        let handle = self.grants();
        let permissions = crate::data::permissions(permissions);
        async move { handle.revoke_permission_to(permissions).await }
    }

    /// Makes `permissions` the complete set of direct permissions.
    fn sync_permissions<I>(&self, permissions: I) -> impl Future<Output = Result<()>> + Send
    where
        I: IntoIterator,
        I::Item: Into<PermissionArg>,
    {
        let handle = self.grants();
        let permissions = crate::data::permissions(permissions);
        async move { handle.sync_permissions(permissions).await }
    }

    /// Detaches every role and direct permission, and every assignment row. Call it when the
    /// model is deleted: the morph columns have no foreign key, and a record reusing the key
    /// would inherit the grants.
    fn forget_all_authorization(&self) -> impl Future<Output = Result<()>> + Send {
        let handle = self.grants();
        async move { handle.forget_all_authorization().await }
    }

    /// Whether the model has any of these roles (unscoped): the 2.0 roles, and with assignments
    /// on the unscoped ones whose window is open. A scoped role never counts here.
    fn has_role<I>(&self, roles: I) -> impl Future<Output = Result<bool>> + Send
    where
        I: IntoIterator,
        I::Item: Into<RoleArg>,
    {
        let handle = self.grants();
        let roles = crate::data::roles(roles);
        async move { handle.has_role(roles).await }
    }

    /// Whether the model has at least one of these roles (unscoped).
    fn has_any_role<I>(&self, roles: I) -> impl Future<Output = Result<bool>> + Send
    where
        I: IntoIterator,
        I::Item: Into<RoleArg>,
    {
        self.has_role(roles)
    }

    /// Whether the model has this permission (unscoped), directly or through a role.
    fn has_permission_to(&self, permission: impl Into<PermissionArg>) -> impl Future<Output = Result<bool>> + Send {
        let handle = self.grants();
        let permission = permission.into();
        async move { handle.has_permission_to(permission).await }
    }

    /// Whether the model has any of these roles inside the scope (or any of the scopes).
    /// Requires assignments on.
    fn has_role_in<I>(&self, scopes: impl Into<Scopes>, roles: I) -> impl Future<Output = Result<bool>> + Send
    where
        I: IntoIterator,
        I::Item: Into<RoleArg>,
    {
        let handle = self.grants().in_scope(scopes);
        let roles = crate::data::roles(roles);
        async move { handle.has_role(roles).await }
    }

    /// Whether the model has this permission inside the scope (or any of the scopes). Requires
    /// assignments on.
    fn has_permission_in(
        &self,
        scopes: impl Into<Scopes>,
        permission: impl Into<PermissionArg>,
    ) -> impl Future<Output = Result<bool>> + Send {
        let handle = self.grants().in_scope(scopes);
        let permission = permission.into();
        async move { handle.has_permission_to(permission).await }
    }

    /// The 2.0 role names (the PHP `getRoleNames()`); the handle's
    /// [`role_names`](HolderGrants::role_names) adds the assignments.
    fn role_names(&self) -> impl Future<Output = Result<Vec<String>>> + Send {
        let holder = self.holder();
        async move {
            Ok(GrantSet::load(&holder, &PermissionsConfig::current())
                .await?
                .legacy_roles)
        }
    }

    /// The 2.0 direct permission names (the PHP `getPermissionNames()` /
    /// `getDirectPermissions()`).
    fn direct_permission_names(&self) -> impl Future<Output = Result<Vec<String>>> + Send {
        let holder = self.holder();
        async move {
            Ok(GrantSet::load(&holder, &PermissionsConfig::current())
                .await?
                .legacy_direct)
        }
    }

    /// The 2.0 permission names, direct and through roles (the PHP `getAllPermissions()`).
    fn all_permission_names(&self) -> impl Future<Output = Result<Vec<String>>> + Send {
        let holder = self.holder();
        async move {
            Ok(GrantSet::load(&holder, &PermissionsConfig::current())
                .await?
                .legacy_permissions())
        }
    }

    /// A query condition: the models holding any of these 2.0 roles (the PHP `role` scope).
    /// With assignments on, global roles only.
    ///
    /// ```ignore
    /// let editors = User::query().filter(User::with_role(["editor"])).get().await?;
    /// ```
    fn with_role<I>(roles: I) -> Condition
    where
        Self: Sized,
        I: IntoIterator,
        I::Item: Into<RoleArg>,
    {
        let names: Vec<String> = crate::data::roles(roles)
            .iter()
            .map(|role| role.name().to_owned())
            .collect();
        col(qualified::<Self>()).is_in(legacy_holders::<Self>(names))
    }

    /// A query condition: the models holding any of these roles inside the scope (or any of the
    /// scopes) now, plus while `global_applies_in_scope` is on the unscoped rows and the 2.0
    /// roles (the PHP `roleIn` scope). Requires assignments on.
    ///
    /// # Errors
    ///
    /// [`AssignmentsDisabled`](crate::PermissionsError::AssignmentsDisabled),
    /// [`EmptyScope`](crate::PermissionsError::EmptyScope) or a key that isn't a canonical
    /// integer.
    fn with_role_in<I>(scopes: impl Into<Scopes>, roles: I) -> Result<Condition>
    where
        Self: Sized,
        I: IntoIterator,
        I::Item: Into<RoleArg>,
    {
        let config = PermissionsConfig::current();
        assert_enabled(&config)?;
        let models = scopes.into().0;
        if models.is_empty() {
            return Err(crate::PermissionsError::EmptyScope);
        }
        let scopes = scopes_of(&models)?;
        let names: Vec<String> = crate::data::roles(roles)
            .iter()
            .map(|role| role.name().to_owned())
            .collect();
        let global = config.global_applies_in_scope();
        let at = wall(now());

        let mut in_scopes: Vec<Condition> = scopes
            .iter()
            .map(|scope| {
                db::all([
                    col(format!("{ROLE_ASSIGNMENTS}.scope_type")).eq(scope.kind.clone()),
                    col(format!("{ROLE_ASSIGNMENTS}.scope_id")).eq(scope.id),
                ])
            })
            .collect();
        if global {
            in_scopes.push(col(format!("{ROLE_ASSIGNMENTS}.scope_type")).is_null());
        }
        let assigned = db::table(ROLE_ASSIGNMENTS)
            .select([format!("{ROLE_ASSIGNMENTS}.id")])
            .join("roles", col("roles.id").eq(col(format!("{ROLE_ASSIGNMENTS}.role_id"))))
            .filter(col(format!("{ROLE_ASSIGNMENTS}.model_id")).eq(col(qualified::<Self>())))
            .filter(col(format!("{ROLE_ASSIGNMENTS}.model_type")).eq(Self::META.morph.to_owned()))
            .filter(col("roles.name").is_in(names.clone()))
            .filter(db::any(in_scopes))
            .filter(db::any([
                col(format!("{ROLE_ASSIGNMENTS}.valid_from")).is_null(),
                col(format!("{ROLE_ASSIGNMENTS}.valid_from")).le(at),
            ]))
            .filter(db::any([
                col(format!("{ROLE_ASSIGNMENTS}.valid_until")).is_null(),
                col(format!("{ROLE_ASSIGNMENTS}.valid_until")).gt(at),
            ]));
        let mut either = vec![db::exists(assigned)];
        if global {
            either.push(col(qualified::<Self>()).is_in(legacy_holders::<Self>(names)));
        }
        Ok(db::any(either))
    }
}

/// The model's qualified key column, `users.id`.
fn qualified<M: Model>() -> String {
    format!("{}.{}", M::META.table, M::META.key.name())
}

/// The keys of `M` models holding one of the named 2.0 roles (global ones with assignments on).
fn legacy_holders<M: Model>(names: Vec<String>) -> db::Builder {
    let mut roles = db::table("roles").select(["id"]).filter(col("name").is_in(names));
    if PermissionsConfig::current().assignments_enabled() {
        roles = roles.filter(col("owner_key").eq(""));
    }
    db::table(MODEL_ROLES)
        .select(["model_id"])
        .filter(col("model_type").eq(M::META.morph.to_owned()))
        .filter(col("role_id").is_in(roles))
}

/// A model holding direct permissions only (the PHP `HasPermissions` on its own).
pub trait HasPermissions: Model<Key: Into<RefKey>> {
    /// This model as a holder.
    fn holder(&self) -> Holder {
        Holder::of(self, HolderKind::Permissions)
    }

    /// The handle of this model's grants.
    fn grants(&self) -> HolderGrants {
        HolderGrants::new(self.holder())
    }

    /// Additively grants direct permissions.
    fn give_permission_to<I>(&self, permissions: I) -> impl Future<Output = Result<()>> + Send
    where
        I: IntoIterator,
        I::Item: Into<PermissionArg>,
    {
        let handle = self.grants();
        let permissions = crate::data::permissions(permissions);
        async move { handle.give_permission_to(permissions).await }
    }

    /// Revokes direct permissions.
    fn revoke_permission_to<I>(&self, permissions: I) -> impl Future<Output = Result<()>> + Send
    where
        I: IntoIterator,
        I::Item: Into<PermissionArg>,
    {
        let handle = self.grants();
        let permissions = crate::data::permissions(permissions);
        async move { handle.revoke_permission_to(permissions).await }
    }

    /// Makes `permissions` the complete set.
    fn sync_permissions<I>(&self, permissions: I) -> impl Future<Output = Result<()>> + Send
    where
        I: IntoIterator,
        I::Item: Into<PermissionArg>,
    {
        let handle = self.grants();
        let permissions = crate::data::permissions(permissions);
        async move { handle.sync_permissions(permissions).await }
    }

    /// Whether the model has this direct permission.
    fn has_permission_to(&self, permission: impl Into<PermissionArg>) -> impl Future<Output = Result<bool>> + Send {
        let handle = self.grants();
        let permission = permission.into();
        async move { handle.has_permission_to(permission).await }
    }

    /// The direct permission names (the PHP `getPermissionNames()`).
    fn direct_permission_names(&self) -> impl Future<Output = Result<Vec<String>>> + Send {
        let holder = self.holder();
        async move {
            Ok(GrantSet::load(&holder, &PermissionsConfig::current())
                .await?
                .legacy_direct)
        }
    }
}
