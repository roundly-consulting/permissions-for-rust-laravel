//! The package's input and output structs (the PHP DTOs), and the grant arguments.

use laravel::model::Model;
use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::reference::{ModelRef, RefKey};
use serde::Serialize;

use crate::enums::AssignmentKind;
use crate::models::{Permission, Role};

/// What a holder can hold, which decides the tables its grants live in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HolderKind {
    /// A host model with [`HasRoles`](crate::HasRoles): roles, direct permissions, and with
    /// assignments on, scoped and time-boxed grants.
    Roles,
    /// A host model with [`HasPermissions`](crate::HasPermissions) only: direct permissions.
    Permissions,
    /// A [`Role`]: the permissions it carries (`permission_role`).
    Role,
}

/// A model that holds roles and permissions: its reference, what it can hold, and (for a typed
/// host model) its table, which an authoritative scoped write locks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holder {
    /// The model.
    pub model: ModelRef,
    /// What it can hold.
    pub kind: HolderKind,
    table: Option<(&'static str, &'static str)>,
}

impl Holder {
    /// A [`HasRoles`](crate::HasRoles) holder by reference.
    pub fn roles(model: ModelRef) -> Self {
        Self {
            model,
            kind: HolderKind::Roles,
            table: None,
        }
    }

    /// A [`HasPermissions`](crate::HasPermissions)-only holder by reference.
    pub fn permissions(model: ModelRef) -> Self {
        Self {
            model,
            kind: HolderKind::Permissions,
            table: None,
        }
    }

    /// A typed host model, holding `kind`.
    pub fn of<M>(model: &M, kind: HolderKind) -> Self
    where
        M: Model<Key: Into<RefKey>>,
    {
        Self {
            model: ModelRef::of(model),
            kind,
            table: Some((M::META.table, M::META.key.name())),
        }
    }

    /// The holder's table and key column, when known.
    pub(crate) const fn table(&self) -> Option<(&'static str, &'static str)> {
        self.table
    }

    /// Whether it can hold roles (and so assignments).
    pub const fn holds_roles(&self) -> bool {
        matches!(self.kind, HolderKind::Roles)
    }
}

impl From<&Role> for Holder {
    fn from(role: &Role) -> Self {
        Self::of(role, HolderKind::Role)
    }
}

/// A role argument: a name, or a saved [`Role`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoleArg {
    /// A role name; resolves to the global role (inside a scope, the closest owner's first).
    Name(String),
    /// A role row.
    Role {
        /// Its key.
        id: i64,
        /// Its name.
        name: String,
        /// Its `owner_key` (`""` for a global role).
        owner_key: String,
    },
}

impl RoleArg {
    /// The role's name.
    pub fn name(&self) -> &str {
        match self {
            Self::Name(name) | Self::Role { name, .. } => name,
        }
    }
}

impl From<&str> for RoleArg {
    fn from(name: &str) -> Self {
        Self::Name(name.to_owned())
    }
}

impl From<String> for RoleArg {
    fn from(name: String) -> Self {
        Self::Name(name)
    }
}

impl From<&String> for RoleArg {
    fn from(name: &String) -> Self {
        Self::Name(name.clone())
    }
}

impl From<&Role> for RoleArg {
    fn from(role: &Role) -> Self {
        Self::Role {
            id: role.id,
            name: role.name.clone(),
            owner_key: role.owner_key.clone(),
        }
    }
}

impl From<Role> for RoleArg {
    fn from(role: Role) -> Self {
        Self::from(&role)
    }
}

/// A permission argument: a name, or a saved [`Permission`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PermissionArg {
    /// A permission name.
    Name(String),
    /// A permission row.
    Permission {
        /// Its key.
        id: i64,
        /// Its name.
        name: String,
    },
}

impl PermissionArg {
    /// The permission's name.
    pub fn name(&self) -> &str {
        match self {
            Self::Name(name) | Self::Permission { name, .. } => name,
        }
    }
}

impl From<&str> for PermissionArg {
    fn from(name: &str) -> Self {
        Self::Name(name.to_owned())
    }
}

impl From<String> for PermissionArg {
    fn from(name: String) -> Self {
        Self::Name(name)
    }
}

impl From<&String> for PermissionArg {
    fn from(name: &String) -> Self {
        Self::Name(name.clone())
    }
}

impl From<&Permission> for PermissionArg {
    fn from(permission: &Permission) -> Self {
        Self::Permission {
            id: permission.id,
            name: permission.name.clone(),
        }
    }
}

impl From<Permission> for PermissionArg {
    fn from(permission: Permission) -> Self {
        Self::from(&permission)
    }
}

/// Role arguments from any collection of names or roles.
pub fn roles<I>(roles: I) -> Vec<RoleArg>
where
    I: IntoIterator,
    I::Item: Into<RoleArg>,
{
    roles.into_iter().map(Into::into).collect()
}

/// Permission arguments from any collection of names or permissions.
pub fn permissions<I>(permissions: I) -> Vec<PermissionArg>
where
    I: IntoIterator,
    I::Item: Into<PermissionArg>,
{
    permissions.into_iter().map(Into::into).collect()
}

/// Where and when a scoped or time-boxed write counts (the PHP `AssignmentContext`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AssignmentContext {
    /// The one scope; `None` for an unscoped write.
    pub scope: Option<ModelRef>,
    /// The start (inclusive), whole seconds; `None` = always.
    pub valid_from: Option<Timestamp>,
    /// The end (exclusive), whole seconds; `None` = never.
    pub valid_until: Option<Timestamp>,
}

/// One grant a holder has (the PHP `Assignment`): a 2.0 grant or one assignment row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Assignment {
    /// What it grants.
    pub kind: AssignmentKind,
    /// The role or permission name.
    pub name: String,
    /// The scope; `None` for an unscoped grant. It serializes as the scope's key alone: the
    /// stored morph type may be a PHP class name, and no class name goes over the wire.
    #[serde(serialize_with = "scope_key")]
    pub scope: Option<ModelRef>,
    /// The start (inclusive); `None` = always.
    pub valid_from: Option<Timestamp>,
    /// The end (exclusive); `None` = never.
    pub valid_until: Option<Timestamp>,
    /// Whether it counts at the check time.
    pub is_active: bool,
}

/// An assignment's scope as its key (`null` when unscoped), never its morph type.
// serde's `serialize_with` hands the field over as `&Option<T>`.
#[allow(clippy::ref_option)]
fn scope_key<S: serde::Serializer>(scope: &Option<ModelRef>, serializer: S) -> std::result::Result<S::Ok, S::Error> {
    match scope {
        Some(scope) => serde::Serialize::serialize(&scope.id, serializer),
        None => serializer.serialize_none(),
    }
}

/// What a catalog sync did (the PHP `SyncResult`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SyncResult {
    /// The names this sync created.
    pub created: Vec<String>,
    /// The names that already existed.
    pub existing: Vec<String>,
}

impl SyncResult {
    /// Whether the sync created anything.
    pub fn changed(&self) -> bool {
        !self.created.is_empty()
    }
}

/// What [`prune_orphans`](crate::PermissionsApi::prune_orphans) did: the orphaned rows it
/// deleted, and the rows it kept because their morph has no registered table.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct PrunedOrphans {
    /// Rows deleted: their holder, scope or owner no longer exists.
    pub deleted: u64,
    /// Rows kept because nothing registered their morph name (see
    /// [`register_morph`](crate::register_morph)), by morph name, sorted.
    pub skipped: Vec<SkippedMorph>,
}

impl PrunedOrphans {
    /// How many rows were kept for an unregistered morph.
    pub fn skipped_rows(&self) -> u64 {
        self.skipped.iter().map(|morph| morph.rows).sum()
    }
}

/// A morph name [`prune_orphans`](crate::PermissionsApi::prune_orphans) can't map to a table, so
/// its rows stay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SkippedMorph {
    /// The morph name stored in the `*_type` column.
    pub morph: String,
    /// How many rows carry it, across the pruned tables and columns.
    pub rows: u64,
}

/// One row of the cached permission catalog: `id` and `name` only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct CatalogEntry {
    /// The permission's key.
    pub id: i64,
    /// Its name.
    pub name: String,
}
