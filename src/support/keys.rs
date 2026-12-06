//! Host model keys as the columns store them ([`HostKey`] for holders, [`ScopeKey`] for scopes
//! and role owners), and scopes as stored pairs.
//!
//! A key is accepted only in its canonical spelling (`"5"`, a lowercase UUID, an uppercase
//! ULID), so `"05"`, `"+5"` or `" 5"` can never alias the model `5` in a grant, a check or a
//! fingerprint.

use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::error::{PermissionsError, Result};
use crate::keys::{self, HostKey, ScopeKey};

/// The holder's key as the `model_id` columns store it.
pub(crate) fn key_of(model: &ModelRef) -> Result<HostKey> {
    keys::holder(&model.id).ok_or_else(|| PermissionsError::UnsupportedKey(model.clone()))
}

/// The key a holder's 2.0 pivot rows carry: a role's own integer id (`permission_role.role_id`),
/// or a host model's [`HostKey`] (`model_id`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HolderKey {
    /// A [`Role`](crate::Role) holding permissions.
    Role(i64),
    /// A host model.
    Model(HostKey),
}

/// A scope (or role owner) as stored: its morph name and its key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ScopeRef {
    pub(crate) kind: String,
    pub(crate) id: ScopeKey,
}

impl ScopeRef {
    pub(crate) fn of(model: &ModelRef) -> Result<Self> {
        Ok(Self {
            kind: model.kind.clone(),
            id: keys::scope(&model.id).ok_or_else(|| PermissionsError::UnsupportedKey(model.clone()))?,
        })
    }

    pub(crate) fn from_columns(kind: Option<String>, id: Option<ScopeKey>) -> Option<Self> {
        Some(Self { kind: kind?, id: id? })
    }

    /// The `roles.owner_key` of a role this model owns: `"<morph>:<key>"`.
    pub(crate) fn owner_key(&self) -> String {
        format!("{}:{}", self.kind, self.id)
    }

    pub(crate) fn to_model_ref(&self) -> ModelRef {
        ModelRef::new(self.kind.clone(), keys::to_ref(&self.id, keys::scope_key_type()))
    }

    pub(crate) fn is_in(&self, scopes: &[Self]) -> bool {
        scopes.contains(self)
    }
}

/// Each scope as stored.
pub(crate) fn scopes_of(models: &[ModelRef]) -> Result<Vec<ScopeRef>> {
    models.iter().map(ScopeRef::of).collect()
}
