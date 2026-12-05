//! Host model keys as the integer columns store them, and scopes as stored pairs.
//!
//! Every holder, scope and owner column holds an integer. A string key is accepted only in its
//! canonical integer spelling (`"5"`), so `"05"`, `"+5"` or `" 5"` can never alias the model `5`
//! in a grant, a check or a fingerprint.

use package_toolkit_for_rust_laravel::reference::{ModelRef, RefKey};

use crate::error::{PermissionsError, Result};

/// The model's key as the integer the columns store.
pub(crate) fn key_of(model: &ModelRef) -> Result<i64> {
    match &model.id {
        RefKey::Int(id) => Ok(*id),
        RefKey::String(text) => text
            .parse::<i64>()
            .ok()
            .filter(|id| id.to_string() == *text)
            .ok_or_else(|| PermissionsError::UnsupportedKey(model.clone())),
    }
}

/// A scope (or role owner) as stored: its morph name and its integer key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ScopeRef {
    pub(crate) kind: String,
    pub(crate) id: i64,
}

impl ScopeRef {
    pub(crate) fn of(model: &ModelRef) -> Result<Self> {
        Ok(Self {
            kind: model.kind.clone(),
            id: key_of(model)?,
        })
    }

    pub(crate) fn from_columns(kind: Option<String>, id: Option<i64>) -> Option<Self> {
        Some(Self { kind: kind?, id: id? })
    }

    /// The `roles.owner_key` of a role this model owns: `"<morph>:<key>"`.
    pub(crate) fn owner_key(&self) -> String {
        format!("{}:{}", self.kind, self.id)
    }

    pub(crate) fn to_model_ref(&self) -> ModelRef {
        ModelRef::new(self.kind.clone(), self.id)
    }

    pub(crate) fn is_in(&self, scopes: &[Self]) -> bool {
        scopes.contains(self)
    }
}

/// Each scope as stored.
pub(crate) fn scopes_of(models: &[ModelRef]) -> Result<Vec<ScopeRef>> {
    models.iter().map(ScopeRef::of).collect()
}
