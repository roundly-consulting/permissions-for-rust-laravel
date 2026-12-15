use laravel::model::model;
use laravel::time::Timestamp;
use laravel::time::civil::DateTime;

/// One scoped and/or time-boxed permission grant (`permission_assignments`).
///
/// Storage only: rows are written by the package's actions, which compute the `fingerprint` the
/// idempotent upsert keys on; read grants through
/// `grants(holder).assignments()` (or `user.grants().assignments()`).
/// No factory, as in the PHP twin: a row without its fingerprint isn't a valid row. The morph
/// types and the fingerprint never serialize.
#[model]
pub struct PermissionAssignment {
    /// The key.
    pub id: i64,
    /// The granted permission.
    pub permission_id: i64,
    /// The holder's morph name.
    #[serde(skip)]
    #[default]
    pub model_type: String,
    /// The holder's key.
    pub model_id: crate::keys::HostKey,
    /// The scope's morph name; `None` for an unscoped grant.
    #[serde(skip)]
    pub scope_type: Option<String>,
    /// The scope's key; `None` for an unscoped grant.
    pub scope_id: Option<crate::keys::ScopeKey>,
    /// When the grant starts counting (inclusive), UTC wall time; `None` = always.
    pub valid_from: Option<DateTime>,
    /// When it stops counting (exclusive), UTC wall time; `None` = never.
    pub valid_until: Option<DateTime>,
    /// The sha256 of the identity tuple.
    #[serde(skip)]
    #[default]
    pub fingerprint: String,
    /// When the row was created.
    pub created_at: Option<Timestamp>,
    /// When it last changed.
    pub updated_at: Option<Timestamp>,
}
