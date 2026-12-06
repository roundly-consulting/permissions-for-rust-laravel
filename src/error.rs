//! The package's errors (the PHP `PermissionException` family), with the PHP twin's messages.

use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::config::ConfigError;
use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::support::time::atom;

/// Everything the package can fail with. Messages are the PHP twin's (English, as PHP ships no
/// translations for them); a model is named by its morph name, never a type path.
#[derive(Debug, Clone, thiserror::Error, laravel::errors::Status)]
pub enum PermissionsError {
    /// No role of this name (the PHP `RoleDoesNotExist`).
    #[error("There is no role named \"{0}\".")]
    #[status(404)]
    RoleDoesNotExist(String),

    /// No permission of this name (the PHP `PermissionDoesNotExist`).
    #[error("There is no permission named \"{0}\".")]
    #[status(404)]
    PermissionDoesNotExist(String),

    /// The holder can't hold what was asked of it: roles or assignments on a model without
    /// [`HasRoles`](crate::HasRoles) (a role, say), permissions on one without
    /// [`HasPermissions`](crate::HasPermissions).
    #[error("{morph} cannot hold {what}; add the {with} trait.")]
    #[status(422)]
    CannotHold {
        /// The holder's morph name.
        morph: String,
        /// What it can't hold (`roles`, `permissions`, `scoped or time-boxed grants`).
        what: &'static str,
        /// The trait it lacks.
        with: &'static str,
    },

    /// A scoped or time-boxed call while `PERMISSIONS_ASSIGNMENTS` is off.
    #[error(
        "Scoped and time-boxed assignments are off; run the permissions migrations, then set PERMISSIONS_ASSIGNMENTS=true."
    )]
    #[status(422)]
    AssignmentsDisabled,

    /// A window that doesn't end after it starts.
    #[error("An assignment window must end after it starts; {} is not before {}.", atom(*.from), atom(*.until))]
    #[status(422)]
    InvalidWindow {
        /// The start.
        from: Timestamp,
        /// The end.
        until: Timestamp,
    },

    /// A write whose window already ended.
    #[error("An assignment window that ended at {} is already over; it would grant nothing.", atom(*.0))]
    #[status(422)]
    WindowAlreadyEnded(Timestamp),

    /// A scoped write with no scope or several.
    #[error("A scoped write needs exactly one scope, {0} given; only checks accept several.")]
    #[status(422)]
    OneScopeToWrite(usize),

    /// An empty scope list (never read as "unscoped").
    #[error("A scope list must not be empty; pass null for an unscoped call.")]
    #[status(422)]
    EmptyScope,

    /// An owned role used outside its owner's scope.
    #[error("The role \"{0}\" belongs to another owner and cannot be assigned in this scope.")]
    #[status(422)]
    RoleOutsideOwner(String),

    /// A route parameter the middleware's scope names is missing or isn't a model key.
    #[error("The route parameter \"{0}\" is missing or is not a bound model, so the permission scope is unknown.")]
    #[status(500)]
    MissingScopeParameter(String),

    /// A stored assignment date that isn't a date.
    #[error("The assignment column \"{0}\" holds a value that is not a date.")]
    #[status(500)]
    InvalidStoredDate(&'static str),

    /// A model reference whose key isn't one the columns hold in its canonical spelling: the
    /// holder columns hold [`HostKey`](crate::HostKey)s, the scope and owner columns
    /// [`ScopeKey`](crate::ScopeKey)s (integers unless a `uuid-*` / `ulid-*` feature says
    /// otherwise), and `"05"` or `"+5"` must never alias the model `5`.
    #[error("The model [{}] has the key [{}]; the permissions columns hold canonical {} keys.", .0.kind, .0.id, held_keys())]
    #[status(422)]
    UnsupportedKey(ModelRef),

    /// The configuration is invalid.
    #[error("{0}")]
    #[status(500)]
    InvalidConfiguration(ConfigError),

    /// A database or framework failure.
    #[error("{0}")]
    Framework(laravel::Error),
}

impl From<laravel::Error> for PermissionsError {
    fn from(error: laravel::Error) -> Self {
        Self::lift(error)
    }
}

impl From<ConfigError> for PermissionsError {
    fn from(error: ConfigError) -> Self {
        Self::InvalidConfiguration(error)
    }
}

impl PermissionsError {
    /// The error as it is, when a framework error wraps one.
    #[must_use]
    pub fn lift(error: laravel::Error) -> Self {
        error.downcast_ref::<Self>().cloned().unwrap_or(Self::Framework(error))
    }
}

/// The package's result.
pub type Result<T, E = PermissionsError> = std::result::Result<T, E>;

/// What the key columns hold, for [`PermissionsError::UnsupportedKey`]: `integer`, or each axis.
fn held_keys() -> String {
    let (holders, scopes) = (crate::keys::host_key_type(), crate::keys::scope_key_type());
    if holders == scopes {
        crate::keys::described(holders).to_owned()
    } else {
        format!(
            "{} holder and {} scope",
            crate::keys::described(holders),
            crate::keys::described(scopes)
        )
    }
}
