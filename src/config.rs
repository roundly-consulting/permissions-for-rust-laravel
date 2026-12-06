//! The package settings (`PERMISSIONS_*`), the PHP twin's `config/permissions.php`.

use std::fmt;
use std::str::FromStr;

use laravel::config::Section;
use package_toolkit_for_rust_laravel::config::{ConfigError, ensure_one_of};
use translatable_for_rust_laravel::FallbackMode;

/// The package's settings, read from the environment with the PHP twin's env names.
///
/// Hosts may also change them in code with `config.section_mut::<PermissionsConfig>()`. Every
/// value is checked when the application boots, so a typo stops the boot instead of quietly
/// falling back.
#[derive(Clone, Debug, Section)]
pub struct PermissionsConfig {
    /// Run the package migrations (`PERMISSIONS_RUN_MIGRATIONS`); off when the host copies them.
    #[env("PERMISSIONS_RUN_MIGRATIONS", default = true)]
    pub run_migrations: bool,

    /// The key type of the models that hold roles and permissions (`PERMISSIONS_KEY_TYPE`):
    /// `bigint`, `uuid` or `ulid`. The key columns are typed at compile time, so it must be the
    /// type this build stores ([`host_key_type`](crate::host_key_type)): `uuid` and `ulid` need the
    /// `uuid-keys` / `ulid-keys` feature.
    #[env("PERMISSIONS_KEY_TYPE", default = "bigint")]
    pub key_type: String,

    /// Answer [`gate::before`](crate::gate::before) at all (`register_gate_check`,
    /// `PERMISSIONS_REGISTER_GATE_CHECK`). Off, it always answers `None`.
    #[env("PERMISSIONS_REGISTER_GATE_CHECK", default = "true")]
    pub register_gate_check: Flag,

    /// Scoped and time-boxed assignments and owned roles (`assignments.enabled`,
    /// `PERMISSIONS_ASSIGNMENTS`). Off by default: nothing reads the 2.1 tables, and every scoped
    /// or time-boxed call fails.
    #[env("PERMISSIONS_ASSIGNMENTS", default = "false")]
    pub assignments: Flag,

    /// The key type of scope and role-owner models (`PERMISSIONS_SCOPE_KEY_TYPE`); unset reads
    /// as `key_type`. It must be the type this build stores
    /// ([`scope_key_type`](crate::scope_key_type)): `uuid` and `ulid` need the `uuid-scope-keys` /
    /// `ulid-scope-keys` feature.
    #[env("PERMISSIONS_SCOPE_KEY_TYPE", default = "")]
    pub scope_key_type: String,

    /// Whether an unscoped grant also counts inside a scope
    /// (`PERMISSIONS_GLOBAL_APPLIES_IN_SCOPE`, default on).
    #[env("PERMISSIONS_GLOBAL_APPLIES_IN_SCOPE", default = "true")]
    pub global_applies_in_scope: Flag,

    /// How far a role or permission `description` falls back (`PERMISSIONS_DESCRIPTION_FALLBACK`:
    /// `fallback`, `none` or `any`).
    #[env("PERMISSIONS_DESCRIPTION_FALLBACK", default = "fallback")]
    pub description_fallback: FallbackMode,

    /// The catalog cache store (`PERMISSIONS_CACHE_STORE`); `default` is the application's
    /// default store.
    #[env("PERMISSIONS_CACHE_STORE", default = "default")]
    pub cache_store: String,

    /// The catalog cache key (`PERMISSIONS_CACHE_KEY`).
    #[env("PERMISSIONS_CACHE_KEY", default = "permissions.cache")]
    pub cache_key: String,

    /// The catalog cache lifetime in seconds, at least 1 (`PERMISSIONS_CACHE_TTL`).
    #[env("PERMISSIONS_CACHE_TTL", default = 300)]
    pub cache_ttl: i64,
}

impl PermissionsConfig {
    /// The settings of the running application, or the defaults outside one (never panics).
    pub fn current() -> Self {
        laravel::context::Context::current()
            .and_then(|_| laravel::config().get::<Self>().cloned())
            .unwrap_or_default()
    }

    /// Checks the settings together, as the PHP twin's strict readers do one by one.
    ///
    /// # Errors
    ///
    /// The first problem: a key type other than the one this build stores (for the holders or
    /// the scopes) or a cache lifetime under one second.
    pub fn validate(&self) -> Result<(), ConfigError> {
        compiled_key_type(
            "permissions.key_type",
            &self.key_type(),
            crate::keys::host_key_type(),
            "uuid-keys` or `ulid-keys",
        )?;
        compiled_key_type(
            "permissions.assignments.scope_key_type",
            &self.scope_key_type(),
            crate::keys::scope_key_type(),
            "uuid-scope-keys` or `ulid-scope-keys",
        )?;
        if self.cache_ttl < 1 {
            return Err(ConfigError::invalid(
                "permissions.cache.ttl",
                self.cache_ttl,
                "expected an integer of at least 1",
            ));
        }
        Ok(())
    }

    /// The holder key type, lower-cased; blank reads as `bigint`.
    pub fn key_type(&self) -> String {
        match self.key_type.trim() {
            "" => "bigint".to_owned(),
            key => key.to_ascii_lowercase(),
        }
    }

    /// The scope key type, lower-cased; blank reads as [`key_type`](Self::key_type).
    pub fn scope_key_type(&self) -> String {
        match self.scope_key_type.trim() {
            "" => self.key_type(),
            key => key.to_ascii_lowercase(),
        }
    }

    /// Whether scoped and time-boxed assignments are on.
    pub const fn assignments_enabled(&self) -> bool {
        self.assignments.0
    }

    /// Whether an unscoped grant counts inside a scope.
    pub const fn global_applies_in_scope(&self) -> bool {
        self.global_applies_in_scope.0
    }

    /// The cache store name, `None` for the application's default store (`default` or blank).
    pub fn cache_store_name(&self) -> Option<&str> {
        match self.cache_store.trim() {
            "" | "default" => None,
            store => Some(store),
        }
    }

    /// The cache key; blank reads as `permissions.cache`.
    pub fn cache_key(&self) -> &str {
        match self.cache_key.trim() {
            "" => "permissions.cache",
            key => key,
        }
    }
}

/// `value` is a key type, and the one this build stores.
fn compiled_key_type(key: &str, value: &str, compiled: &str, features: &str) -> Result<(), ConfigError> {
    ensure_one_of(key, value, &["bigint", "uuid", "ulid"])?;
    if value != compiled {
        return Err(ConfigError::invalid(
            key,
            value,
            format!("expected {compiled}, the type this build stores (enable the `{features}` feature for another)"),
        ));
    }
    Ok(())
}

/// A boolean setting with the PHP twin's spellings: `true`/`1`/`yes`/`on` and
/// `false`/`0`/`no`/`off` (any case).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Flag(pub bool);

impl FromStr for Flag {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => Ok(Self(true)),
            "false" | "0" | "no" | "off" => Ok(Self(false)),
            other => Err(format!(
                "expected a boolean (true/false, 1/0, on/off, yes/no), got [{other}]"
            )),
        }
    }
}

impl fmt::Display for Flag {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(if self.0 { "true" } else { "false" })
    }
}

impl From<&str> for Flag {
    /// A default written in code.
    ///
    /// # Panics
    ///
    /// Panics on an invalid default: a bug in the package.
    fn from(value: &str) -> Self {
        match value.parse() {
            Ok(flag) => flag,
            Err(error) => panic!("the default `{value}` is invalid: {error}"),
        }
    }
}
