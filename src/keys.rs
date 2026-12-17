//! The two key axes of the PHP twin, each chosen at build time because a model's field types
//! can't follow runtime config:
//!
//! - `permissions.key_type` (`PERMISSIONS_KEY_TYPE`): the holders' `model_id` columns
//!   (`model_roles`, `model_permissions`, `role_assignments`, `permission_assignments`). The
//!   `uuid-keys` / `ulid-keys` feature.
//! - `permissions.assignments.scope_key_type` (`PERMISSIONS_SCOPE_KEY_TYPE`, unset: the holders'
//!   type): the scopes' `scope_id` and the role owners' `roles.owner_id`. The `uuid-scope-keys` /
//!   `ulid-scope-keys` feature.

use package_toolkit_for_rust_laravel::reference::RefKey;

#[cfg(all(feature = "ulid-keys", feature = "uuid-keys"))]
compile_error!("enable one of the `ulid-keys` and `uuid-keys` features, not both");

#[cfg(all(feature = "ulid-scope-keys", feature = "uuid-scope-keys"))]
compile_error!("enable one of the `ulid-scope-keys` and `uuid-scope-keys` features, not both");

/// A holder's key as the `model_id` columns store it: an integer, or a ULID / UUID with the
/// `ulid-keys` / `uuid-keys` feature (`PERMISSIONS_KEY_TYPE`).
#[cfg(not(any(feature = "ulid-keys", feature = "uuid-keys")))]
pub type HostKey = i64;
/// A holder's key (the `ulid-keys` feature): the framework's `Ulid`, bound and stored lower case
/// as PHP's `HasUlids` stores it.
#[cfg(feature = "ulid-keys")]
pub type HostKey = laravel::str::Ulid;
/// A holder's key (the `uuid-keys` feature).
#[cfg(feature = "uuid-keys")]
pub type HostKey = laravel::str::Uuid;

/// A scope's (or role owner's) key as the `scope_id` / `owner_id` columns store it: an integer,
/// or a ULID / UUID with the `ulid-scope-keys` / `uuid-scope-keys` feature
/// (`PERMISSIONS_SCOPE_KEY_TYPE`).
#[cfg(not(any(feature = "ulid-scope-keys", feature = "uuid-scope-keys")))]
pub type ScopeKey = i64;
/// A scope's key (the `ulid-scope-keys` feature): the framework's `Ulid`, bound and stored lower
/// case as PHP's `HasUlids` stores it.
#[cfg(feature = "ulid-scope-keys")]
pub type ScopeKey = laravel::str::Ulid;
/// A scope's key (the `uuid-scope-keys` feature).
#[cfg(feature = "uuid-scope-keys")]
pub type ScopeKey = laravel::str::Uuid;

/// The holder key type this build stores (`bigint`, `ulid` or `uuid`): what
/// `PERMISSIONS_KEY_TYPE` must say.
#[must_use]
pub const fn host_key_type() -> &'static str {
    if cfg!(feature = "ulid-keys") {
        "ulid"
    } else if cfg!(feature = "uuid-keys") {
        "uuid"
    } else {
        "bigint"
    }
}

/// The scope key type this build stores (`bigint`, `ulid` or `uuid`): what
/// `PERMISSIONS_SCOPE_KEY_TYPE` (or, unset, `PERMISSIONS_KEY_TYPE`) must say.
#[must_use]
pub const fn scope_key_type() -> &'static str {
    if cfg!(feature = "ulid-scope-keys") {
        "ulid"
    } else if cfg!(feature = "uuid-scope-keys") {
        "uuid"
    } else {
        "bigint"
    }
}

/// A key type in an error message: `integer`, `ULID` or `UUID`.
pub(crate) const fn described(key_type: &str) -> &'static str {
    match key_type.as_bytes() {
        b"ulid" => "ULID",
        b"uuid" => "UUID",
        _ => "integer",
    }
}

/// `key` as a key of type `K` ([`host_key_type`] or [`scope_key_type`] is `key_type`), only in
/// its canonical spelling: an integer as `5` or `"5"` (never `"05"`, `"+5"`, `" 5"`, `"-5"` or `-5`), a
/// UUID in lowercase hyphenated form, a ULID in lowercase (what PHP stores). So one model never
/// answers to many spellings.
fn parse<K: std::str::FromStr + ToString>(key: &RefKey, key_type: &str) -> Option<K> {
    let text = match key {
        // A negative `RefKey::Int` is no key either (`as_int` passes integers through as they are).
        _ if key_type == "bigint" => key.as_int().filter(|id| *id >= 0)?.to_string(),
        RefKey::String(text) => text.clone(),
        RefKey::Int(_) => return None,
    };
    let parsed: K = text.parse().ok()?;
    (parsed.to_string() == text).then_some(parsed)
}

/// `key` as this build's holder key ([`HostKey`]), canonical spelling only.
pub(crate) fn holder(key: &RefKey) -> Option<HostKey> {
    parse(key, host_key_type())
}

/// `key` as this build's scope key ([`ScopeKey`]), canonical spelling only.
pub(crate) fn scope(key: &RefKey) -> Option<ScopeKey> {
    parse(key, scope_key_type())
}

/// A stored key as the reference key a model carries: an integer key as an integer, a string
/// key as its text.
pub(crate) fn to_ref<K: ToString>(id: &K, key_type: &str) -> RefKey {
    let text = id.to_string();
    match key_type {
        "bigint" => text.parse().map_or(RefKey::String(text), RefKey::Int),
        _ => RefKey::String(text),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integer_keys_are_canonical() {
        assert_eq!(parse::<i64>(&RefKey::Int(7), "bigint"), Some(7));
        assert_eq!(parse::<i64>(&RefKey::String("7".into()), "bigint"), Some(7));
        for spelling in ["05", "+5", " 5", "-5", "abc", "9223372036854775808"] {
            assert_eq!(
                parse::<i64>(&RefKey::String(spelling.into()), "bigint"),
                None,
                "{spelling}"
            );
        }
        assert_eq!(to_ref(&9_i64, "bigint"), RefKey::Int(9));
        assert_eq!(described("bigint"), "integer");
    }

    #[test]
    fn uuid_keys_are_canonical() {
        let spelled = "0193b6a2-6f1e-7c3a-9d2b-4c5e6f708192";
        let parsed = parse::<laravel::str::Uuid>(&RefKey::String(spelled.into()), "uuid");
        assert_eq!(parsed.map(|id| id.to_string()).as_deref(), Some(spelled));
        assert_eq!(
            parse::<laravel::str::Uuid>(&RefKey::String(spelled.to_uppercase()), "uuid"),
            None
        );
        assert_eq!(parse::<laravel::str::Uuid>(&RefKey::Int(5), "uuid"), None);
        assert_eq!(
            parsed.map(|id| to_ref(&id, "uuid")),
            Some(RefKey::String(spelled.into()))
        );
        assert_eq!(described("uuid"), "UUID");
    }

    #[test]
    fn ulid_keys_are_canonical() {
        use laravel::str::Ulid;

        let spelled = "01hzy3m5q8v2n4k6r9t0w1x2y3";
        let parsed = parse::<Ulid>(&RefKey::String(spelled.into()), "ulid");
        assert_eq!(parsed.map(|id| id.to_string()).as_deref(), Some(spelled));
        // Mixed case too, which `Ulid`'s own parser reads.
        for other in [
            spelled.to_uppercase(),
            "01HZY3m5q8v2n4k6r9t0w1x2y3".to_owned(),
            "01hzy3m5q8v2n4k6r9t0w1x2Y3".to_owned(),
        ] {
            assert_eq!(parse::<Ulid>(&RefKey::String(other), "ulid"), None);
        }
        assert_eq!(parse::<Ulid>(&RefKey::Int(5), "ulid"), None);
        assert_eq!(described("ulid"), "ULID");
    }

    #[test]
    fn the_build_types_parse_their_own_keys() {
        assert!(matches!(host_key_type(), "bigint" | "uuid" | "ulid"));
        assert!(matches!(scope_key_type(), "bigint" | "uuid" | "ulid"));
        assert_eq!(holder(&RefKey::String(" 5".into())), None);
        assert_eq!(scope(&RefKey::String("05".into())), None);
    }
}
