//! Settings, the boot check, and the API outside an application (no panics).

// Integer-keyed fixtures and PHP vectors: string-key builds run `string_keys.rs`.
#![cfg(not(any(
    feature = "uuid-keys",
    feature = "ulid-keys",
    feature = "uuid-scope-keys",
    feature = "ulid-scope-keys"
)))]

mod common;

use package_toolkit_for_rust_laravel::reference::ModelRef;
use permissions_for_rust_laravel::{Flag, Holder, PermissionsConfig, gate, grants, permissions};
use translatable_for_rust_laravel::FallbackMode;

#[laravel::test]
async fn the_test_application_boots_with_the_defaults() {
    let app = common::create();
    app.boot().await.unwrap_or_else(|error| panic!("{error}"));
    let config = app.config().section::<PermissionsConfig>().clone();
    assert!(config.run_migrations);
    assert_eq!(config.key_type(), "bigint");
    assert_eq!(config.scope_key_type(), "bigint");
    assert!(config.register_gate_check.0);
    assert!(!config.assignments_enabled());
    assert!(config.global_applies_in_scope());
    assert_eq!(config.description_fallback, FallbackMode::Fallback);
    assert_eq!(config.cache_store_name(), None);
    assert_eq!(config.cache_key(), "permissions.cache");
    assert_eq!(config.cache_ttl, 300);
}

#[test]
fn blank_and_spelled_settings_read_as_php_does() {
    let app = common::configure_with(&[
        ("PERMISSIONS_KEY_TYPE", " "),
        ("PERMISSIONS_SCOPE_KEY_TYPE", ""),
        ("PERMISSIONS_CACHE_KEY", " "),
        ("PERMISSIONS_CACHE_STORE", "array"),
        ("PERMISSIONS_ASSIGNMENTS", "On"),
        ("PERMISSIONS_GLOBAL_APPLIES_IN_SCOPE", "no"),
        ("PERMISSIONS_REGISTER_GATE_CHECK", "0"),
    ])
    .create();
    let config = app.config().section::<PermissionsConfig>().clone();
    assert_eq!(config.key_type(), "bigint");
    assert_eq!(config.scope_key_type(), "bigint");
    assert_eq!(config.cache_key(), "permissions.cache");
    assert_eq!(config.cache_store_name(), Some("array"));
    assert!(config.assignments_enabled());
    assert!(!config.global_applies_in_scope());
    assert!(!config.register_gate_check.0);
}

#[test]
fn flags_take_the_php_spellings_and_refuse_anything_else() {
    for yes in ["true", "1", "yes", "on", " TRUE "] {
        assert_eq!(yes.parse::<Flag>(), Ok(Flag(true)), "{yes}");
    }
    for no in ["false", "0", "no", "off"] {
        assert_eq!(no.parse::<Flag>(), Ok(Flag(false)), "{no}");
    }
    assert!("maybe".parse::<Flag>().is_err());
    assert_eq!(Flag(true).to_string(), "true");
    assert_eq!(Flag::from("off"), Flag(false));
}

#[test]
#[should_panic(expected = "the default `maybe` is invalid")]
fn an_invalid_flag_default_is_a_package_bug() {
    let _ = Flag::from("maybe");
}

#[laravel::test]
async fn an_unsupported_setting_stops_the_boot() {
    for (key, value, named) in [
        ("PERMISSIONS_KEY_TYPE", "uuid", "permissions.key_type"),
        (
            "PERMISSIONS_SCOPE_KEY_TYPE",
            "ulid",
            "permissions.assignments.scope_key_type",
        ),
        ("PERMISSIONS_CACHE_TTL", "0", "permissions.cache.ttl"),
    ] {
        let error = common::configure_with(&[(key, value)])
            .create()
            .boot()
            .await
            .err()
            .map_or_default(|error| error.to_string());
        assert!(error.contains(named), "{key}={value}: {error}");
    }
}

#[tokio::test]
async fn the_api_answers_outside_an_application_without_panicking() {
    let config = PermissionsConfig::current();
    assert_eq!(config.cache_ttl, 300);
    assert!(permissions().await.is_err());
    let holder = Holder::roles(ModelRef::new("user", 1_i64));
    assert!(grants(holder.clone()).has_role(["editor"]).await.is_err());
    assert!(grants(holder.clone()).assign_role(["editor"]).await.is_err());
    assert_eq!(
        gate::check_holder(holder.clone(), "posts.edit", None)
            .await
            .ok()
            .flatten(),
        None
    );
    gate::remember_holder(holder)
        .await
        .expect("a no-op outside an application");
}
