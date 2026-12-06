//! 2.1: permissions granted inside a scope and/or between two moments. Read only while
//! `PERMISSIONS_ASSIGNMENTS` is on.
//!
//! - `scope_type` / `scope_id` null = unscoped.
//! - `valid_from` (inclusive) / `valid_until` (exclusive) are UTC wall times (`dateTime`).
//! - `fingerprint` is the sha256 of the whole identity tuple (holder, permission, scope, window), so
//!   every write is an idempotent upsert on one non-null unique column.

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("permission_assignments", |table| {
            table.id();
            table.foreign_id("permission_id").references("permissions").cascade_on_delete();
            table.string("model_type");
            // `PERMISSIONS_KEY_TYPE`: the `uuid-keys` / `ulid-keys` feature picks the holder column.
            #[cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]
            table.big_integer("model_id").unsigned();
            #[cfg(feature = "uuid-keys")]
            table.uuid("model_id");
            #[cfg(feature = "ulid-keys")]
            table.ulid("model_id");
            table.string("scope_type").nullable();
            // `PERMISSIONS_SCOPE_KEY_TYPE`: the `uuid-scope-keys` / `ulid-scope-keys` feature picks it.
            #[cfg(not(any(feature = "uuid-scope-keys", feature = "ulid-scope-keys")))]
            table.big_integer("scope_id").unsigned().nullable();
            #[cfg(feature = "uuid-scope-keys")]
            table.uuid("scope_id").nullable();
            #[cfg(feature = "ulid-scope-keys")]
            table.ulid("scope_id").nullable();
            table.date_time("valid_from").nullable();
            table.date_time("valid_until").nullable();
            table.char("fingerprint").length(64).unique();
            table.timestamps();
            // Explicit names: the derived holder + scope one is past MySQL's 64 characters.
            table
                .index(["model_id", "model_type", "scope_type", "scope_id"])
                .name("permission_assignments_holder_scope_index");
            table.index(["scope_type", "scope_id"]).name("permission_assignments_scope_index");
            table.index(["valid_until"]);
            table.index(["permission_id"]);
        })
        .await
}
