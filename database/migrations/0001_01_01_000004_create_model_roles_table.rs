//! The roles a host model holds (the 2.0 grants). The holder is a morph pair with no foreign key,
//! so a deleted holder's rows stay until `forget_all_authorization` or `prune_orphans`.

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("model_roles", |table| {
            table.foreign_id("role_id").references("roles").cascade_on_delete();
            table.string("model_type");
            // The PHP `ownerKey('model_id', bigint, index: false)`: the composite index below is
            // the one the morph lookups use.
            // `PERMISSIONS_KEY_TYPE`: the `uuid-keys` / `ulid-keys` feature picks the holder column.
            #[cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]
            table.big_integer("model_id").unsigned();
            #[cfg(feature = "uuid-keys")]
            table.uuid("model_id");
            #[cfg(feature = "ulid-keys")]
            table.ulid("model_id");
            table.index(["model_id", "model_type"]);
            table.primary(["role_id", "model_id", "model_type"]);
        })
        .await
}
