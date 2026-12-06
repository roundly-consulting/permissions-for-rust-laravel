//! The direct permissions a host model holds (the 2.0 grants).

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("model_permissions", |table| {
            table.foreign_id("permission_id").references("permissions").cascade_on_delete();
            table.string("model_type");
            // `PERMISSIONS_KEY_TYPE`: the `uuid-keys` / `ulid-keys` feature picks the holder column.
            #[cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]
            table.big_integer("model_id").unsigned();
            #[cfg(feature = "uuid-keys")]
            table.uuid("model_id");
            #[cfg(feature = "ulid-keys")]
            table.ulid("model_id");
            table.index(["model_id", "model_type"]);
            table.primary(["permission_id", "model_id", "model_type"]);
        })
        .await
}
