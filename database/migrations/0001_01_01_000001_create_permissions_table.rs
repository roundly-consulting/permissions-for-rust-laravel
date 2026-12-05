//! The permission catalog. `description` is a per-locale JSON map (translatable), `jsonb` on
//! PostgreSQL as in the PHP twin.

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("permissions", |table| {
            table.id();
            table.string("name").unique();
            table.jsonb("description").nullable();
            table.timestamps();
        })
        .await
}
