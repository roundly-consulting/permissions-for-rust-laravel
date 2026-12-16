//! The permission catalog. `description` is a per-locale JSON map (translatable), `jsonb` on
//! PostgreSQL as in the PHP twin.

use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("permissions", |table| {
            table.id();
            table.string("name").unique();
            table.jsonb("description").nullable();
            table.timestamps();
        })
        .await
}
