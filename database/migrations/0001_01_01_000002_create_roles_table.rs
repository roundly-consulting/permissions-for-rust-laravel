//! The roles. `description` is a per-locale JSON map (translatable).

use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("roles", |table| {
            table.id();
            table.string("name").unique();
            table.jsonb("description").nullable();
            table.timestamps();
        })
        .await
}
