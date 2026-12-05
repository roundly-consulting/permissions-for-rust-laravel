//! The roles. `description` is a per-locale JSON map (translatable).

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("roles", |table| {
            table.id();
            table.string("name").unique();
            table.jsonb("description").nullable();
            table.timestamps();
        })
        .await
}
