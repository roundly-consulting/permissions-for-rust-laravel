use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("users", |table| {
            #[cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]
            table.id();
            #[cfg(feature = "uuid-keys")]
            table.uuid("id").primary();
            #[cfg(feature = "ulid-keys")]
            table.ulid("id").primary();
            table.string("name").default("");
            table.string("password").default("");
            table.string("remember_token").nullable();
            table.timestamps();
        })
        .await?;
    for table in ["tenants", "teams"] {
        tx.schema()
            .create(table, |table| {
                #[cfg(not(any(feature = "uuid-scope-keys", feature = "ulid-scope-keys")))]
                table.id();
                #[cfg(feature = "uuid-scope-keys")]
                table.uuid("id").primary();
                #[cfg(feature = "ulid-scope-keys")]
                table.ulid("id").primary();
                table.string("name").default("");
                table.timestamps();
            })
            .await?;
    }
    tx.schema()
        .create("projects", |table| {
            #[cfg(not(any(feature = "uuid-scope-keys", feature = "ulid-scope-keys")))]
            table.id();
            #[cfg(feature = "uuid-scope-keys")]
            table.uuid("id").primary();
            #[cfg(feature = "ulid-scope-keys")]
            table.ulid("id").primary();
            table.string("name").default("");
            #[cfg(not(any(feature = "uuid-scope-keys", feature = "ulid-scope-keys")))]
            table.big_integer("tenant_id").nullable();
            #[cfg(feature = "uuid-scope-keys")]
            table.uuid("tenant_id").nullable();
            #[cfg(feature = "ulid-scope-keys")]
            table.ulid("tenant_id").nullable();
            table.timestamps();
        })
        .await
}

