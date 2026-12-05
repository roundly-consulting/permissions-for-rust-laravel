use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("users", |table| {
            table.id();
            table.string("name").default("");
            table.string("password").default("");
            table.string("remember_token").nullable();
            table.timestamps();
        })
        .await?;
    for table in ["tenants", "teams"] {
        tx.schema()
            .create(table, |table| {
                table.id();
                table.string("name").default("");
                table.timestamps();
            })
            .await?;
    }
    tx.schema()
        .create("projects", |table| {
            table.id();
            table.string("name").default("");
            table.big_integer("tenant_id").nullable();
            table.timestamps();
        })
        .await
}
