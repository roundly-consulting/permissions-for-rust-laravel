//! Which permissions a role carries.

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("permission_role", |table| {
            table.foreign_id("permission_id").references("permissions").cascade_on_delete();
            table.foreign_id("role_id").references("roles").cascade_on_delete();
            table.primary(["permission_id", "role_id"]);
        })
        .await
}
