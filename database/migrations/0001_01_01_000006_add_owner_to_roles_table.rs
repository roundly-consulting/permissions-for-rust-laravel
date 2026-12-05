//! 2.1: roles get an optional owner (a tenant, a team), so two owners can each define their own
//! `reviewer`.
//!
//! Name uniqueness moves from `name` to `(owner_key, name)`. `owner_key` is a plain string, `''`
//! for a global role and `"<morph>:<key>"` for an owned one, rather than a unique index over the
//! nullable owner pair: MySQL and PostgreSQL before 15 treat NULLs as distinct. The new unique
//! index is built before the old one is dropped, so uniqueness never lapses.

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("roles", |table| {
            table.string("owner_type").nullable();
            table.big_integer("owner_id").unsigned().nullable();
            table.string("owner_key").default("");
            table.unique(["owner_key", "name"]);
            table.index(["owner_type", "owner_id"]);
            table.index(["name"]);
        })
        .await?;
    tx.schema()
        .alter("roles", |table| {
            table.drop_unique(["name"]);
        })
        .await
}
