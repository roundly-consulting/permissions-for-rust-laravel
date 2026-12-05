//! The 2.0 pivots: a holder's roles (`model_roles`) and direct permissions (`model_permissions`,
//! or `permission_role` for a role).

use laravel::db::{self, Builder, col, values};

use crate::data::{Holder, HolderKind};
use crate::error::Result;
use crate::support::grants::{MODEL_PERMISSIONS, MODEL_ROLES, PERMISSION_ROLE};

/// A holder's links in one pivot.
pub(crate) struct Pivot<'a> {
    holder: &'a Holder,
    key: i64,
    table: &'static str,
    column: &'static str,
}

impl<'a> Pivot<'a> {
    /// The holder's roles.
    pub(crate) const fn roles(holder: &'a Holder, key: i64) -> Self {
        Self {
            holder,
            key,
            table: MODEL_ROLES,
            column: "role_id",
        }
    }

    /// The holder's direct permissions.
    pub(crate) const fn permissions(holder: &'a Holder, key: i64) -> Self {
        let table = match holder.kind {
            HolderKind::Role => PERMISSION_ROLE,
            HolderKind::Roles | HolderKind::Permissions => MODEL_PERMISSIONS,
        };
        Self {
            holder,
            key,
            table,
            column: "permission_id",
        }
    }

    fn query(&self) -> Builder {
        match self.holder.kind {
            HolderKind::Role => db::table(self.table).filter(col("role_id").eq(self.key)),
            HolderKind::Roles | HolderKind::Permissions => db::table(self.table)
                .filter(col("model_type").eq(self.holder.model.kind.clone()))
                .filter(col("model_id").eq(self.key)),
        }
    }

    /// Adds the links that don't exist yet.
    pub(crate) async fn attach(&self, ids: &[i64]) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let rows: Vec<_> = ids
            .iter()
            .map(|id| match self.holder.kind {
                HolderKind::Role => values! { role_id: self.key }.set(self.column, *id),
                HolderKind::Roles | HolderKind::Permissions => values! {
                    model_type: self.holder.model.kind.clone(),
                    model_id: self.key,
                }
                .set(self.column, *id),
            })
            .collect();
        db::table(self.table).insert_or_ignore(rows).await?;
        Ok(())
    }

    /// Removes these links.
    pub(crate) async fn detach(&self, ids: &[i64]) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        self.query()
            .filter(col(self.column).is_in(ids.to_vec()))
            .delete()
            .await?;
        Ok(())
    }

    /// Removes every link.
    pub(crate) async fn detach_all(&self) -> Result<()> {
        self.query().delete().await?;
        Ok(())
    }

    /// Makes `ids` the complete set.
    pub(crate) async fn sync(&self, ids: &[i64]) -> Result<()> {
        if ids.is_empty() {
            return self.detach_all().await;
        }
        self.query()
            .filter(col(self.column).is_not_in(ids.to_vec()))
            .delete()
            .await?;
        self.attach(ids).await
    }
}
