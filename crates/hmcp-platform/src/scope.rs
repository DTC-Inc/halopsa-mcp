//! The organization scope of a database transaction. Every query that touches an organization's rows runs in a transaction that
//! was begun here, so the row-level-security policies (migrations/0001) see which org it is for. A transaction begun any other
//! way sees no organization's rows at all.
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// One organization: its rows, and no other's.
    Org(Uuid),
    /// Every organization's rows. Only the refresher, the purge and the operator's `org` commands use it; nothing a request
    /// reaches does.
    System,
}

/// Begins a transaction scoped to `scope`. Both settings are transaction-local (`set_config(..., true)`), so a pooled
/// connection carries nothing over to its next user.
pub async fn begin(
    db: &PgPool,
    scope: Scope,
) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
    let mut tx = db.begin().await?;
    set(&mut tx, scope).await?;
    Ok(tx)
}

/// Sets the scope of an already-open transaction (a test uses this to try a second org in the same connection).
pub async fn set(tx: &mut Transaction<'static, Postgres>, scope: Scope) -> Result<(), sqlx::Error> {
    let (org, sys) = match scope {
        Scope::Org(id) => (id.to_string(), ""),
        Scope::System => (String::new(), "system"),
    };
    sqlx::query("select set_config('app.org', $1, true), set_config('app.scope', $2, true)")
        .bind(org)
        .bind(sys)
        .execute(&mut **tx)
        .await?;
    Ok(())
}
