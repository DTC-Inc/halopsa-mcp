//! Short-lived protocol rows nobody will read again: an unfinished Halo sign-in, a consent ticket waiting for a yes, an
//! authorization code. Unauthenticated requests create them, so they are swept as the endpoints that create them are used (at most
//! once a minute per process, a bounded batch each time). Only these three tables, only rows past their own expiry; never the audit
//! log, runs, tokens, families, clients or grants. The sweep runs in the system scope: it spans organizations by design and touches
//! nothing else.
use crate::Local;
use hmcp_platform::scope::{self, Scope};
use sqlx::PgPool;

const BATCH: i64 = 500;

pub async fn purge_expired(db: &PgPool, batch: i64) -> Result<u64, sqlx::Error> {
    let mut tx = scope::begin(db, Scope::System).await?;
    let mut n = 0;
    // (table, key column, how long past expiry a row is kept). A used code stays a day so a replay of it is still recognized.
    for (table, key, grace) in [
        ("halo_login", "state_hash", "0 seconds"),
        ("mcp_consent", "ticket_hash", "0 seconds"),
        ("mcp_code", "code_hash", "1 day"),
    ] {
        let sql = format!("delete from hmcp.{table} where {key} in (select {key} from hmcp.{table} where expires_at < now() - interval '{grace}' limit $1)");
        n += sqlx::query(&sql)
            .bind(batch)
            .execute(&mut *tx)
            .await?
            .rows_affected();
    }
    tx.commit().await?;
    Ok(n)
}

pub(crate) async fn purge_if_due(db: &PgPool, local: &Local) {
    if !local.purge_throttle.allow("purge") {
        return;
    }
    if let Err(e) = purge_expired(db, BATCH).await {
        tracing::warn!(error = %e, "purging expired protocol rows failed");
    }
}
