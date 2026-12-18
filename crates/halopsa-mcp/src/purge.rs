//! Short-lived protocol rows nobody will read again: an unfinished Halo sign-in, a consent ticket waiting for a yes, an
//! authorization code. Unauthenticated requests create them, so they are swept as the endpoints that create them are used (at most
//! once a minute per process, a bounded batch each time). Only these three tables, only rows past their own expiry; never the audit
//! log, runs, tokens, families, clients or grants. The sweep runs in the system scope: it spans organizations by design and touches
//! nothing else.
use crate::Local;
use hmcp_platform::scope::{self, Scope};
use sqlx::PgPool;

const BATCH: i64 = 500;

/// The Halo sign-in is stored at the callback, before the person has said yes to the app. A person who never answers (or says no)
/// and has no standing yes and no live session leaves nothing: this drops that stored Halo refresh token. `who` limits it to one
/// person (a no); `None` takes everyone whose consent ticket has expired unanswered.
const DROP_UNCONSENTED: &str = "update hmcp.connection c set state = 'revoked', token_ciphertext = null, token_nonce = null, wrapped_dek = null, kek_name = null, kek_version = null, needs_sign_in_reason = null, next_refresh_at = null, access_expires_at = null, refresh_failures = 0, refresh_lease_id = null, refresh_lease_until = null, updated_at = now()
    where c.state = 'connected' and c.token_ciphertext is not null
      and not exists (select 1 from hmcp.mcp_grant g where g.org_id = c.org_id and g.agent_id = c.agent_id)
      and not exists (select 1 from hmcp.mcp_family f where f.org_id = c.org_id and f.agent_id = c.agent_id and f.revoked_at is null and f.expires_at > now())
      and not exists (select 1 from hmcp.mcp_consent k where k.org_id = c.org_id and k.agent_id = c.agent_id and k.expires_at >= now())
      and (($1::uuid is not null and c.org_id = $1 and c.agent_id = $2)
           or ($1::uuid is null and exists (select 1 from hmcp.mcp_consent x where x.org_id = c.org_id and x.agent_id = c.agent_id and x.expires_at < now())))";

/// After a no: drop the person's stored Halo sign-in if nothing else (a standing yes, a live session, another waiting ticket)
/// keeps it. Run in the org's own scope.
pub async fn drop_if_unconsented(
    db: &PgPool,
    org: uuid::Uuid,
    agent: i64,
) -> Result<u64, sqlx::Error> {
    let mut tx = scope::begin(db, Scope::Org(org)).await?;
    let n = sqlx::query(DROP_UNCONSENTED)
        .bind(Some(org))
        .bind(agent)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    tx.commit().await?;
    Ok(n)
}

pub async fn purge_expired(db: &PgPool, batch: i64) -> Result<u64, sqlx::Error> {
    let mut tx = scope::begin(db, Scope::System).await?;
    let mut n = sqlx::query(DROP_UNCONSENTED)
        .bind(None::<uuid::Uuid>)
        .bind(0_i64)
        .execute(&mut *tx)
        .await?
        .rows_affected();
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
