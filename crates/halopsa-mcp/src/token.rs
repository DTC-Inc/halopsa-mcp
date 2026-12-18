//! The tokens the server issues to MCP clients. Opaque random values, stored only as SHA-256 hashes, every row carrying its
//! organization and Halo agent id, every query run under that organization's scope.
//!
//! What bounds access: a token family (everything one authorize leads to) has an absolute life, `Options::family_ttl` (7 days), that
//! a refresh never extends. Every `/mcp` call and every refresh also needs the person's Halo connection to be `connected`; when Halo
//! refuses the person's refresh, the connection becomes `needs_sign_in` AND every family of theirs is revoked (`revoke_person`), so
//! no MCP token keeps working and nothing falls back to anything else. A token is only honored at the path of its own organization.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use hmcp_platform::scope::{self, Scope};
use rand::RngCore;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

pub const ACCESS_PREFIX: &str = "mcpat_";
pub const REFRESH_PREFIX: &str = "mcprt_";
pub const CODE_PREFIX: &str = "mcpc_";
pub const TICKET_PREFIX: &str = "mcpt_";

pub fn random_token() -> String {
    let mut b = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut b);
    B64.encode(b)
}
pub fn new_secret(prefix: &str) -> String {
    format!("{prefix}{}", random_token())
}
pub fn sha256(b: &[u8]) -> Vec<u8> {
    Sha256::digest(b).to_vec()
}
pub fn hash(s: &str) -> Vec<u8> {
    sha256(s.as_bytes())
}

/// The person a token or code is for: an organization's Halo agent. The name is for display only.
#[derive(Clone, Debug)]
pub struct Who {
    pub org: Uuid,
    pub agent: i64,
    pub name: String,
}

/// Who is calling `/mcp`.
#[derive(Clone, Debug)]
pub struct Caller {
    pub org: Uuid,
    pub agent: i64,
    pub name: String,
    pub client_id: String,
}

pub struct Issued {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in: u64,
}

#[derive(Debug)]
pub enum IssueError {
    /// The family was revoked or has ended: nothing more is issued in it.
    Gone,
    Db(sqlx::Error),
}

impl From<sqlx::Error> for IssueError {
    fn from(e: sqlx::Error) -> IssueError {
        IssueError::Db(e)
    }
}

pub async fn insert_family(
    tx: &mut sqlx::Transaction<'static, sqlx::Postgres>,
    id: Uuid,
    who: &Who,
    client_id: &str,
    lifetime: std::time::Duration,
) -> Result<(), sqlx::Error> {
    sqlx::query("insert into hmcp.mcp_family (family_id, org_id, agent_id, client_id, expires_at) values ($1, $2, $3, $4, now() + make_interval(secs => $5))")
        .bind(id).bind(who.org).bind(who.agent).bind(client_id).bind(lifetime.as_secs() as f64).execute(&mut **tx).await?;
    Ok(())
}

/// Inserts an access and a refresh token in `family` and returns the plaintext once. Refused (`Gone`) when the family was revoked or
/// has ended: the check and the insert are one transaction holding a share lock on the family row, so a concurrent revoke either
/// runs first (nothing is issued) or waits and then revokes what this issued.
pub async fn issue_pair(
    db: &PgPool,
    who: &Who,
    client_id: &str,
    family: Uuid,
    access_ttl: std::time::Duration,
    refresh_ttl: std::time::Duration,
) -> Result<Issued, IssueError> {
    let (access, refresh) = (new_secret(ACCESS_PREFIX), new_secret(REFRESH_PREFIX));
    let mut tx = scope::begin(db, Scope::Org(who.org)).await?;
    let live: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
        "select expires_at from hmcp.mcp_family where org_id = $1 and family_id = $2 and client_id = $3 and agent_id = $4 and revoked_at is null and expires_at > now() for share")
        .bind(who.org).bind(family).bind(client_id).bind(who.agent).fetch_optional(&mut *tx).await?;
    let Some(family_end) = live else {
        return Err(IssueError::Gone);
    };
    for (kind, secret, ttl) in [
        ("access", &access, access_ttl),
        ("refresh", &refresh, refresh_ttl),
    ] {
        sqlx::query("insert into hmcp.mcp_token (family_id, org_id, agent_id, client_id, kind, token_hash, expires_at) values ($1, $2, $3, $4, $5, $6, least(now() + make_interval(secs => $7), $8))")
            .bind(family).bind(who.org).bind(who.agent).bind(client_id).bind(kind).bind(hash(secret)).bind(ttl.as_secs() as f64).bind(family_end).execute(&mut *tx).await?;
    }
    sqlx::query("delete from hmcp.mcp_token where expires_at < now() - interval '1 day'")
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    let remaining = (family_end - chrono::Utc::now()).num_seconds().max(0) as u64;
    Ok(Issued {
        access_token: access,
        refresh_token: refresh,
        expires_in: access_ttl.as_secs().min(remaining),
    })
}

/// Revokes a family and everything issued in it. Returns how many token rows it changed.
pub async fn revoke_family(db: &PgPool, org: Uuid, family: Uuid) -> Result<u64, sqlx::Error> {
    let mut tx = scope::begin(db, Scope::Org(org)).await?;
    // Always touches the row, so the lock is taken even when it was revoked before: an issue in flight finishes first.
    sqlx::query("update hmcp.mcp_family set revoked_at = coalesce(revoked_at, now()) where org_id = $1 and family_id = $2").bind(org).bind(family).execute(&mut *tx).await?;
    let n = sqlx::query("update hmcp.mcp_token set revoked_at = now() where org_id = $1 and family_id = $2 and revoked_at is null").bind(org).bind(family).execute(&mut *tx).await?.rows_affected();
    tx.commit().await?;
    Ok(n)
}

/// Revokes every family and token one person holds, with every client. What runs when Halo refuses their sign-in, and what an
/// operator does to cut someone off. `drop_grants` also forgets their standing yes to each client.
pub async fn revoke_person(
    db: &PgPool,
    org: Uuid,
    agent: i64,
    drop_grants: bool,
) -> Result<u64, sqlx::Error> {
    let mut tx = scope::begin(db, Scope::Org(org)).await?;
    sqlx::query("update hmcp.mcp_family set revoked_at = coalesce(revoked_at, now()) where org_id = $1 and agent_id = $2").bind(org).bind(agent).execute(&mut *tx).await?;
    let n = sqlx::query("update hmcp.mcp_token set revoked_at = now() where org_id = $1 and agent_id = $2 and revoked_at is null").bind(org).bind(agent).execute(&mut *tx).await?.rows_affected();
    if drop_grants {
        sqlx::query("delete from hmcp.mcp_grant where org_id = $1 and agent_id = $2")
            .bind(org)
            .bind(agent)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(n)
}

/// The caller behind an access token, for this organization only. A token of another organization isn't visible under this
/// organization's scope, so it is `None` here exactly as a made-up one is.
pub async fn authenticate(
    db: &PgPool,
    org: Uuid,
    bearer: &str,
) -> Result<Option<Caller>, sqlx::Error> {
    if !bearer.starts_with(ACCESS_PREFIX) {
        return Ok(None);
    }
    let mut tx = scope::begin(db, Scope::Org(org)).await?;
    let row: Option<(i64, String, String)> = sqlx::query_as(
        "select t.agent_id, p.name, t.client_id from hmcp.mcp_token t
         join hmcp.mcp_family f on f.org_id = t.org_id and f.family_id = t.family_id and f.revoked_at is null and f.expires_at > now()
         join hmcp.person p on p.org_id = t.org_id and p.halo_agent_id = t.agent_id
         where t.org_id = $1 and t.token_hash = $2 and t.kind = 'access' and t.revoked_at is null and t.expires_at > now()")
        .bind(org).bind(hash(bearer)).fetch_optional(&mut *tx).await?;
    tx.commit().await?;
    Ok(row.map(|(agent, name, client_id)| Caller {
        org,
        agent,
        name,
        client_id,
    }))
}
