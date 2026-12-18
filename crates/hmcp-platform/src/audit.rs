//! The append-only audit log. Every sign-in, connection change, token issue, run and credential action is one row, in the chain of
//! the organization it happened in (rows with no organization are the system's own chain). The database makes it append-only and
//! hash-chains it (migrations/0001); this module only ever inserts.
use crate::scope::{self, Scope};
use serde::Serialize;
use serde_json::Value;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActorKind {
    Person,
    App,
    Schedule,
    Job,
    System,
}

impl ActorKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ActorKind::Person => "person",
            ActorKind::App => "app",
            ActorKind::Schedule => "schedule",
            ActorKind::Job => "job",
            ActorKind::System => "system",
        }
    }
}

pub struct Event<'a> {
    /// The organization whose chain this row joins; `None` is the system's chain.
    pub org: Option<Uuid>,
    pub actor: &'a str,
    pub actor_kind: ActorKind,
    pub action: &'a str,
    pub target: Option<&'a str>,
    pub detail: Value,
    pub request_id: Option<&'a str>,
}

/// Writes one row inside a transaction already scoped to the event's organization (or the system). A failure to audit fails the
/// caller: an action that can't be recorded doesn't happen.
pub async fn record_in(
    tx: &mut Transaction<'static, Postgres>,
    e: Event<'_>,
) -> Result<(), sqlx::Error> {
    sqlx::query("insert into hmcp.audit_event (org_id, actor, actor_kind, action, target, detail, request_id, hash) values ($1, $2, $3, $4, $5, $6, $7, ''::bytea)")
        .bind(e.org).bind(e.actor).bind(e.actor_kind.as_str()).bind(e.action).bind(e.target).bind(&e.detail).bind(e.request_id)
        .execute(&mut **tx).await?;
    Ok(())
}

/// Writes one row in a transaction of its own, scoped to the event's organization (the system scope for a row with none).
pub async fn record(db: &PgPool, e: Event<'_>) -> Result<(), sqlx::Error> {
    let mut tx = scope::begin(db, e.org.map(Scope::Org).unwrap_or(Scope::System)).await?;
    record_in(&mut tx, e).await?;
    tx.commit().await
}

#[derive(Serialize, sqlx::FromRow)]
pub struct AuditRow {
    pub id: i64,
    pub at: chrono::DateTime<chrono::Utc>,
    pub actor: String,
    pub actor_kind: String,
    pub action: String,
    pub target: Option<String>,
    pub detail: Value,
    pub request_id: Option<String>,
    #[serde(serialize_with = "hex_bytes")]
    pub hash: Vec<u8>,
}

fn hex_bytes<S: serde::Serializer>(b: &Vec<u8>, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&hex::encode(b))
}

/// One organization's newest rows, newest first. Scoped to that org: it can't return another's.
pub async fn list(
    db: &PgPool,
    org: Uuid,
    limit: i64,
    before: Option<i64>,
) -> Result<Vec<AuditRow>, sqlx::Error> {
    let mut tx = scope::begin(db, Scope::Org(org)).await?;
    let rows = sqlx::query_as("select id, at, actor, actor_kind, action, target, detail, request_id, hash from hmcp.audit_event where org_id = $3 and ($1::bigint is null or id < $1) order by id desc limit $2")
        .bind(before).bind(limit.clamp(1, 500)).bind(org).fetch_all(&mut *tx).await?;
    tx.commit().await?;
    Ok(rows)
}

/// The first row of one organization's chain (or the system's, for `None`) that is broken, or None when the whole chain holds.
pub async fn verify(db: &PgPool, org: Option<Uuid>) -> Result<Option<i64>, sqlx::Error> {
    let mut tx = scope::begin(db, org.map(Scope::Org).unwrap_or(Scope::System)).await?;
    let r = sqlx::query_scalar("select hmcp.audit_verify($1)")
        .bind(org)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(r)
}
