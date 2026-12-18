//! Per-person Halo connections: the envelope-encrypted token store, token leases, the refresher. Moved from dtc-mcp's store crate
//! (commit eba832c), with the person keyed by (organization, Halo agent id) instead of an email, and Entra, connectors and the
//! on-behalf-of exchange left behind. docs/protocol.md, "Connections and the lease".
//!
//! What this crate guarantees, in the order a reviewer should check it:
//! - a refresh token is at rest only as AES-256-GCM ciphertext under a per-write data key, wrapped by the key provider, bound to its
//!   row by the additional data `org|agent|vendor` (`seal`);
//! - an access token lives only in this process's memory (`Store::cache`), zeroized on drop, never in the database, and is used for
//!   at most `MAX_ACCESS_LEASE` (15 minutes) before the refresh token is spent again, which re-reads the agent from Halo;
//! - a refresh runs under one lock per (org, agent, vendor) in this process and a lease on the row in the database (no transaction
//!   or pooled connection is held across the vendor call), and the rotated refresh token replaces the old one in a short
//!   write guarded by that lease, retried until stored (`rotate`);
//! - a vendor's refusal ends in `needs_sign_in` with a plain reason, never falls back to anything, and is never retried (`rotate`,
//!   `refresher`);
//! - every query runs in a transaction scoped to one organization (`hmcp_platform::scope`), so row-level security applies;
//! - every in-memory cache and lock is keyed by the organization too;
//! - nothing here logs, audits or returns a token, a code, a vendor's body or a URL's query.
#![allow(clippy::double_must_use)] // async_trait trips this lint on current clippy; the returned future is the only must_use
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hmcp_oauth::{Provider, TokenAuth};
use hmcp_platform::audit::{self, ActorKind, Event};
use hmcp_platform::keys::{Keys, Wrapped};
use hmcp_platform::scope::{self, Scope};
use serde_json::json;
use sqlx::{PgConnection, PgPool, Postgres, Row, Transaction};
use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use uuid::Uuid;
use zeroize::Zeroizing;

mod lease;
pub mod refresher;
mod rotate;
mod seal;

pub use lease::Leaser;

/// The vendor slug of the one connection kind there is: a person's sign-in at their organization's Halo.
pub const HALO: &str = "halo";

/// How long a Halo access token is used before the refresh token is spent again. That refresh re-reads the agent, so this bounds how
/// long a disabled agent keeps working on a token we already hold (Sedge's paper read, 2026-12-18).
pub const MAX_ACCESS_LEASE: i64 = 15 * 60;

/// Who a connection belongs to: a Halo agent of one organization. The pair is the key everywhere (rows, locks, caches, the seal's
/// additional data). An email is never a key: any Halo admin can create an agent with someone else's address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Subject {
    pub org: Uuid,
    pub agent: i64,
}

impl Subject {
    pub fn new(org: Uuid, agent: i64) -> Subject {
        Subject { org, agent }
    }
}

/// Cache kinds: a vendor's own access token.
pub(crate) const KIND_ACCESS: &str = "access";

/// The lowest and highest wait between renewals. Halo says nothing we rely on about its refresh token's life, so each connection is
/// renewed daily (which also re-reads the agent), and the 15-minute limit on an access token is what bounds a live session.
const MIN_RENEW: i64 = 5 * 60;
const MAX_RENEW: i64 = 24 * 60 * 60;

/// When the refresher should next look at a connection that was just renewed.
pub fn next_refresh_delay(_vendor: &str, expires_in: Option<i64>) -> Duration {
    let _ = expires_in;
    Duration::seconds(MAX_RENEW.max(MIN_RENEW))
}

/// A lifetime a vendor gave, as a chrono duration: never negative and never beyond `hmcp_oauth::MAX_LIFETIME_SECS`, so a hostile or
/// broken number can't panic `Duration::seconds` or push a date out of range.
pub(crate) fn life_secs(s: i64) -> Duration {
    Duration::seconds(s.clamp(0, hmcp_oauth::MAX_LIFETIME_SECS))
}

/// A short text for a reason or an error that lands in the database or an audit row.
fn clip(s: &str) -> String {
    s.chars().take(300).collect()
}

/// What Halo's own "who am I" says about the agent that just signed in or refreshed. The store knows nothing of Halo's API: the
/// server supplies the check, and the store calls it after every refresh and refuses the connection when it says no.
#[async_trait]
pub trait AgentCheck: Send + Sync {
    /// `access_token` is the fresh token. Refused: the agent is disabled or inactive, or the token isn't `expected_agent`'s.
    async fn check(
        &self,
        org: Uuid,
        expected_agent: i64,
        access_token: &str,
    ) -> Result<(), CheckError>;
}

#[derive(Debug)]
pub enum CheckError {
    Refused(String),
    Transient(String),
}

/// One organization's Halo instance, as the operator registered it.
#[derive(Clone, Debug)]
pub struct OrgRef {
    pub id: Uuid,
    pub state: String,
    pub halo_base_url: String,
    pub halo_tenant: String,
}

#[derive(Clone, Debug)]
pub struct OrgRow {
    pub id: Uuid,
    pub slug: String,
    pub name: String,
    pub halo_base_url: String,
    pub halo_tenant: String,
    pub halo_client_id: String,
    pub halo_secret_ref: String,
    pub halo_scope: String,
    pub state: String,
}

pub struct Store {
    pub(crate) db: PgPool,
    pub(crate) keys: Arc<dyn Keys>,
    locks: Mutex<HashMap<(Subject, String), FlightLock>>,
    cache: Mutex<HashMap<CacheKey, Cached>>,
    pub(crate) check: Option<Arc<dyn AgentCheck>>,
    /// How long a vendor has to answer a refresh before it is given up on (`rotate`).
    pub(crate) refresh_timeout: std::time::Duration,
    /// The pause before the first retry of a seal or a write after a vendor has rotated a token; it doubles each time.
    pub(crate) retry_base: std::time::Duration,
    /// The most time sealing and writing a rotated token may take, all attempts together (`rotate`); the row's lease covers it.
    pub(crate) write_budget: std::time::Duration,
}

type CacheKey = (Subject, String, String);
type FlightLock = Arc<tokio::sync::Mutex<()>>;

struct Cached {
    token: Zeroizing<String>,
    expires_at: DateTime<Utc>,
}

impl fmt::Debug for Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Store").finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct ConnectionRow {
    pub vendor: String,
    pub state: String,
    pub needs_sign_in_reason: Option<String>,
    pub connected_at: DateTime<Utc>,
    pub last_refreshed_at: Option<DateTime<Utc>>,
    pub access_expires_at: Option<DateTime<Utc>>,
    pub refresh_expires_at: Option<DateTime<Utc>>,
}

impl Store {
    pub fn new(db: PgPool, keys: Arc<dyn Keys>) -> Store {
        Store {
            db,
            keys,
            locks: Mutex::new(HashMap::new()),
            cache: Mutex::new(HashMap::new()),
            check: None,
            refresh_timeout: rotate::DEFAULT_REFRESH_TIMEOUT,
            retry_base: rotate::DEFAULT_RETRY_BASE,
            write_budget: rotate::DEFAULT_WRITE_BUDGET,
        }
    }

    /// The check run after every refresh (the agent read). Without one a refresh trusts Halo's answer alone; the server always sets it.
    pub fn with_agent_check(mut self, c: Arc<dyn AgentCheck>) -> Store {
        self.check = Some(c);
        self
    }
    pub fn with_refresh_timeout(mut self, t: std::time::Duration) -> Store {
        self.refresh_timeout = t;
        self
    }
    pub fn with_retry_base(mut self, t: std::time::Duration) -> Store {
        self.retry_base = t;
        self
    }
    pub fn with_write_budget(mut self, t: std::time::Duration) -> Store {
        self.write_budget = t;
        self
    }

    pub(crate) async fn tx(
        &self,
        org: Uuid,
    ) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
        scope::begin(&self.db, Scope::Org(org)).await
    }

    // ---- The organization's Halo, as an OAuth provider ------------------------------------------------------------------

    /// The organization's row, by id.
    pub async fn org(&self, id: Uuid) -> anyhow::Result<Option<OrgRow>> {
        load_org(&self.db, id).await
    }

    /// Remembers the Halo access token the sign-in just got, so the first call doesn't refresh. Held at most `MAX_ACCESS_LEASE`.
    pub fn cache_access(
        &self,
        s: &Subject,
        vendor: &str,
        token: Zeroizing<String>,
        expires_at: DateTime<Utc>,
    ) {
        self.cache_put(s, vendor, KIND_ACCESS, token, expires_at);
    }

    /// What a route may know of an organization before it is scoped to it, from the slug in the URL a person added: `None` for a slug
    /// nobody registered. One exact-match function (`hmcp.org_resolve`); it can't list organizations and returns no secret's name.
    /// A route then treats a paused org like an unknown one, and reads the full row with `org(id)` under that org's scope.
    pub async fn org_by_slug(&self, slug: &str) -> anyhow::Result<Option<OrgRef>> {
        let r =
            sqlx::query("select id, state, halo_base_url, halo_tenant from hmcp.org_resolve($1)")
                .bind(slug)
                .fetch_optional(&self.db)
                .await?;
        Ok(r.map(|r| OrgRef {
            id: r.get("id"),
            state: r.get("state"),
            halo_base_url: r.get("halo_base_url"),
            halo_tenant: r.get("halo_tenant"),
        }))
    }

    /// The OAuth provider of one organization's Halo: its authorize and token URLs on its own instance, its client id, and the client
    /// secret read from the key provider by name. An organization that isn't `active` has none.
    pub async fn provider(&self, org: Uuid) -> anyhow::Result<Provider> {
        let o = self
            .org(org)
            .await?
            .ok_or_else(|| anyhow::anyhow!("no such organization"))?;
        if o.state != "active" {
            anyhow::bail!("the organization is paused");
        }
        provider_for(&o, &*self.keys).await
    }

    // ---- In-process single flight and the access-token cache -----------------------------------------------------------

    /// One lock per (org, agent, vendor): whoever holds it is the only refresher in this process. Another replica is held off by the
    /// row lease in `rotate`.
    pub(crate) fn lock_for(&self, s: &Subject, vendor: &str) -> FlightLock {
        self.locks
            .lock()
            .unwrap()
            .entry((*s, vendor.to_string()))
            .or_default()
            .clone()
    }

    /// A cached access token that is still good for at least `margin`.
    pub(crate) fn cache_get(
        &self,
        s: &Subject,
        vendor: &str,
        kind: &str,
        margin: Duration,
    ) -> Option<(Zeroizing<String>, DateTime<Utc>)> {
        let g = self.cache.lock().unwrap();
        let c = g.get(&(*s, vendor.to_string(), kind.to_string()))?;
        (c.expires_at - margin > Utc::now()).then(|| (c.token.clone(), c.expires_at))
    }

    pub(crate) fn cache_put(
        &self,
        s: &Subject,
        vendor: &str,
        kind: &str,
        token: Zeroizing<String>,
        expires_at: DateTime<Utc>,
    ) {
        let mut g = self.cache.lock().unwrap();
        if g.len() > 2000 {
            let now = Utc::now();
            g.retain(|_, c| c.expires_at > now);
        }
        // Never held longer than the limit, whatever Halo says the token lives.
        let cap = Utc::now() + Duration::seconds(MAX_ACCESS_LEASE);
        g.insert(
            (*s, vendor.to_string(), kind.to_string()),
            Cached {
                token,
                expires_at: expires_at.min(cap),
            },
        );
    }

    /// Forgets every cached token for (subject, vendor): their memory is zeroized as they drop.
    pub(crate) fn cache_drop(&self, s: &Subject, vendor: &str) {
        self.cache
            .lock()
            .unwrap()
            .retain(|(sub, v, _), _| !(sub == s && v == vendor));
    }

    /// Forgets every cached token of one organization (it was paused, or its Halo settings changed).
    pub fn cache_drop_org(&self, org: Uuid) {
        self.cache
            .lock()
            .unwrap()
            .retain(|(sub, _, _), _| sub.org != org);
    }

    // ---- Writing and reading a connection ------------------------------------------------------------------------------

    /// Encrypts and upserts the refresh token; state = connected; clears needs_sign_in_reason and refresh_failures. A reconnect of a
    /// `revoked` or `needs_sign_in` row is this call. The person row must exist (the sign-in creates it first).
    pub async fn put_refresh(
        &self,
        s: &Subject,
        vendor: &str,
        refresh: &str,
        scopes: &[String],
        access_expires_at: Option<DateTime<Utc>>,
        refresh_expires_at: Option<DateTime<Utc>>,
    ) -> anyhow::Result<()> {
        let sealed = seal::seal(&*self.keys, s, vendor, refresh).await?;
        let next = Utc::now() + next_refresh_delay(vendor, None);
        let mut tx = self.tx(s.org).await?;
        put_refresh_conn(
            &mut tx,
            s,
            vendor,
            &sealed,
            scopes,
            access_expires_at,
            refresh_expires_at,
            next,
        )
        .await?;
        tx.commit().await?;
        self.cache_drop(s, vendor);
        Ok(())
    }

    /// Internal: the decrypted refresh token, or None when the row holds none (not connected). Never returned by any route.
    #[cfg(test)]
    #[allow(dead_code)] // used by the rotation tests as they are ported
    pub(crate) async fn refresh_token(
        &self,
        s: &Subject,
        vendor: &str,
    ) -> anyhow::Result<Option<Zeroizing<String>>> {
        let mut tx = self.tx(s.org).await?;
        let row = sqlx::query("select token_ciphertext, token_nonce, wrapped_dek, kek_name, kek_version from hmcp.connection where org_id = $1 and agent_id = $2 and vendor = $3 and state = 'connected'")
            .bind(s.org).bind(s.agent).bind(vendor).fetch_optional(&mut *tx).await?;
        tx.commit().await?;
        let Some(r) = row else { return Ok(None) };
        match sealed_from_row(&r) {
            Some((ct, nonce, wrapped)) => Ok(Some(
                seal::open(&*self.keys, s, vendor, &ct, &nonce, &wrapped).await?,
            )),
            None => Ok(None),
        }
    }

    /// Deletes the ciphertext, sets state and the reason, audits (`connection.needs_sign_in`). Only a connected row changes; a row
    /// that is already waiting for a sign-in, or revoked, is left as it is and not audited again.
    pub async fn mark_needs_sign_in(
        &self,
        s: &Subject,
        vendor: &str,
        reason: &str,
    ) -> anyhow::Result<()> {
        let mut tx = self.tx(s.org).await?;
        mark_needs_sign_in_conn(&mut tx, s, vendor, reason, None).await?;
        tx.commit().await?;
        self.cache_drop(s, vendor);
        Ok(())
    }

    /// Deletes the row's token, sets state `revoked`, audits (`connection.revoke`). Halo has no revoke endpoint we rely on, so the
    /// token is dropped here and the person's families are ended by the caller. A revoked row can be connected again.
    pub async fn revoke(&self, s: &Subject, vendor: &str) -> anyhow::Result<()> {
        // The same lock a refresh takes, so a rotation in flight finishes first.
        let lock = self.lock_for(s, vendor);
        let _g = lock.lock().await;
        let mut tx = self.tx(s.org).await?;
        let r = sqlx::query("update hmcp.connection set state = 'revoked', token_ciphertext = null, token_nonce = null, wrapped_dek = null, kek_name = null, kek_version = null, needs_sign_in_reason = null, next_refresh_at = null, access_expires_at = null, refresh_failures = 0, refresh_lease_id = null, refresh_lease_until = null, updated_at = now() where org_id = $1 and agent_id = $2 and vendor = $3 and state <> 'revoked'")
            .bind(s.org).bind(s.agent).bind(vendor).execute(&mut *tx).await?;
        if r.rows_affected() > 0 {
            let target = s.agent.to_string();
            audit::record_in(
                &mut tx,
                Event {
                    org: Some(s.org),
                    actor: &target,
                    actor_kind: ActorKind::Person,
                    action: "connection.revoke",
                    target: Some(&target),
                    detail: json!({ "vendor": vendor }),
                    request_id: None,
                },
            )
            .await?;
        }
        tx.commit().await?;
        self.cache_drop(s, vendor);
        Ok(())
    }

    /// After the wrapping key rotates: wraps every stored data key under the key's current version, org by org, so the old version
    /// can be retired. The ciphertexts and nonces don't change (only the wrapped data key, `kek_name` and `kek_version`), each row is
    /// done in its own transaction under its row lock, and a row already under the current version is left alone. Returns how
    /// many were rewrapped. Safe to run repeatedly and beside the leaser and the refresher.
    pub async fn rewrap_all(&self) -> anyhow::Result<u64> {
        // Wrapping a throwaway value tells us the key's current name and version.
        let current = self.keys.wrap(&[0u8; 32]).await?;
        let mut done = 0;
        for org in self.org_ids().await? {
            let mut tx = self.tx(org).await?;
            let rows = sqlx::query("select agent_id, vendor from hmcp.connection where token_ciphertext is not null and (kek_name, kek_version) is distinct from ($1, $2)")
                .bind(&current.kek_name).bind(&current.kek_version).fetch_all(&mut *tx).await?;
            tx.commit().await?;
            for r in rows {
                let (agent, vendor): (i64, String) = (r.get("agent_id"), r.get("vendor"));
                let mut tx = self.tx(org).await?;
                let row = sqlx::query("select token_ciphertext, token_nonce, wrapped_dek, kek_name, kek_version from hmcp.connection where org_id = $1 and agent_id = $2 and vendor = $3 and token_ciphertext is not null for update")
                    .bind(org).bind(agent).bind(&vendor).fetch_optional(&mut *tx).await?;
                let Some(row) = row else { continue };
                let Some((_, _, wrapped)) = sealed_from_row(&row) else {
                    continue;
                };
                if wrapped.kek_name == current.kek_name
                    && wrapped.kek_version == current.kek_version
                {
                    continue;
                }
                let dek = self.keys.unwrap(&wrapped).await?;
                let new = self.keys.wrap(&dek).await?;
                sqlx::query("update hmcp.connection set wrapped_dek = $4, kek_name = $5, kek_version = $6, updated_at = now() where org_id = $1 and agent_id = $2 and vendor = $3")
                    .bind(org).bind(agent).bind(&vendor).bind(&new.bytes).bind(&new.kek_name).bind(&new.kek_version).execute(&mut *tx).await?;
                tx.commit().await?;
                done += 1;
            }
        }
        Ok(done)
    }

    /// Every organization's id (system scope: the refresher and the operator's commands only; they then work org by org under that org's own scope).
    pub async fn org_ids(&self) -> anyhow::Result<Vec<Uuid>> {
        let mut tx = scope::begin(&self.db, Scope::System).await?;
        let ids = sqlx::query_scalar("select id from hmcp.org order by created_at")
            .fetch_all(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(ids)
    }

    /// The person's own connections, one row per vendor.
    pub async fn list(&self, s: &Subject) -> anyhow::Result<Vec<ConnectionRow>> {
        let mut tx = self.tx(s.org).await?;
        let rows = sqlx::query("select vendor, state, needs_sign_in_reason, connected_at, last_refreshed_at, access_expires_at, refresh_expires_at from hmcp.connection where org_id = $1 and agent_id = $2 order by vendor")
            .bind(s.org).bind(s.agent).fetch_all(&mut *tx).await?;
        tx.commit().await?;
        Ok(rows
            .iter()
            .map(|r| ConnectionRow {
                vendor: r.get("vendor"),
                state: r.get("state"),
                needs_sign_in_reason: r.get("needs_sign_in_reason"),
                connected_at: r.get("connected_at"),
                last_refreshed_at: r.get("last_refreshed_at"),
                access_expires_at: r.get("access_expires_at"),
                refresh_expires_at: r.get("refresh_expires_at"),
            })
            .collect())
    }
}

fn org_row(r: &sqlx::postgres::PgRow) -> OrgRow {
    OrgRow {
        id: r.get("id"),
        slug: r.get("slug"),
        name: r.get("name"),
        halo_base_url: r.get("halo_base_url"),
        halo_tenant: r.get("halo_tenant"),
        halo_client_id: r.get("halo_client_id"),
        halo_secret_ref: r.get("halo_secret_ref"),
        halo_scope: r.get("halo_scope"),
        state: r.get("state"),
    }
}

/// The OAuth provider for one organization's Halo, from its row and the client secret the key provider holds under the row's name.
/// An organization's full row, read under that organization's own scope.
pub async fn load_org(db: &PgPool, id: Uuid) -> anyhow::Result<Option<OrgRow>> {
    let mut tx = scope::begin(db, Scope::Org(id)).await?;
    let r = sqlx::query("select id, slug, name, halo_base_url, halo_tenant, halo_client_id, halo_secret_ref, halo_scope, state from hmcp.org where id = $1").bind(id).fetch_optional(&mut *tx).await?;
    tx.commit().await?;
    Ok(r.map(|r| org_row(&r)))
}

pub async fn provider_for(o: &OrgRow, keys: &dyn Keys) -> anyhow::Result<Provider> {
    let secret = keys.get_secret(&o.halo_secret_ref).await?.ok_or_else(|| {
        anyhow::anyhow!("the organization's Halo client secret isn't in the key store")
    })?;
    // Hosted Halo wants `tenant` on the authorize URL and as a query parameter on the token URL (the client portal does the same).
    let (token_url, extra) = if o.halo_tenant.is_empty() {
        (format!("{}/auth/token", o.halo_base_url), vec![])
    } else {
        (
            format!(
                "{}/auth/token?tenant={}",
                o.halo_base_url,
                url::form_urlencoded::byte_serialize(o.halo_tenant.as_bytes()).collect::<String>()
            ),
            vec![("tenant".to_string(), o.halo_tenant.clone())],
        )
    };
    let p = Provider {
        slug: HALO.into(),
        client_id: o.halo_client_id.clone(),
        client_secret: Some(secret),
        authorize_url: format!("{}/auth/authorize", o.halo_base_url),
        token_url,
        revoke_url: None,
        scopes: hmcp_oauth::split_scopes(&o.halo_scope),
        uses_pkce: true,
        token_auth: TokenAuth::Post,
        extra_authorize_params: extra,
    };
    hmcp_oauth::validate(&p)?;
    Ok(p)
}

/// The ciphertext columns of a row, when it holds a token.
pub(crate) fn sealed_from_row(r: &sqlx::postgres::PgRow) -> Option<(Vec<u8>, Vec<u8>, Wrapped)> {
    let ct: Option<Vec<u8>> = r.get("token_ciphertext");
    let nonce: Option<Vec<u8>> = r.get("token_nonce");
    let dek: Option<Vec<u8>> = r.get("wrapped_dek");
    let name: Option<String> = r.get("kek_name");
    let version: Option<String> = r.get("kek_version");
    Some((
        ct?,
        nonce?,
        Wrapped {
            kek_name: name?,
            kek_version: version?,
            bytes: dek?,
        },
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn put_refresh_conn(
    conn: &mut PgConnection,
    s: &Subject,
    vendor: &str,
    sealed: &seal::Sealed,
    scopes: &[String],
    access_exp: Option<DateTime<Utc>>,
    refresh_exp: Option<DateTime<Utc>>,
    next: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "insert into hmcp.connection (org_id, agent_id, vendor, state, token_ciphertext, token_nonce, wrapped_dek, kek_name, kek_version, scopes, connected_at, access_expires_at, refresh_expires_at, last_refreshed_at, next_refresh_at, refresh_failures, needs_sign_in_reason, updated_at)
         values ($1, $2, $3, 'connected', $4, $5, $6, $7, $8, $9, now(), $10, $11, now(), $12, 0, null, now())
         on conflict (org_id, agent_id, vendor) do update set state = 'connected', token_ciphertext = excluded.token_ciphertext, token_nonce = excluded.token_nonce, wrapped_dek = excluded.wrapped_dek,
           kek_name = excluded.kek_name, kek_version = excluded.kek_version, scopes = excluded.scopes, connected_at = now(), access_expires_at = excluded.access_expires_at,
           refresh_expires_at = excluded.refresh_expires_at, last_refreshed_at = now(), next_refresh_at = excluded.next_refresh_at, refresh_failures = 0, needs_sign_in_reason = null, refresh_lease_id = null, refresh_lease_until = null, updated_at = now()")
        .bind(s.org).bind(s.agent).bind(vendor).bind(&sealed.ciphertext).bind(&sealed.nonce).bind(&sealed.wrapped.bytes).bind(&sealed.wrapped.kek_name).bind(&sealed.wrapped.kek_version)
        .bind(scopes).bind(access_exp).bind(refresh_exp).bind(next)
        .execute(conn).await?;
    Ok(())
}

/// Moves a connected row to needs_sign_in and audits it, inside the caller's (org-scoped) transaction. False when nothing changed.
/// With `lease`, only if the row is still leased by that holder: a refusal of an old token must not wipe a token written since (a
/// reconnect, a holder whose lease ran out and was taken over).
pub(crate) async fn mark_needs_sign_in_conn(
    conn: &mut Transaction<'static, Postgres>,
    s: &Subject,
    vendor: &str,
    reason: &str,
    lease: Option<Uuid>,
) -> Result<bool, sqlx::Error> {
    let reason = clip(reason);
    let changed = sqlx::query("update hmcp.connection set state = 'needs_sign_in', token_ciphertext = null, token_nonce = null, wrapped_dek = null, kek_name = null, kek_version = null, needs_sign_in_reason = $4, next_refresh_at = null, refresh_failures = 0, refresh_lease_id = null, refresh_lease_until = null, updated_at = now() where org_id = $1 and agent_id = $2 and vendor = $3 and state = 'connected' and ($5::uuid is null or refresh_lease_id = $5)")
        .bind(s.org).bind(s.agent).bind(vendor).bind(&reason).bind(lease).execute(&mut **conn).await?.rows_affected() > 0;
    if changed {
        let target = s.agent.to_string();
        audit::record_in(
            conn,
            Event {
                org: Some(s.org),
                actor: "halopsa-mcp",
                actor_kind: ActorKind::System,
                action: "connection.needs_sign_in",
                target: Some(&target),
                detail: json!({ "vendor": vendor, "reason": reason }),
                request_id: None,
            },
        )
        .await?;
    }
    Ok(changed)
}

pub struct Lease {
    pub access_token: Zeroizing<String>,
    pub expires_at: DateTime<Utc>,
}

impl fmt::Debug for Lease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Lease")
            .field("access_token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Debug)]
pub enum LeaseError {
    NotConnected,
    NeedsSignIn { reason: String },
    Unavailable(String),
}

impl fmt::Display for LeaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LeaseError::NotConnected => f.write_str("Halo isn't connected for you yet"),
            LeaseError::NeedsSignIn { reason } => {
                write!(f, "Halo needs you to sign in again: {reason}")
            }
            LeaseError::Unavailable(m) => write!(f, "Halo can't be reached right now: {m}"),
        }
    }
}

impl std::error::Error for LeaseError {}

#[async_trait]
pub trait TokenSource: Send + Sync {
    /// A short-lived access token for (agent, vendor). Decrypts only in memory; refreshes if the cached one is stale.
    async fn lease(&self, s: &Subject, vendor: &str) -> Result<Lease, LeaseError>;
    /// Called by the runtime on a 401: drop any cached token, refresh once, return the new lease.
    async fn refresh_after_401(&self, s: &Subject, vendor: &str) -> Result<Lease, LeaseError>;
}
