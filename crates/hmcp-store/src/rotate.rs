//! The one place a stored refresh token is spent. The leaser and the refresher both come through `rotate`.
//!
//! The order matters, because a vendor that rotates refresh tokens invalidates the old one the moment it answers, and because a
//! vendor that doesn't answer must not be able to hold the platform's database hostage (security review 1, M2: the vendor call used
//! to run inside a transaction holding the row lock, so ten slow vendors pinned the pool of ten connections):
//! 1. **claim** the row in a short transaction that makes no network call: lock it, read its ciphertext, and write a *lease* on it
//!    (a random id and an expiry), then commit. Another caller that finds a live lease waits for it (a lease) or skips the row (the
//!    refresher); a lease nobody releases (a dropped future, a crash) expires on its own. The lease is as long as everything the
//!    holder may still do: the Key Vault unwrap, the vendor call, the sealing and writing of the new token, and a margin;
//! 2. unwrap the token (Key Vault) and call the vendor with **no transaction and no connection held**, each under a timeout
//!    (security review 2, N7: the unwrap used to run inside the claim's transaction, so a slow Key Vault pinned the pool too);
//! 3. on success, seal the new token and write it in a second short transaction that is guarded by the lease id, so the old token
//!    is replaced by the new one atomically and only if the row is still the one we claimed (a connection an admin revoked in the
//!    meantime isn't brought back). The new token is kept in memory while the seal and the write are retried with backoff, because
//!    this is the one window in which a person could be left without a valid token (security review 1, L2). All the attempts
//!    together get one budget (`Store::with_write_budget`), which the lease covers, so a holder is never still sealing after its
//!    lease ran out and another claimer opened the old, already-spent token;
//! 4. on a refusal, mark the row `needs_sign_in` (token deleted, audited) and make no further attempt, but only if the row is still
//!    the one this holder leased.
use crate::seal::{self, OpenError};
use crate::{
    life_secs, mark_needs_sign_in_conn, next_refresh_delay, sealed_from_row, CheckError, Store,
    Subject,
};
use chrono::{DateTime, Duration, Utc};
use hmcp_oauth::{Provider, RefreshError};
use hmcp_platform::keys::Wrapped;
use hmcp_platform::scope::{self, Scope};
use sqlx::Row;
use std::time::Duration as StdDuration;
use uuid::Uuid;
use zeroize::Zeroizing;

pub(crate) struct Fresh {
    pub access_token: Zeroizing<String>,
    pub expires_at: Option<DateTime<Utc>>,
}

pub(crate) enum Rotated {
    Fresh(Fresh),
    /// Another refresher holds the row (only with `skip_locked`).
    Locked,
    NotConnected,
    NeedsSignIn(String),
    /// The vendor can't be reached (or took too long); try again later.
    Transient(String),
    /// The organization is paused: nothing is refreshed against it.
    Inactive,
}

pub(crate) struct RotateParams<'a> {
    pub http: &'a reqwest::Client,
    pub provider: &'a Provider,
    /// Sent with the refresh where the vendor wants one.
    pub scope: Option<&'a str>,
    /// The refresher skips a row someone else is refreshing; a lease waits for it.
    pub skip_locked: bool,
    /// Where to keep the new access token in memory, if anywhere (the cache's `kind`).
    pub cache_as: Option<&'a str>,
}

/// How long the vendor has to answer a refresh.
pub(crate) const DEFAULT_REFRESH_TIMEOUT: StdDuration = StdDuration::from_secs(15);
/// How long sealing and storing the rotated token may take, every retry included.
pub(crate) const DEFAULT_WRITE_BUDGET: StdDuration = StdDuration::from_secs(60);
/// How long Key Vault has to unwrap the stored token's data key (the platform's client times out at 30 s).
const UNWRAP_TIMEOUT: StdDuration = StdDuration::from_secs(30);
/// Room on top of the work, for a slow database commit or a clock a little off.
const LEASE_MARGIN: StdDuration = StdDuration::from_secs(15);

/// The pause before the first retry of a seal or a write after the vendor has rotated the token; it doubles each time.
pub(crate) const DEFAULT_RETRY_BASE: StdDuration = StdDuration::from_millis(200);
const RETRIES: u32 = 5;

/// Gives up a claimed row when the work is dropped before it finishes (the caller's request was cancelled), so the lease doesn't
/// strand the row until it expires. Disarmed once the rotation has released the lease itself.
struct LeaseGuard {
    db: sqlx::PgPool,
    who: Subject,
    vendor: String,
    id: Uuid,
    armed: bool,
}

impl Drop for LeaseGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let (db, who, vendor, id) = (self.db.clone(), self.who, self.vendor.clone(), self.id);
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let _ = release(&db, &who, &vendor, id).await;
            });
        }
    }
}

async fn release(
    db: &sqlx::PgPool,
    who: &Subject,
    vendor: &str,
    id: Uuid,
) -> Result<(), sqlx::Error> {
    let mut tx = scope::begin(db, Scope::Org(who.org)).await?;
    sqlx::query("update hmcp.connection set refresh_lease_id = null, refresh_lease_until = null where org_id = $1 and agent_id = $2 and vendor = $3 and refresh_lease_id = $4")
        .bind(who.org).bind(who.agent).bind(vendor).bind(id).execute(&mut *tx).await?;
    tx.commit().await
}

enum Claim {
    Got {
        lease: Uuid,
        ct: Vec<u8>,
        nonce: Vec<u8>,
        wrapped: Wrapped,
    },
    Done(Rotated),
}

impl Store {
    /// How long a row is leased: the unwrap, the vendor call, the write window and a margin, from the configured values.
    pub(crate) fn lease_len(&self) -> StdDuration {
        UNWRAP_TIMEOUT + self.refresh_timeout + self.write_budget + LEASE_MARGIN
    }

    pub(crate) async fn rotate(
        &self,
        who: &Subject,
        vendor: &str,
        p: RotateParams<'_>,
    ) -> anyhow::Result<Rotated> {
        let (lease, ct, nonce, wrapped) = match self.claim(who, vendor, &p).await? {
            Claim::Got {
                lease,
                ct,
                nonce,
                wrapped,
            } => (lease, ct, nonce, wrapped),
            Claim::Done(r) => return Ok(r),
        };
        let mut guard = LeaseGuard {
            db: self.db.clone(),
            who: *who,
            vendor: vendor.to_string(),
            id: lease,
            armed: true,
        };

        // Key Vault unwrap: leased, but with no transaction and no pooled connection held.
        let opened = match tokio::time::timeout(
            UNWRAP_TIMEOUT,
            seal::open(&*self.keys, who, vendor, &ct, &nonce, &wrapped),
        )
        .await
        {
            Ok(r) => r,
            Err(_) => Err(OpenError::Keys(anyhow::anyhow!("Key Vault took too long"))),
        };
        let old = match opened {
            Ok(t) => t,
            Err(OpenError::Keys(e)) => {
                release(&self.db, who, vendor, lease).await?;
                guard.armed = false;
                return Err(e.context("the stored sign-in couldn't be unwrapped"));
            }
            Err(OpenError::Damaged) => {
                // The wrapping key answered and the ciphertext didn't open: it was moved or altered. Nothing will fix it but a sign-in.
                tracing::error!(
                    vendor,
                    "a stored sign-in failed authentication and was discarded"
                );
                let reason = "the stored sign-in is damaged";
                let mut tx = self.tx(who.org).await?;
                mark_needs_sign_in_conn(&mut tx, who, vendor, reason, Some(lease)).await?;
                tx.commit().await?;
                guard.armed = false;
                self.cache_drop(who, vendor);
                return Ok(Rotated::NeedsSignIn(reason.into()));
            }
        };

        // The vendor call: no transaction, no pooled connection, a short timeout.
        let answer = match tokio::time::timeout(
            self.refresh_timeout,
            hmcp_oauth::refresh_scoped(p.http, p.provider, &old, p.scope),
        )
        .await
        {
            Ok(a) => a,
            Err(_) => Err(RefreshError::Transient(
                "the vendor took too long to answer".into(),
            )),
        };
        drop(old);

        match answer {
            Err(RefreshError::Refused(reason)) => {
                let mut tx = self.tx(who.org).await?;
                let changed =
                    mark_needs_sign_in_conn(&mut tx, who, vendor, &reason, Some(lease)).await?;
                tx.commit().await?;
                guard.armed = false;
                self.cache_drop(who, vendor);
                // Not changed: the row is no longer the one this holder leased (reconnected, revoked, taken over). That state stands.
                Ok(if changed {
                    Rotated::NeedsSignIn(reason)
                } else {
                    Rotated::NotConnected
                })
            }
            Err(RefreshError::Transient(reason)) => {
                release(&self.db, who, vendor, lease).await?;
                guard.armed = false;
                Ok(Rotated::Transient(reason))
            }
            Ok(ts) => {
                let now = Utc::now();
                let expires_at = ts.expires_in.map(|s| now + life_secs(s));
                let next = now + next_refresh_delay(vendor, ts.expires_in);
                // From here the vendor has rotated the token, so the new one lives in `ts` (memory) until it is stored: sealing and
                // writing are retried with backoff rather than given up on at the first outage.
                let deadline = tokio::time::Instant::now() + self.write_budget;
                let sealed = match &ts.refresh_token {
                    Some(rt) => {
                        let mut tries = 0;
                        loop {
                            let failure = match tokio::time::timeout_at(
                                deadline,
                                seal::seal(&*self.keys, who, vendor, rt),
                            )
                            .await
                            {
                                Ok(Ok(s)) => break Some(s),
                                Ok(Err(e)) => format!("{e:#}"),
                                Err(_) => "the wrapping key took too long".to_string(),
                            };
                            tries += 1;
                            if tries >= RETRIES || tokio::time::Instant::now() >= deadline {
                                tracing::error!(vendor, error = %failure, "a rotated refresh token could not be sealed; the previous one is still in the row");
                                release(&self.db, who, vendor, lease).await?;
                                guard.armed = false;
                                anyhow::bail!("the vendor renewed the sign-in but it couldn't be stored (the wrapping key is unavailable); the person may need to sign in again");
                            }
                            tracing::warn!(vendor, error = %failure, attempt = tries, "sealing a rotated refresh token failed; retrying");
                            self.backoff(tries, deadline).await;
                        }
                    }
                    None => None,
                };
                let refresh_exp = ts.refresh_expires_in.map(|s| now + life_secs(s));
                let scopes: Option<Vec<String>> = ts
                    .scope
                    .as_deref()
                    .map(hmcp_oauth::split_scopes)
                    .filter(|s| !s.is_empty());
                let base = "update hmcp.connection set last_refreshed_at = now(), access_expires_at = $4, next_refresh_at = $5, refresh_failures = 0, updated_at = now(), scopes = coalesce($6, scopes), refresh_lease_id = null, refresh_lease_until = null";
                let guarded = "where org_id = $1 and agent_id = $2 and vendor = $3 and state = 'connected' and refresh_lease_id = $7";
                let sql = match &sealed {
                    Some(_) => format!("{base}, token_ciphertext = $8, token_nonce = $9, wrapped_dek = $10, kek_name = $11, kek_version = $12, refresh_expires_at = $13 {guarded}"),
                    None => format!("{base} {guarded}"),
                };
                let mut tries = 0;
                let rows = loop {
                    let q = sqlx::query(&sql)
                        .bind(who.org)
                        .bind(who.agent)
                        .bind(vendor)
                        .bind(expires_at)
                        .bind(next)
                        .bind(scopes.clone())
                        .bind(lease);
                    let q = match &sealed {
                        Some(s) => q
                            .bind(s.ciphertext.clone())
                            .bind(s.nonce.clone())
                            .bind(s.wrapped.bytes.clone())
                            .bind(s.wrapped.kek_name.clone())
                            .bind(s.wrapped.kek_version.clone())
                            .bind(refresh_exp),
                        None => q,
                    };
                    let failure = match tokio::time::timeout_at(deadline, async {
                        let mut tx = self.tx(who.org).await?;
                        let r = q.execute(&mut *tx).await?;
                        tx.commit().await?;
                        Ok::<u64, sqlx::Error>(r.rows_affected())
                    })
                    .await
                    {
                        Ok(Ok(n)) => break n,
                        Ok(Err(e)) => e.to_string(),
                        Err(_) => "the database took too long".to_string(),
                    };
                    tries += 1;
                    if tries >= RETRIES || tokio::time::Instant::now() >= deadline {
                        tracing::error!(vendor, error = %failure, "a rotated refresh token could not be stored; the previous one is still in the row");
                        let _ = release(&self.db, who, vendor, lease).await;
                        guard.armed = false;
                        anyhow::bail!("the vendor renewed the sign-in but it couldn't be stored (the database is unavailable); the person may need to sign in again");
                    }
                    tracing::warn!(vendor, error = %failure, attempt = tries, "storing a rotated refresh token failed; retrying");
                    self.backoff(tries, deadline).await;
                };
                guard.armed = false;
                if rows == 0 {
                    // Revoked, marked for sign-in or re-leased while the vendor was answering: that state stands, and the new token isn't kept.
                    self.cache_drop(who, vendor);
                    return Ok(Rotated::NotConnected);
                }
                // The agent read: Halo's own "who am I" with the token it just gave. A disabled agent, or a token that isn't this agent's,
                // ends the connection here (the new refresh token is already stored, and is deleted with the rest by the mark). A
                // failure to ask is transient: the connection stays, and no access token is handed out for this call.
                if let Some(check) = &self.check {
                    match check.check(who.org, who.agent, &ts.access_token).await {
                        Ok(()) => {}
                        Err(CheckError::Refused(reason)) => {
                            let mut tx = self.tx(who.org).await?;
                            mark_needs_sign_in_conn(&mut tx, who, vendor, &reason, None).await?;
                            tx.commit().await?;
                            self.cache_drop(who, vendor);
                            return Ok(Rotated::NeedsSignIn(reason));
                        }
                        Err(CheckError::Transient(reason)) => {
                            return Ok(Rotated::Transient(reason))
                        }
                    }
                }
                let cap = now + Duration::seconds(crate::MAX_ACCESS_LEASE);
                let lease_until = expires_at.map(|e| e.min(cap)).unwrap_or(cap);
                if let Some(kind) = p.cache_as {
                    self.cache_put(who, vendor, kind, ts.access_token.clone(), lease_until);
                }
                Ok(Rotated::Fresh(Fresh {
                    access_token: ts.access_token.clone(),
                    expires_at: Some(lease_until),
                }))
            }
        }
    }

    /// The pause before the next try, never past the budget's end.
    async fn backoff(&self, attempt: u32, deadline: tokio::time::Instant) {
        let pause = self.retry_base * 2u32.saturating_pow(attempt - 1);
        tokio::time::sleep(
            pause.min(deadline.saturating_duration_since(tokio::time::Instant::now())),
        )
        .await
    }

    /// Step 1: lock the row for a moment, read its ciphertext, write the lease and commit: no network call, so no pooled connection is
    /// held while anything is slow. A row someone else holds a lease on is waited for (up to the lease's own length) or, for the
    /// refresher, skipped.
    async fn claim(
        &self,
        who: &Subject,
        vendor: &str,
        p: &RotateParams<'_>,
    ) -> anyhow::Result<Claim> {
        let lease_secs = self.lease_len().as_secs() as i32;
        let deadline = tokio::time::Instant::now() + self.lease_len() + StdDuration::from_secs(5);
        loop {
            let mut tx = self.tx(who.org).await?;
            let lock = if p.skip_locked {
                "for update of c skip locked"
            } else {
                "for update of c"
            };
            // The organization's state is read in the same statement, so a refresh never starts against a paused organization.
            let row = sqlx::query(&format!(
                "select c.state, c.needs_sign_in_reason, c.token_ciphertext, c.token_nonce, c.wrapped_dek, c.kek_name, c.kek_version, c.refresh_lease_until > now() as leased,
                        exists (select 1 from hmcp.org o where o.id = c.org_id and o.state = 'active') as api_active
                   from hmcp.connection c where c.org_id = $1 and c.agent_id = $2 and c.vendor = $3 {lock}"))
                .bind(who.org).bind(who.agent).bind(vendor).fetch_optional(&mut *tx).await?;
            let Some(row) = row else {
                return Ok(Claim::Done(if p.skip_locked {
                    Rotated::Locked
                } else {
                    Rotated::NotConnected
                }));
            };
            let state: String = row.get("state");
            match state.as_str() {
                "connected" => {}
                "needs_sign_in" => {
                    let reason: Option<String> = row.get("needs_sign_in_reason");
                    return Ok(Claim::Done(Rotated::NeedsSignIn(
                        reason.unwrap_or_else(|| "sign in again".into()),
                    )));
                }
                _ => return Ok(Claim::Done(Rotated::NotConnected)),
            }
            if !row.get::<bool, _>("api_active") {
                return Ok(Claim::Done(Rotated::Inactive));
            }
            if row.get::<Option<bool>, _>("leased").unwrap_or(false) {
                drop(tx);
                if p.skip_locked {
                    return Ok(Claim::Done(Rotated::Locked));
                }
                if tokio::time::Instant::now() >= deadline {
                    return Ok(Claim::Done(Rotated::Transient(
                        "another renewal of this sign-in is taking too long".into(),
                    )));
                }
                tokio::time::sleep(StdDuration::from_millis(100)).await;
                continue;
            }
            let Some((ct, nonce, wrapped)) = sealed_from_row(&row) else {
                mark_needs_sign_in_conn(
                    &mut tx,
                    who,
                    vendor,
                    "the stored sign-in is missing",
                    None,
                )
                .await?;
                tx.commit().await?;
                self.cache_drop(who, vendor);
                return Ok(Claim::Done(Rotated::NeedsSignIn(
                    "the stored sign-in is missing".into(),
                )));
            };
            let lease = Uuid::new_v4();
            sqlx::query("update hmcp.connection set refresh_lease_id = $4, refresh_lease_until = now() + make_interval(secs => $5) where org_id = $1 and agent_id = $2 and vendor = $3")
                .bind(who.org).bind(who.agent).bind(vendor).bind(lease).bind(lease_secs).execute(&mut *tx).await?;
            tx.commit().await?;
            return Ok(Claim::Got {
                lease,
                ct,
                nonce,
                wrapped,
            });
        }
    }
}
