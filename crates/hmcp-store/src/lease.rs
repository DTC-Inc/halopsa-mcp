//! The leaser: hands out Halo access tokens as the person. A token comes from memory when fresh and from a refresh when not (which
//! re-reads the agent, see `AgentCheck`). Nothing here substitutes another credential: a person whose connection needs a sign-in
//! gets that error.
use crate::rotate::{RotateParams, Rotated};
use crate::{Lease, LeaseError, Store, Subject, TokenSource, KIND_ACCESS, MAX_ACCESS_LEASE};
use async_trait::async_trait;
use chrono::{Duration, Utc};
use sqlx::Row;
use std::sync::Arc;

/// A cached token is used while it has at least this long left.
const MARGIN: i64 = 30;

pub struct Leaser {
    store: Arc<Store>,
    http: reqwest::Client,
}

impl Leaser {
    pub fn new(store: Arc<Store>, http: reqwest::Client) -> Leaser {
        Leaser { store, http }
    }

    fn cached(&self, who: &Subject, vendor: &str) -> Option<Lease> {
        self.store
            .cache_get(who, vendor, KIND_ACCESS, Duration::seconds(MARGIN))
            .map(|(t, e)| Lease {
                access_token: t,
                expires_at: e,
            })
    }

    /// The row's state, read every time so a revoke on another replica, or the operator pausing the organization, stops leases at
    /// once even when the access token is still cached here.
    async fn check_state(&self, who: &Subject, vendor: &str) -> Result<(), LeaseError> {
        let db_err = |e: sqlx::Error| {
            tracing::error!(error = %e, "reading a connection failed");
            LeaseError::Unavailable("the database failed".into())
        };
        let mut tx = self.store.tx(who.org).await.map_err(db_err)?;
        let row = sqlx::query("select c.state, c.needs_sign_in_reason, exists (select 1 from hmcp.org o where o.id = c.org_id and o.state = 'active') as org_active
                               from hmcp.connection c where c.org_id = $1 and c.agent_id = $2 and c.vendor = $3").bind(who.org).bind(who.agent).bind(vendor)
            .fetch_optional(&mut *tx).await.map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        let Some(row) = row else {
            return Err(LeaseError::NotConnected);
        };
        match row.get::<String, _>("state").as_str() {
            "connected" if !row.get::<bool, _>("org_active") => {
                self.store.cache_drop(who, vendor);
                Err(LeaseError::Unavailable(
                    "this organization is paused".into(),
                ))
            }
            "connected" => Ok(()),
            "needs_sign_in" => {
                self.store.cache_drop(who, vendor);
                Err(LeaseError::NeedsSignIn {
                    reason: row
                        .get::<Option<String>, _>("needs_sign_in_reason")
                        .unwrap_or_else(|| "sign in again".into()),
                })
            }
            _ => {
                self.store.cache_drop(who, vendor);
                Err(LeaseError::NotConnected)
            }
        }
    }

    async fn halo_token(&self, who: &Subject, vendor: &str) -> Result<Lease, LeaseError> {
        let provider = self.store.provider(who.org).await.map_err(|e| {
            tracing::warn!(error = %format!("{e:#}"), "no usable Halo provider for a lease");
            LeaseError::Unavailable(
                "this organization's Halo sign-in isn't set up right now".into(),
            )
        })?;
        let r = self
            .store
            .rotate(
                who,
                vendor,
                RotateParams {
                    http: &self.http,
                    provider: &provider,
                    scope: None,
                    skip_locked: false,
                    cache_as: Some(KIND_ACCESS),
                },
            )
            .await;
        into_lease(r)
    }
}

pub(crate) fn into_lease(r: anyhow::Result<Rotated>) -> Result<Lease, LeaseError> {
    match r {
        Ok(Rotated::Fresh(f)) => Ok(Lease {
            access_token: f.access_token,
            expires_at: f
                .expires_at
                .unwrap_or_else(|| Utc::now() + Duration::seconds(MAX_ACCESS_LEASE)),
        }),
        Ok(Rotated::NotConnected) | Ok(Rotated::Locked) => Err(LeaseError::NotConnected),
        Ok(Rotated::NeedsSignIn(reason)) => Err(LeaseError::NeedsSignIn { reason }),
        Ok(Rotated::Transient(reason)) => Err(LeaseError::Unavailable(reason)),
        Ok(Rotated::Inactive) => Err(LeaseError::Unavailable(
            "this organization is paused".into(),
        )),
        Err(e) => {
            tracing::error!(error = %format!("{e:#}"), "a refresh couldn't be completed");
            Err(LeaseError::Unavailable(
                "the server couldn't renew this sign-in".into(),
            ))
        }
    }
}

#[async_trait]
impl TokenSource for Leaser {
    async fn lease(&self, who: &Subject, vendor: &str) -> Result<Lease, LeaseError> {
        self.check_state(who, vendor).await?;
        if let Some(l) = self.cached(who, vendor) {
            return Ok(l);
        }
        // One refresh at a time for this agent and vendor: whoever comes second waits, then finds the token the first one made.
        let lock = self.store.lock_for(who, vendor);
        let _flight = lock.lock().await;
        if let Some(l) = self.cached(who, vendor) {
            return Ok(l);
        }
        self.halo_token(who, vendor).await
    }

    async fn refresh_after_401(&self, who: &Subject, vendor: &str) -> Result<Lease, LeaseError> {
        self.store.cache_drop(who, vendor);
        self.lease(who, vendor).await
    }
}
