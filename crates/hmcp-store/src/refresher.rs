//! The refresher: keeps every connection's refresh token alive by renewing it at about half its access token's life.
//!
//! One tick a minute, org by org (each org's rows read in a transaction scoped to it; nothing bypasses row-level security), one connection at a time, each under the same locks a lease takes (so a lease and a tick never spend the
//! same refresh token twice). A vendor's refusal makes the connection `needs_sign_in` and is never retried: a policy is not worked
//! around. A transient failure is retried once after a short wait, then counted; five in a row mean the person has to sign in
//! again ("the vendor can't be reached"), and the wait before each next try grows (2, 4, 8, 16 minutes) so a short outage doesn't
//! use them up. A renewal that panics (a bug, a number nobody expected) is caught where it happens: it is logged and skipped, the
//! connection's next look is pushed out five minutes, and the refresher goes on with the rest (security review 2, N5: one bad
//! vendor used to end renewal for everyone until the pod restarted).
use crate::rotate::{RotateParams, Rotated};
use crate::{Store, Subject};
use futures_util::FutureExt;
use sqlx::Row;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use uuid::Uuid;

/// Consecutive transient failures after which the person must sign in again.
pub const MAX_TRANSIENT_FAILURES: i32 = 5;

#[derive(Clone, Debug)]
pub struct Options {
    pub interval: Duration,
    /// The wait before the one immediate retry of a transient failure.
    pub retry_backoff: Duration,
    /// Connections looked at in one tick, per organization.
    pub batch: i64,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            interval: Duration::from_secs(60),
            retry_backoff: Duration::from_secs(2),
            batch: 200,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TickReport {
    pub refreshed: u32,
    pub needs_sign_in: u32,
    pub transient: u32,
    pub skipped: u32,
    pub panicked: u32,
}

pub struct Refresher {
    store: Arc<Store>,
    http: reqwest::Client,
    opts: Options,
}

impl Refresher {
    pub fn new(store: Arc<Store>, http: reqwest::Client, opts: Options) -> Refresher {
        Refresher { store, http, opts }
    }

    /// Renews every connection that is due, organization by organization. Stops between connections when `shutdown` turns true.
    pub async fn tick(&self, shutdown: Option<&watch::Receiver<bool>>) -> TickReport {
        let mut report = TickReport::default();
        let orgs = match self.store.org_ids().await {
            Ok(o) => o,
            Err(e) => {
                tracing::error!(error = %e, "the refresher couldn't list the organizations");
                return report;
            }
        };
        for org in orgs {
            if shutdown.map(|s| *s.borrow()).unwrap_or(false) {
                break;
            }
            self.tick_org(org, shutdown, &mut report).await;
        }
        report
    }

    async fn tick_org(
        &self,
        org: Uuid,
        shutdown: Option<&watch::Receiver<bool>>,
        report: &mut TickReport,
    ) {
        let due = async {
            let mut tx = self.store.tx(org).await?;
            let rows = sqlx::query("select agent_id, vendor from hmcp.connection where state = 'connected' and next_refresh_at <= now() order by next_refresh_at limit $1")
                .bind(self.opts.batch).fetch_all(&mut *tx).await?;
            tx.commit().await?;
            Ok::<_, sqlx::Error>(rows)
        }.await;
        let due = match due {
            Ok(d) => d,
            Err(e) => {
                tracing::error!(error = %e, "the refresher couldn't read the due connections");
                return;
            }
        };
        for row in due {
            if shutdown.map(|s| *s.borrow()).unwrap_or(false) {
                break;
            }
            let who = Subject::new(org, row.get("agent_id"));
            let vendor: String = row.get("vendor");
            let outcome = std::panic::AssertUnwindSafe(self.one(&who, &vendor, report))
                .catch_unwind()
                .await;
            if outcome.is_err() {
                // No payload in the log: a panic message can carry anything. The row keeps its state; a lease the work held is given
                // back by its guard as the panic unwinds.
                report.panicked += 1;
                tracing::error!(vendor = %vendor, "a renewal panicked; skipped, and the refresher goes on");
                self.defer(&who, &vendor, 5).await;
            }
        }
    }

    async fn one(&self, who: &Subject, vendor: &str, report: &mut TickReport) {
        let store = &self.store;
        // A lease in this process is already refreshing it: leave it.
        let lock = store.lock_for(who, vendor);
        let Ok(_flight) = lock.try_lock() else {
            report.skipped += 1;
            return;
        };

        let provider = match store.provider(who.org).await {
            Ok(p) => p,
            Err(e) => {
                // The organization is paused or its settings are broken: that is the operator's to fix, not the person's. Look again in an hour.
                tracing::warn!(error = %format!("{e:#}"), "the refresher can't use this organization's Halo settings");
                self.defer(who, vendor, 60).await;
                report.skipped += 1;
                return;
            }
        };

        for attempt in 0..2 {
            let params = RotateParams {
                http: &self.http,
                provider: &provider,
                scope: None,
                skip_locked: true,
                cache_as: None,
            };
            match store.rotate(who, vendor, params).await {
                Ok(Rotated::Fresh(_)) => {
                    report.refreshed += 1;
                    return;
                }
                Ok(Rotated::Locked) | Ok(Rotated::NotConnected) | Ok(Rotated::Inactive) => {
                    report.skipped += 1;
                    return;
                }
                // Refused: already marked, deleted and audited inside `rotate`. No second attempt, now or on any later tick.
                Ok(Rotated::NeedsSignIn(_)) => {
                    report.needs_sign_in += 1;
                    return;
                }
                Ok(Rotated::Transient(reason)) => {
                    if attempt == 0 {
                        tracing::info!(vendor, reason = %reason, "a renewal failed; trying once more");
                        tokio::time::sleep(self.opts.retry_backoff).await;
                        continue;
                    }
                    report.transient += 1;
                    self.record_failure(who, vendor).await;
                    return;
                }
                Err(e) => {
                    // Our own trouble (the database, the wrapping key), not Halo's: it doesn't count against the person.
                    tracing::error!(vendor, error = %format!("{e:#}"), "a renewal couldn't be completed");
                    self.defer(who, vendor, 5).await;
                    report.skipped += 1;
                    return;
                }
            }
        }
    }

    async fn defer(&self, who: &Subject, vendor: &str, minutes: i32) {
        let r = async {
            let mut tx = self.store.tx(who.org).await?;
            sqlx::query("update hmcp.connection set next_refresh_at = now() + make_interval(mins => $4), updated_at = now() where org_id = $1 and agent_id = $2 and vendor = $3 and state = 'connected'")
                .bind(who.org).bind(who.agent).bind(vendor).bind(minutes).execute(&mut *tx).await?;
            tx.commit().await
        }.await;
        if let Err(e) = r {
            tracing::error!(error = %e, "couldn't postpone a renewal");
        }
    }

    /// Counts a failed renewal, waits longer before the next, and at the fifth in a row asks the person to sign in again.
    async fn record_failure(&self, who: &Subject, vendor: &str) {
        let n: Result<Option<i32>, sqlx::Error> = async {
            let mut tx = self.store.tx(who.org).await?;
            let n = sqlx::query_scalar(
                "update hmcp.connection set refresh_failures = refresh_failures + 1, next_refresh_at = now() + make_interval(mins => least(power(2, refresh_failures + 1)::int, 30)), updated_at = now() where org_id = $1 and agent_id = $2 and vendor = $3 and state = 'connected' returning refresh_failures")
                .bind(who.org).bind(who.agent).bind(vendor).fetch_optional(&mut *tx).await?;
            tx.commit().await?;
            Ok(n)
        }.await;
        match n {
            Ok(Some(n)) if n >= MAX_TRANSIENT_FAILURES => {
                if let Err(e) = self
                    .store
                    .mark_needs_sign_in(who, vendor, "Halo can't be reached")
                    .await
                {
                    tracing::error!(error = %format!("{e:#}"), "couldn't record that Halo stayed unreachable");
                }
            }
            Ok(_) => {}
            Err(e) => tracing::error!(error = %e, "couldn't count a failed renewal"),
        }
    }
}

/// The server's loop: a tick every minute until `shutdown` turns true. Returns when it has.
pub async fn run(store: Arc<Store>, http: reqwest::Client, shutdown: watch::Receiver<bool>) {
    run_with(store, http, Options::default(), shutdown).await
}

pub async fn run_with(
    store: Arc<Store>,
    http: reqwest::Client,
    opts: Options,
    mut shutdown: watch::Receiver<bool>,
) {
    let r = Refresher::new(store, http, opts.clone());
    let mut every = tokio::time::interval(opts.interval);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = every.tick() => {
                if *shutdown.borrow() { return; }
                let rep = match std::panic::AssertUnwindSafe(r.tick(Some(&shutdown))).catch_unwind().await {
                    Ok(rep) => rep,
                    Err(_) => { tracing::error!("a refresher tick panicked; the next tick goes on"); continue; }
                };
                if rep != TickReport::default() { tracing::info!(refreshed = rep.refreshed, needs_sign_in = rep.needs_sign_in, transient = rep.transient, skipped = rep.skipped, panicked = rep.panicked, "refresher tick"); }
            }
            changed = shutdown.changed() => { if changed.is_err() || *shutdown.borrow() { return; } }
        }
    }
}
