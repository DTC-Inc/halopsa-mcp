//! The leaser and the refresher against a fake Halo token endpoint on 127.0.0.1 and a real Postgres: one refresh at a time, a
//! rotated refresh token is never lost, a refusal ends the sign-in and a hiccup does not, a hung Halo frees the row, a revoke is
//! not undone by an answer in flight. Carried over from dtc-mcp's store and rotation suites (eba832c), for (org, agent) keys.
//! Needs TEST_DATABASE_URL (the tests fail, not skip, without it). Every token and secret here is an obviously fake value.
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Form, Json, Router};
use hmcp_platform::keys::{Keys, LocalKeys, Wrapped};
use hmcp_platform::scope::{self, Scope};
use hmcp_platform::testing::{local_keys, TestDb};
use hmcp_store::refresher::{Options, Refresher};
use hmcp_store::{LeaseError, Leaser, Store, Subject, TokenSource};
use serde_json::json;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use uuid::Uuid;

const AGENT: i64 = 7;
const HALO: &str = "halo";

#[derive(Default)]
struct Vendor {
    current_refresh: String,
    refresh_calls: u32,
    n: u32,
    /// Answers handed out before the normal logic: (status, body).
    forced: VecDeque<(u16, String)>,
    delay_ms: u64,
    send_no_new_refresh: bool,
    expires_in: i64,
    /// Every token this fake has handed out, so a test can prove none reached a log or a Debug output.
    issued: Vec<String>,
}

async fn token(
    State(s): State<Arc<Mutex<Vendor>>>,
    Form(f): Form<HashMap<String, String>>,
) -> Response {
    let (delay, forced) = {
        let mut g = s.lock().unwrap();
        g.refresh_calls += 1;
        (g.delay_ms, g.forced.pop_front())
    };
    if delay > 0 {
        tokio::time::sleep(Duration::from_millis(delay)).await;
    }
    if let Some((st, body)) = forced {
        return (StatusCode::from_u16(st).unwrap(), body).into_response();
    }
    let mut g = s.lock().unwrap();
    // Like Halo with rotation on: a refresh token works once, and a second use of it is refused.
    if f.get("grant_type").map(String::as_str) != Some("refresh_token")
        || f.get("refresh_token") != Some(&g.current_refresh)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_grant"})),
        )
            .into_response();
    }
    g.n += 1;
    let access = format!("at-fake-{}", g.n);
    let mut body =
        json!({"access_token": access, "expires_in": g.expires_in, "token_type": "Bearer"});
    let at = access.clone();
    g.issued.push(at);
    if !g.send_no_new_refresh {
        g.current_refresh = format!("rt-fake-{}", g.n);
        body["refresh_token"] = json!(g.current_refresh);
        let rt = g.current_refresh.clone();
        g.issued.push(rt);
    }
    Json(body).into_response()
}

struct Env {
    db: TestDb,
    store: Arc<Store>,
    leaser: Arc<Leaser>,
    org: Uuid,
    who: Subject,
    vendor: Arc<Mutex<Vendor>>,
}

impl Env {
    async fn new() -> Env {
        Env::with(|s| s).await
    }

    async fn with(tune: impl FnOnce(Store) -> Store) -> Env {
        Env::with_keys(local_keys(), tune).await
    }

    async fn with_keys(keys: Arc<dyn Keys>, tune: impl FnOnce(Store) -> Store) -> Env {
        let vendor = Arc::new(Mutex::new(Vendor {
            current_refresh: "rt-fake-0".into(),
            expires_in: 3600,
            ..Default::default()
        }));
        let app = Router::new()
            .route("/auth/token", post(token))
            .with_state(vendor.clone());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let db = TestDb::new().await;
        keys.set_secret("halo-client-t", "test-secret-not-real")
            .await
            .unwrap();
        let mut tx = scope::begin(&db.pool, Scope::System).await.unwrap();
        let org: Uuid = sqlx::query_scalar("insert into hmcp.org (slug, name, halo_base_url, halo_client_id, halo_secret_ref) values ('tst', 'tst', $1, 'client', 'halo-client-t') returning id")
            .bind(&base).fetch_one(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
        let mut tx = scope::begin(&db.pool, Scope::Org(org)).await.unwrap();
        sqlx::query("insert into hmcp.person (org_id, halo_agent_id, name) values ($1, $2, 'p')")
            .bind(org)
            .bind(AGENT)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let store = Arc::new(tune(Store::new(db.pool.clone(), keys)));
        let who = Subject::new(org, AGENT);
        store
            .put_refresh(
                &who,
                HALO,
                "rt-fake-0",
                &["read:tickets".into()],
                None,
                None,
            )
            .await
            .unwrap();
        let leaser = Arc::new(Leaser::new(store.clone(), reqwest::Client::new()));
        Env {
            db,
            store,
            leaser,
            org,
            who,
            vendor,
        }
    }

    fn calls(&self) -> u32 {
        self.vendor.lock().unwrap().refresh_calls
    }

    async fn conn(&self) -> (String, Option<String>, i32, bool) {
        let mut tx = scope::begin(&self.db.pool, Scope::Org(self.org))
            .await
            .unwrap();
        let r = sqlx::query_as("select state, needs_sign_in_reason, refresh_failures, token_ciphertext is not null from hmcp.connection where org_id = $1 and agent_id = $2")
            .bind(self.org).bind(AGENT).fetch_one(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
        r
    }

    /// Makes the connection due now and forgets the cached access token, so the next lease or tick goes to Halo.
    async fn make_due(&self) {
        let mut tx = scope::begin(&self.db.pool, Scope::Org(self.org))
            .await
            .unwrap();
        sqlx::query("update hmcp.connection set next_refresh_at = now() - interval '1 minute' where org_id = $1")
            .bind(self.org)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        self.store.cache_drop_org(self.org);
    }

    fn refresher(&self) -> Refresher {
        Refresher::new(
            self.store.clone(),
            reqwest::Client::new(),
            Options {
                interval: Duration::from_millis(40),
                retry_backoff: Duration::from_millis(10),
                batch: 50,
            },
        )
    }
}

#[tokio::test]
async fn concurrent_leases_cause_exactly_one_refresh() {
    let e = Env::new().await;
    let ls: Vec<_> = (0..8)
        .map(|_| {
            let (l, w) = (e.leaser.clone(), e.who);
            tokio::spawn(async move { l.lease(&w, HALO).await.unwrap().access_token.to_string() })
        })
        .collect();
    let mut seen = Vec::new();
    for l in ls {
        seen.push(l.await.unwrap());
    }
    assert_eq!(e.calls(), 1, "one refresh for eight callers");
    assert!(seen.iter().all(|t| t == &seen[0]), "all got the same token");
}

#[tokio::test]
async fn the_rotated_refresh_token_is_kept_and_the_old_one_is_never_sent_again() {
    let e = Env::new().await;
    e.leaser.lease(&e.who, HALO).await.unwrap();
    e.store.cache_drop_org(e.org);
    // A second refresh must send the NEW refresh token: this fake refuses the old one.
    let second = e
        .leaser
        .lease(&e.who, HALO)
        .await
        .expect("the stored rotated token is the one sent");
    assert_eq!(&*second.access_token, "at-fake-2");
    assert_eq!(e.calls(), 2);
}

#[tokio::test]
async fn a_halo_that_sends_no_new_refresh_token_keeps_the_old_one() {
    let e = Env::new().await;
    e.vendor.lock().unwrap().send_no_new_refresh = true;
    e.leaser.lease(&e.who, HALO).await.unwrap();
    e.store.cache_drop_org(e.org);
    e.leaser
        .lease(&e.who, HALO)
        .await
        .expect("the old refresh token still works and is still stored");
}

#[tokio::test]
async fn invalid_grant_ends_the_sign_in_drops_the_token_and_the_refresher_stops_trying() {
    let e = Env::new().await;
    e.vendor
        .lock()
        .unwrap()
        .forced
        .push_back((400, json!({"error": "invalid_grant"}).to_string()));
    let err = e.leaser.lease(&e.who, HALO).await.unwrap_err();
    assert!(matches!(err, LeaseError::NeedsSignIn { .. }), "{err}");
    let (state, reason, _, has_token) = e.conn().await;
    assert_eq!(state, "needs_sign_in");
    assert!(reason.is_some());
    assert!(!has_token, "the refresh token is deleted");
    let calls = e.calls();
    let r = e.refresher().tick(None).await;
    assert_eq!(
        (r.refreshed, e.calls()),
        (0, calls),
        "the refresher never tries a person who must sign in"
    );
    // And a later lease says so without asking Halo.
    assert!(matches!(
        e.leaser.lease(&e.who, HALO).await,
        Err(LeaseError::NeedsSignIn { .. })
    ));
    assert_eq!(e.calls(), calls);
}

#[tokio::test]
async fn a_halo_that_is_down_is_unavailable_not_a_reason_to_sign_in() {
    let e = Env::new().await;
    for _ in 0..8 {
        e.vendor
            .lock()
            .unwrap()
            .forced
            .push_back((503, "down".into()));
    }
    let err = e.leaser.lease(&e.who, HALO).await.unwrap_err();
    assert!(matches!(err, LeaseError::Unavailable(_)), "{err}");
    let (state, _, _, has_token) = e.conn().await;
    assert_eq!((state.as_str(), has_token), ("connected", true));
}

#[tokio::test]
async fn five_transient_failures_in_a_row_ask_the_person_to_sign_in() {
    let e = Env::new().await;
    for _ in 0..60 {
        e.vendor
            .lock()
            .unwrap()
            .forced
            .push_back((503, "down".into()));
    }
    let r = e.refresher();
    for i in 1..=5 {
        e.make_due().await;
        r.tick(None).await;
        let (state, _, failures, _) = e.conn().await;
        if i < 5 {
            assert_eq!((state.as_str(), failures), ("connected", i), "after {i}");
        } else {
            assert_eq!(state, "needs_sign_in", "the fifth in a row ends it");
        }
    }
}

#[tokio::test]
async fn revoke_drops_the_token_and_a_later_lease_says_not_connected() {
    let e = Env::new().await;
    e.leaser.lease(&e.who, HALO).await.unwrap();
    e.store.revoke(&e.who, HALO).await.unwrap();
    let calls = e.calls();
    assert!(matches!(
        e.leaser.lease(&e.who, HALO).await,
        Err(LeaseError::NotConnected)
    ));
    assert_eq!(e.calls(), calls, "Halo is not asked");
    e.store
        .revoke(&e.who, HALO)
        .await
        .expect("revoking again is a quiet ok");
    e.store
        .revoke(&Subject::new(e.org, 999), HALO)
        .await
        .expect("so is revoking a person with no connection");
}

#[tokio::test]
async fn a_revoke_while_halo_is_answering_is_not_undone_by_the_answer() {
    let e = Env::new().await;
    e.vendor.lock().unwrap().delay_ms = 300;
    let (l, w) = (e.leaser.clone(), e.who);
    let lease = tokio::spawn(async move { l.lease(&w, HALO).await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    e.store.revoke(&e.who, HALO).await.unwrap();
    let _ = lease.await.unwrap();
    let (state, _, _, has_token) = e.conn().await;
    assert_eq!(
        (state.as_str(), has_token),
        ("revoked", false),
        "the answer did not bring the connection back"
    );
}

#[tokio::test]
async fn a_refusal_does_not_wipe_a_row_the_person_reconnected_meanwhile() {
    let e = Env::new().await;
    {
        let mut v = e.vendor.lock().unwrap();
        v.delay_ms = 300;
        v.forced
            .push_back((400, json!({"error": "invalid_grant"}).to_string()));
    }
    let (l, w) = (e.leaser.clone(), e.who);
    let lease = tokio::spawn(async move { l.lease(&w, HALO).await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    // The person signs in again while the old refresh token's refusal is on its way.
    e.store
        .put_refresh(
            &e.who,
            HALO,
            "rt-fake-new",
            &["read:tickets".into()],
            None,
            None,
        )
        .await
        .unwrap();
    let _ = lease.await.unwrap();
    let (state, _, _, has_token) = e.conn().await;
    assert_eq!(
        (state.as_str(), has_token),
        ("connected", true),
        "the new sign-in survives the old token's refusal"
    );
}

#[tokio::test]
async fn a_halo_that_never_answers_is_given_up_on_and_the_row_is_free_again() {
    let e = Env::with(|s| {
        s.with_refresh_timeout(Duration::from_millis(200))
            .with_retry_base(Duration::from_millis(5))
    })
    .await;
    e.vendor.lock().unwrap().delay_ms = 3000;
    let err = e.leaser.lease(&e.who, HALO).await.unwrap_err();
    assert!(matches!(err, LeaseError::Unavailable(_)), "{err}");
    e.vendor.lock().unwrap().delay_ms = 0;
    // The first attempt's refresh token was never spent (Halo never answered), so the next lease succeeds at once.
    e.leaser
        .lease(&e.who, HALO)
        .await
        .expect("the row was released");
}

#[tokio::test]
async fn an_absurd_lifetime_is_clamped_not_a_panic() {
    let e = Env::new().await;
    e.vendor.lock().unwrap().expires_in = i64::MAX / 2;
    let l = e.leaser.lease(&e.who, HALO).await.unwrap();
    assert!(
        l.expires_at <= chrono::Utc::now() + chrono::Duration::minutes(16),
        "the lease never outlives the 15-minute cap: {}",
        l.expires_at
    );
    let (state, _, _, _) = e.conn().await;
    assert_eq!(state, "connected");
}

#[tokio::test]
async fn a_paused_organization_gets_no_lease_and_no_refresh() {
    let e = Env::new().await;
    let mut tx = scope::begin(&e.db.pool, Scope::System).await.unwrap();
    sqlx::query("update hmcp.org set state = 'paused' where id = $1")
        .bind(e.org)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(matches!(
        e.leaser.lease(&e.who, HALO).await,
        Err(LeaseError::Unavailable(_))
    ));
    e.make_due().await;
    e.refresher().tick(None).await;
    assert_eq!(
        e.calls(),
        0,
        "Halo is never asked for a paused organization"
    );
}

#[tokio::test]
async fn the_refresher_stops_between_connections_when_told_to() {
    let e = Env::new().await;
    e.make_due().await;
    let (tx, rx) = tokio::sync::watch::channel(true);
    let r = e.refresher().tick(Some(&rx)).await;
    drop(tx);
    assert_eq!(
        (r.refreshed, e.calls()),
        (0, 0),
        "told to stop, it starts nothing new"
    );
    let r = e.refresher().tick(None).await;
    assert_eq!(
        r.refreshed, 1,
        "and picks the connection up when it runs again"
    );
}

// ---- Keys that fail, hang, panic, or change version ----------------------------------------------------------------------

use async_trait::async_trait;
use std::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, Ordering::SeqCst};

/// A wrapping key whose version a test can move, whose seals can fail or hang, and whose unseal can panic once.
struct TestKeys {
    inner: LocalKeys,
    version: AtomicU32,
    fail_wraps: AtomicU32,
    wrap_calls: AtomicU32,
    wrap_delay_ms: AtomicU64,
    panic_unwraps: AtomicI64,
}

impl TestKeys {
    fn new() -> Arc<TestKeys> {
        Arc::new(TestKeys {
            inner: LocalKeys::new(&"ab".repeat(32)).unwrap(),
            version: AtomicU32::new(1),
            fail_wraps: AtomicU32::new(0),
            wrap_calls: AtomicU32::new(0),
            wrap_delay_ms: AtomicU64::new(0),
            panic_unwraps: AtomicI64::new(0),
        })
    }
}

#[async_trait]
impl Keys for TestKeys {
    async fn wrap(&self, dek: &[u8]) -> anyhow::Result<Wrapped> {
        self.wrap_calls.fetch_add(1, SeqCst);
        let d = self.wrap_delay_ms.load(SeqCst);
        if d > 0 {
            tokio::time::sleep(Duration::from_millis(d)).await;
        }
        if self.fail_wraps.load(SeqCst) > 0 {
            self.fail_wraps.fetch_sub(1, SeqCst);
            anyhow::bail!("the key store is down");
        }
        let mut w = self.inner.wrap(dek).await?;
        w.kek_version = self.version.load(SeqCst).to_string();
        Ok(w)
    }
    async fn unwrap(&self, w: &Wrapped) -> anyhow::Result<zeroize::Zeroizing<Vec<u8>>> {
        if self.panic_unwraps.load(SeqCst) > 0 {
            self.panic_unwraps.fetch_sub(1, SeqCst);
            panic!("a bug in unwrapping");
        }
        self.inner.unwrap(w).await
    }
    async fn get_secret(&self, n: &str) -> anyhow::Result<Option<zeroize::Zeroizing<String>>> {
        self.inner.get_secret(n).await
    }
    async fn set_secret(&self, n: &str, v: &str) -> anyhow::Result<()> {
        self.inner.set_secret(n, v).await
    }
    async fn delete_secret(&self, n: &str) -> anyhow::Result<()> {
        self.inner.delete_secret(n).await
    }
}

fn fast_retry(s: Store) -> Store {
    s.with_retry_base(Duration::from_millis(5))
}

async fn lease_is_free(e: &Env) -> bool {
    let mut tx = scope::begin(&e.db.pool, Scope::Org(e.org)).await.unwrap();
    let held: bool = sqlx::query_scalar(
        "select bool_or(refresh_lease_until is not null) from hmcp.connection where org_id = $1",
    )
    .bind(e.org)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    !held
}

#[tokio::test]
async fn rewrap_all_moves_every_data_key_to_the_current_key_version_and_nothing_else_changes() {
    let keys = TestKeys::new();
    let e = Env::with_keys(keys.clone(), |s| s).await;
    let second = Subject::new(e.org, AGENT + 1);
    let mut tx = scope::begin(&e.db.pool, Scope::Org(e.org)).await.unwrap();
    sqlx::query("insert into hmcp.person (org_id, halo_agent_id, name) values ($1, $2, 'q')")
        .bind(e.org)
        .bind(AGENT + 1)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    e.store
        .put_refresh(&second, HALO, "rt-fake-0", &[], None, None)
        .await
        .unwrap();
    let read = |agent: i64| {
        let (pool, org) = (e.db.pool.clone(), e.org);
        async move {
            let mut tx = scope::begin(&pool, Scope::Org(org)).await.unwrap();
            let r: (Vec<u8>, Vec<u8>, Vec<u8>, String) = sqlx::query_as("select token_ciphertext, token_nonce, wrapped_dek, kek_version from hmcp.connection where org_id = $1 and agent_id = $2")
                .bind(org).bind(agent).fetch_one(&mut *tx).await.unwrap();
            tx.commit().await.unwrap();
            r
        }
    };
    let before = read(AGENT).await;
    assert_eq!(e.store.rewrap_all().await.unwrap(), 0, "already current");
    keys.version.store(2, SeqCst);
    assert_eq!(e.store.rewrap_all().await.unwrap(), 2);
    let after = read(AGENT).await;
    assert_eq!(
        (&after.0, &after.1),
        (&before.0, &before.1),
        "the ciphertext and nonce are untouched"
    );
    assert_ne!(after.2, before.2, "the data key was wrapped again");
    assert_eq!(after.3, "2");
    assert_eq!(
        e.store.rewrap_all().await.unwrap(),
        0,
        "a second run has nothing to do"
    );
    e.leaser
        .lease(&e.who, HALO)
        .await
        .expect("the rewrapped row still opens");
}

#[tokio::test]
async fn an_outage_of_the_wrapping_key_after_halo_rotated_is_retried_and_the_new_token_kept() {
    let keys = TestKeys::new();
    let e = Env::with_keys(keys.clone(), fast_retry).await;
    keys.fail_wraps.store(3, SeqCst);
    let l = e
        .leaser
        .lease(&e.who, HALO)
        .await
        .expect("three failed seals, then it is sealed and stored");
    assert_eq!(&*l.access_token, "at-fake-1");
    assert_eq!(
        e.calls(),
        1,
        "Halo was asked once: the retries re-seal the token in hand, they don't spend it again"
    );
    e.store.cache_drop_org(e.org);
    e.leaser
        .lease(&e.who, HALO)
        .await
        .expect("the stored token is the rotated one (this fake refuses the old one)");
    assert_eq!(e.conn().await.0, "connected");
}

#[tokio::test]
async fn an_outage_that_outlasts_the_retries_says_so_and_never_marks_the_person_for_sign_in() {
    let keys = TestKeys::new();
    let e = Env::with_keys(keys.clone(), fast_retry).await;
    keys.fail_wraps.store(1000, SeqCst);
    let before = keys.wrap_calls.load(SeqCst);
    let err = e.leaser.lease(&e.who, HALO).await.unwrap_err();
    assert!(matches!(err, LeaseError::Unavailable(_)), "{err:?}");
    assert_eq!(
        keys.wrap_calls.load(SeqCst) - before,
        5,
        "five tries, then it stops"
    );
    let (state, _, _, has_token) = e.conn().await;
    assert_eq!(
        (state.as_str(), has_token),
        ("connected", true),
        "our outage isn't the person's fault"
    );
    assert!(lease_is_free(&e).await);
}

#[tokio::test]
async fn a_hung_wrapping_key_is_cut_off_at_the_write_budget_and_the_row_released() {
    let keys = TestKeys::new();
    let e = Env::with_keys(keys.clone(), |s| {
        s.with_write_budget(Duration::from_millis(700))
            .with_retry_base(Duration::from_millis(5))
    })
    .await;
    keys.wrap_delay_ms.store(60_000, SeqCst);
    let t = std::time::Instant::now();
    let err = e.leaser.lease(&e.who, HALO).await.unwrap_err();
    assert!(matches!(err, LeaseError::Unavailable(_)), "{err:?}");
    assert!(
        t.elapsed() < Duration::from_secs(5),
        "cut off at the budget, not after 60 s: {:?}",
        t.elapsed()
    );
    assert!(lease_is_free(&e).await, "the lease was given back");
    assert_eq!(e.conn().await.0, "connected");
}

#[tokio::test]
async fn a_connection_that_panics_is_skipped_and_the_refresher_goes_on_with_the_others() {
    let keys = TestKeys::new();
    let e = Env::with_keys(keys.clone(), |s| s).await;
    e.vendor.lock().unwrap().send_no_new_refresh = true; // both people hold the same, still-valid token
    let other = Subject::new(e.org, AGENT + 1);
    let mut tx = scope::begin(&e.db.pool, Scope::Org(e.org)).await.unwrap();
    sqlx::query("insert into hmcp.person (org_id, halo_agent_id, name) values ($1, $2, 'q')")
        .bind(e.org)
        .bind(AGENT + 1)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    e.store
        .put_refresh(&other, HALO, "rt-fake-0", &[], None, None)
        .await
        .unwrap();
    let mut tx = scope::begin(&e.db.pool, Scope::Org(e.org)).await.unwrap();
    sqlx::query("update hmcp.connection set next_refresh_at = now() - interval '1 minute' where org_id = $1").bind(e.org).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    keys.panic_unwraps.store(1, SeqCst);
    let r = e.refresher();
    let rep = r.tick(None).await;
    assert_eq!(
        (rep.refreshed, rep.panicked),
        (1, 1),
        "one renewal panicked, the other still happened: {rep:?}"
    );
    assert_eq!(e.calls(), 1, "the second connection reached Halo");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        lease_is_free(&e).await,
        "the panicking renewal gave its lease back"
    );
    assert_eq!(
        e.conn().await.0,
        "connected",
        "nobody signs in again because of our bug"
    );
}

// ---- No token reaches a log or a Debug output ----------------------------------------------------------------------------

static LOG: std::sync::OnceLock<Arc<Mutex<Vec<u8>>>> = std::sync::OnceLock::new();

#[derive(Clone)]
struct Capture(Arc<Mutex<Vec<u8>>>);
impl std::io::Write for Capture {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn capture_logs() -> Arc<Mutex<Vec<u8>>> {
    LOG.get_or_init(|| {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let w = Capture(buf.clone());
        let _ = tracing_subscriber::fmt()
            .with_writer(move || w.clone())
            .with_max_level(tracing::Level::DEBUG)
            .try_init();
        buf
    })
    .clone()
}

#[tokio::test]
async fn no_token_reaches_a_log_an_error_or_a_debug_output() {
    let log = capture_logs();
    let e = Env::new().await;
    let mut shown: Vec<String> = vec![];
    let l = e.leaser.lease(&e.who, HALO).await.unwrap();
    shown.push(format!("{l:?}"));
    e.store.cache_drop_org(e.org);
    // Halo answering with the tokens echoed in its error text: a refusal and an outage.
    e.vendor.lock().unwrap().forced.push_back((
        503,
        r#"{"error":"server_error","error_description":"rt-leak-1 at-leak-2"}"#.into(),
    ));
    let t = e.leaser.lease(&e.who, HALO).await.unwrap_err();
    shown.push(format!("{t:?} {t}"));
    e.vendor.lock().unwrap().forced.push_back((
        400,
        r#"{"error":"invalid_grant","error_description":"token rt-leak-3 is bad"}"#.into(),
    ));
    e.store.cache_drop_org(e.org);
    let r = e.leaser.lease(&e.who, HALO).await.unwrap_err();
    shown.push(format!("{r:?} {r}"));
    shown.push(format!("{:?}", e.store.list(&e.who).await.unwrap()));
    shown.push(format!("{:?}", e.store.provider(e.org).await.unwrap()));
    e.store
        .put_refresh(&e.who, HALO, "rt-fake-0", &[], None, None)
        .await
        .unwrap();
    e.store.revoke(&e.who, HALO).await.unwrap();

    let mut secrets: Vec<String> = e.vendor.lock().unwrap().issued.clone();
    secrets.extend(
        [
            "test-secret-not-real",
            "rt-leak-1",
            "at-leak-2",
            "rt-leak-3",
        ]
        .map(String::from),
    );
    assert!(secrets.len() >= 6, "the run issued tokens: {secrets:?}");
    let logs = String::from_utf8_lossy(&log.lock().unwrap()).to_string();
    assert!(
        logs.len() > 100,
        "the capture saw the run's logs ({} bytes)",
        logs.len()
    );
    for s in &secrets {
        for (what, text) in shown
            .iter()
            .map(|t| ("output", t))
            .chain(std::iter::once(("logs", &logs)))
        {
            assert!(!text.contains(s.as_str()), "{s} leaked into {what}");
        }
    }
}
