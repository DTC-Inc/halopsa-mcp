//! The leaser and the refresher against a fake Halo token endpoint on 127.0.0.1 and a real Postgres: one refresh at a time, a
//! rotated refresh token is never lost, a refusal ends the sign-in and a hiccup does not, a hung Halo frees the row, a revoke is
//! not undone by an answer in flight. Carried over from dtc-mcp's store and rotation suites (eba832c), for (org, agent) keys.
//! Needs TEST_DATABASE_URL (the tests fail, not skip, without it). Every token and secret here is an obviously fake value.
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Form, Json, Router};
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
    if !g.send_no_new_refresh {
        g.current_refresh = format!("rt-fake-{}", g.n);
        body["refresh_token"] = json!(g.current_refresh);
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
        let keys = local_keys();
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
