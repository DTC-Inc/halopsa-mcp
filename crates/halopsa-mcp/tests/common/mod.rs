//! A fake Halo (two of them, one per organization), the server wired to a fresh database, and the helpers a sign-in walk needs.
#![allow(dead_code)]
use axum::body::Body;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{header, HeaderMap, Request, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get as route_get, post};
use axum::{Form, Json, Router};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use halopsa_mcp::halo::{HaloAgentCheck, HttpHalo};
use halopsa_mcp::{org, router, App, Local, Options};
use hmcp_platform::config::{Config, Env, KeysConfig};
use hmcp_platform::testing::TestDb;
use hmcp_store::{Leaser, Store};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;
use uuid::Uuid;

pub const CLIENT_ID: &str = "fake-halo-client";
pub const CLIENT_SECRET: &str = "fake-secret-for-tests-only";

// ---- The fake Halo ----------------------------------------------------------------------------------------------------

#[derive(Default)]
pub struct Inner {
    codes: HashMap<String, (i64, String, String)>,
    access: HashMap<String, i64>,
    refresh: HashMap<String, i64>,
    pub disabled: HashSet<i64>,
    pub refuse_refresh: bool,
    pub grant_client_credentials: bool,
    /// The token endpoint answers a client_credentials grant with invalid_client (a wrong secret), not unauthorized_client.
    pub reject_client: bool,
    /// Tickets come back with no workflow step.
    pub ticket_without_step: bool,
    pub no_refresh_token: bool,
    /// (method path, bearer token) of every API call.
    pub seen: Vec<(String, String)>,
    pub token_calls: Vec<String>,
    n: u64,
}

#[derive(Clone)]
pub struct Fake {
    pub inner: Arc<Mutex<Inner>>,
    pub base: String,
    pub name: &'static str,
}

fn bearer(h: &HeaderMap) -> String {
    h.get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or_default()
        .to_string()
}

impl Fake {
    pub async fn start(name: &'static str) -> Fake {
        let inner = Arc::new(Mutex::new(Inner::default()));
        let app = Router::new()
            .route("/auth/token", post(token))
            .route("/api/Agent/me", route_get(me))
            .route("/api/Tickets", route_get(tickets))
            .route("/api/Tickets/{id}", route_get(ticket))
            .route("/api/TicketType/{id}", route_get(ticket_type))
            .route("/api/Workflow/{id}", route_get(workflow))
            .with_state(inner.clone());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move {
            axum::serve(l, app).await.unwrap();
        });
        Fake { inner, base, name }
    }

    /// What Halo does once the person has signed in at its page: a code bound to the PKCE challenge and redirect it was asked for.
    pub fn issue_code(&self, agent: i64, challenge: &str, redirect: &str) -> String {
        let mut g = self.inner.lock().unwrap();
        g.n += 1;
        let code = format!("code{}-{}", self.name, g.n);
        g.codes.insert(
            code.clone(),
            (agent, challenge.to_string(), redirect.to_string()),
        );
        code
    }
    pub fn seen(&self) -> Vec<(String, String)> {
        self.inner.lock().unwrap().seen.clone()
    }
    pub fn with<R>(&self, f: impl FnOnce(&mut Inner) -> R) -> R {
        f(&mut self.inner.lock().unwrap())
    }
}

fn issue(g: &mut Inner, agent: i64) -> Value {
    g.n += 1;
    let (at, rt) = (format!("at-{}", g.n), format!("rt-{}", g.n));
    g.access.insert(at.clone(), agent);
    g.refresh.insert(rt.clone(), agent);
    let mut v = json!({"access_token": at, "token_type": "Bearer", "expires_in": 3600, "scope": "read:tickets read:agents offline_access"});
    if !g.no_refresh_token {
        v["refresh_token"] = json!(rt);
    }
    v
}

async fn token(
    State(s): State<Arc<Mutex<Inner>>>,
    axum::extract::RawQuery(_q): axum::extract::RawQuery,
    Form(f): Form<HashMap<String, String>>,
) -> axum::response::Response {
    let mut g = s.lock().unwrap();
    let grant = f.get("grant_type").cloned().unwrap_or_default();
    g.token_calls.push(grant.clone());
    if f.get("client_id").map(String::as_str) != Some(CLIENT_ID)
        || f.get("client_secret").map(String::as_str) != Some(CLIENT_SECRET)
    {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "invalid_client"})),
        )
            .into_response();
    }
    let bad = |e: &str| (StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response();
    match grant.as_str() {
        "authorization_code" => {
            let Some((agent, challenge, redirect)) = f.get("code").and_then(|c| g.codes.remove(c))
            else {
                return bad("invalid_grant");
            };
            if f.get("redirect_uri") != Some(&redirect) {
                return bad("invalid_grant");
            }
            let verifier = f.get("code_verifier").cloned().unwrap_or_default();
            if B64.encode(Sha256::digest(verifier.as_bytes())) != challenge {
                return bad("invalid_grant");
            }
            Json(issue(&mut g, agent)).into_response()
        }
        "refresh_token" => {
            if g.refuse_refresh {
                return bad("invalid_grant");
            }
            let Some(agent) = f.get("refresh_token").and_then(|r| g.refresh.remove(r)) else {
                return bad("invalid_grant");
            };
            Json(issue(&mut g, agent)).into_response()
        }
        "client_credentials" => {
            if g.grant_client_credentials {
                Json(json!({"access_token": "app-token", "expires_in": 3600})).into_response()
            } else if g.reject_client {
                bad("invalid_client")
            } else {
                bad("unauthorized_client")
            }
        }
        _ => bad("unsupported_grant_type"),
    }
}

#[allow(clippy::result_large_err)]
fn who(g: &mut Inner, path: &str, h: &HeaderMap) -> Result<i64, axum::response::Response> {
    let t = bearer(h);
    g.seen.push((path.to_string(), t.clone()));
    g.access
        .get(&t)
        .copied()
        .ok_or_else(|| StatusCode::UNAUTHORIZED.into_response())
}

async fn me(State(s): State<Arc<Mutex<Inner>>>, h: HeaderMap) -> axum::response::Response {
    let mut g = s.lock().unwrap();
    match who(&mut g, "/api/Agent/me", &h) {
        Ok(a) => Json(json!({"id": a, "name": format!("Agent {a}"), "emailaddress": format!("agent{a}@example.test"), "inactive": g.disabled.contains(&a)})).into_response(),
        Err(r) => r,
    }
}

async fn tickets(
    State(s): State<Arc<Mutex<Inner>>>,
    axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
    h: HeaderMap,
) -> axum::response::Response {
    let mut g = s.lock().unwrap();
    // Like Halo: without pageinate=true there is no paging, and a broad search returns everything (here: too much).
    if q.get("pageinate").map(String::as_str) != Some("true") {
        return (StatusCode::PAYLOAD_TOO_LARGE, "no paging asked for").into_response();
    }
    match who(&mut g, "/api/Tickets", &h) {
        Ok(_) => Json(json!({"record_count": 1, "tickets": [{"id": 1, "summary": "Printer on fire", "status_name": "Open", "client_name": "Acme", "agent_name": "Ada", "tickettype_id": 7, "workflow_step": 2, "secret_custom_field": "never shown"}]})).into_response(),
        Err(r) => r,
    }
}

async fn ticket(
    State(s): State<Arc<Mutex<Inner>>>,
    Path(id): Path<i64>,
    h: HeaderMap,
) -> axum::response::Response {
    let mut g = s.lock().unwrap();
    match who(&mut g, &format!("/api/Tickets/{id}"), &h) {
        Ok(_) => {
            let mut t = json!({"id": id, "summary": "Printer on fire", "status_name": "Open", "tickettype_id": 7, "workflow_step": 2, "details": "ticket body text"});
            if g.ticket_without_step {
                t.as_object_mut().unwrap().remove("workflow_step");
            }
            Json(t).into_response()
        }
        Err(r) => r,
    }
}

async fn ticket_type(
    State(s): State<Arc<Mutex<Inner>>>,
    Path(id): Path<i64>,
    h: HeaderMap,
) -> axum::response::Response {
    let mut g = s.lock().unwrap();
    match who(&mut g, &format!("/api/TicketType/{id}"), &h) {
        Ok(_) => Json(json!({"id": id, "workflow_id": 3})).into_response(),
        Err(r) => r,
    }
}

async fn workflow(
    State(s): State<Arc<Mutex<Inner>>>,
    Path(id): Path<i64>,
    h: HeaderMap,
) -> axum::response::Response {
    let mut g = s.lock().unwrap();
    match who(&mut g, &format!("/api/Workflow/{id}"), &h) {
        Ok(_) => Json(json!({"id": id, "steps": [
            {"id": 2, "name": "Triage", "actions": [
                {"id": 11, "action_name": "Escalate", "start_step": 2, "end_step": 3, "agentaction": 1, "action_outcome": "Escalated"},
                {"id": 12, "action_name": "Hidden from agents", "start_step": 2, "end_step": 4, "agentaction": 0},
                {"id": 13, "action_name": "Other step", "start_step": 5, "end_step": 6, "agentaction": 1}]}]})).into_response(),
        Err(r) => r,
    }
}

// ---- The server under test --------------------------------------------------------------------------------------------

pub struct Harness {
    pub db: TestDb,
    pub app: App,
    pub store: Arc<Store>,
    pub a: Fake,
    pub b: Fake,
    pub org_a: Uuid,
    pub org_b: Uuid,
}

pub const PUBLIC: &str = "http://halo-mcp.test";

pub async fn harness_with(opts: Options) -> Harness {
    let db = TestDb::new().await;
    let cfg = Config {
        env: Env::Dev,
        public_addr: "127.0.0.1:0".parse().unwrap(),
        public_url: PUBLIC.into(),
        database_url: zeroize::Zeroizing::new(db.url.clone()),
        keys: KeysConfig::Local {
            kek_hex: zeroize::Zeroizing::new("ab".repeat(32)),
            secrets_file: None,
        },
        trusted_proxy_hops: Some(0),
        family_ttl_hours: 168,
    };
    let p = hmcp_platform::state(cfg, db.pool.clone()).unwrap();
    let halo: Arc<dyn halopsa_mcp::halo::HaloApi> = Arc::new(HttpHalo);
    let check = Arc::new(HaloAgentCheck {
        db: db.pool.clone(),
        halo: halo.clone(),
    });
    let store = Arc::new(Store::new(db.pool.clone(), p.keys.clone()).with_agent_check(check));
    let leaser = Arc::new(Leaser::new(store.clone(), p.http.clone()));
    let app = App {
        p: p.clone(),
        store: store.clone(),
        leaser,
        halo,
        local: Local::new(opts),
    };
    let (a, b) = (Fake::start("a").await, Fake::start("b").await);
    let mk = |slug: &str, f: &Fake| org::NewOrg {
        slug: slug.into(),
        name: format!("Org {slug}"),
        base_url: f.base.clone(),
        tenant: String::new(),
        client_id: CLIENT_ID.into(),
        scope: org::DEFAULT_SCOPE.into(),
        approve_on_premise: true,
        approve_custom_domain: false,
    };
    let org_a = org::add(&db.pool, &*p.keys, &p.http, &mk("alpha", &a), CLIENT_SECRET)
        .await
        .unwrap();
    let org_b = org::add(&db.pool, &*p.keys, &p.http, &mk("bravo", &b), CLIENT_SECRET)
        .await
        .unwrap();
    Harness {
        db,
        app,
        store,
        a,
        b,
        org_a,
        org_b,
    }
}

pub async fn harness() -> Harness {
    harness_with(Options {
        register_per_ip_hour: 10_000,
        register_per_org_hour: 10_000,
        register_global_hour: 10_000,
        authorize_per_minute: 10_000,
        token_per_minute: 10_000,
        ..Options::default()
    })
    .await
}

impl Harness {
    pub fn router(&self) -> Router {
        router(self.app.clone())
    }
    pub fn fake(&self, slug: &str) -> &Fake {
        if slug == "alpha" {
            &self.a
        } else {
            &self.b
        }
    }
    pub fn org(&self, slug: &str) -> Uuid {
        if slug == "alpha" {
            self.org_a
        } else {
            self.org_b
        }
    }
}

pub struct Resp {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}
impl Resp {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    pub fn location(&self) -> Option<url::Url> {
        self.headers
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|l| url::Url::parse(l).ok())
    }
    /// `name=value` of every Set-Cookie, ready to send back as a Cookie header.
    pub fn cookies(&self) -> Vec<String> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .filter(|c| !c.contains("Max-Age=0"))
            .filter_map(|c| c.split(';').next())
            .map(str::to_string)
            .collect()
    }
}

pub async fn send(r: &Router, mut req: Request<Body>) -> Resp {
    if req.extensions().get::<ConnectInfo<SocketAddr>>().is_none() {
        req.extensions_mut().insert(ConnectInfo(
            "203.0.113.9:4000".parse::<SocketAddr>().unwrap(),
        ));
    }
    let resp = r.clone().oneshot(req).await.unwrap();
    let (parts, body) = resp.into_parts();
    Resp {
        status: parts.status,
        headers: parts.headers,
        body: body.collect().await.unwrap().to_bytes().to_vec(),
    }
}

pub fn get(path: &str, cookies: &[String]) -> Request<Body> {
    let mut b = Request::builder().method("GET").uri(path);
    if !cookies.is_empty() {
        b = b.header(header::COOKIE, cookies.join("; "));
    }
    b.body(Body::empty()).unwrap()
}

pub fn post_form(path: &str, fields: &[(&str, &str)], cookies: &[String]) -> Request<Body> {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields)
        .finish();
    let mut b = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if !cookies.is_empty() {
        b = b.header(header::COOKIE, cookies.join("; "));
    }
    b.body(Body::from(body)).unwrap()
}

pub fn post_json(path: &str, body: &Value, bearer: Option<&str>) -> Request<Body> {
    let mut b = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(t) = bearer {
        b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    b.body(Body::from(body.to_string())).unwrap()
}

pub const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
pub fn challenge() -> String {
    B64.encode(Sha256::digest(VERIFIER.as_bytes()))
}
pub const REDIRECT: &str = "https://client.example/cb";

pub async fn register(r: &Router, slug: &str) -> String {
    let resp = send(
        r,
        post_json(
            &format!("/o/{slug}/oauth/register"),
            &json!({"client_name": "Test Client", "redirect_uris": [REDIRECT]}),
            None,
        ),
    )
    .await;
    assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.text());
    resp.json()["client_id"].as_str().unwrap().to_string()
}

/// Everything a finished Halo sign-in leaves for the next step.
pub struct SignIn {
    pub callback: Resp,
    pub flow_cookies: Vec<String>,
    pub halo_state: String,
}

/// Starts the MCP authorize, plays Halo (it issues a code for `agent`), and makes the callback with the browser's cookies.
pub async fn authorize_and_callback(
    h: &Harness,
    slug: &str,
    client_id: &str,
    agent: i64,
) -> SignIn {
    let r = h.router();
    let q = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("response_type", "code"),
            ("client_id", client_id),
            ("redirect_uri", REDIRECT),
            ("state", "client-state-1"),
            ("code_challenge", challenge().as_str()),
            ("code_challenge_method", "S256"),
        ])
        .finish();
    let a = send(&r, get(&format!("/o/{slug}/oauth/authorize?{q}"), &[])).await;
    assert_eq!(a.status, StatusCode::FOUND, "{}", a.text());
    let loc = a.location().unwrap();
    assert!(
        loc.as_str()
            .starts_with(&format!("{}/auth/authorize", h.fake(slug).base)),
        "Halo's own authorize page: {loc}"
    );
    let pairs: HashMap<String, String> = loc.query_pairs().into_owned().collect();
    assert_eq!(pairs["code_challenge_method"], "S256");
    assert_eq!(
        pairs["redirect_uri"],
        format!("{PUBLIC}/o/{slug}/halo/callback")
    );
    assert!(
        !pairs["scope"].split(' ').any(|s| s == "all"),
        "never the `all` scope"
    );
    let code = h
        .fake(slug)
        .issue_code(agent, &pairs["code_challenge"], &pairs["redirect_uri"]);
    let flow_cookies = a.cookies();
    assert!(
        !flow_cookies.is_empty(),
        "a flow cookie binds the sign-in to the browser"
    );
    let cb = send(
        &r,
        get(
            &format!(
                "/o/{slug}/halo/callback?code={code}&state={}",
                url::form_urlencoded::byte_serialize(pairs["state"].as_bytes()).collect::<String>()
            ),
            &flow_cookies,
        ),
    )
    .await;
    SignIn {
        callback: cb,
        flow_cookies,
        halo_state: pairs["state"].clone(),
    }
}

/// The whole way to MCP tokens: authorize, Halo, consent, token. Returns (access, refresh, client_id).
pub async fn full_sign_in(h: &Harness, slug: &str, agent: i64) -> (String, String, String) {
    let client_id = register(&h.router(), slug).await;
    let (a, rf) = sign_in_with_client(h, slug, agent, &client_id).await;
    (a, rf, client_id)
}

pub async fn sign_in_with_client(
    h: &Harness,
    slug: &str,
    agent: i64,
    client_id: &str,
) -> (String, String) {
    let r = h.router();
    let s = authorize_and_callback(h, slug, client_id, agent).await;
    let code_url = if s.callback.status == StatusCode::OK {
        // The consent page: the person says yes, in the same browser.
        let page = s.callback.text();
        let ticket = page
            .split("name=\"ticket\" value=\"")
            .nth(1)
            .and_then(|r| r.split('"').next())
            .expect("a consent ticket")
            .to_string();
        let mut cookies = s.callback.cookies();
        cookies.extend(s.flow_cookies.iter().cloned());
        let c = send(
            &r,
            post_form(
                &format!("/o/{slug}/oauth/authorize/consent"),
                &[("ticket", &ticket), ("decision", "allow")],
                &cookies,
            ),
        )
        .await;
        assert_eq!(c.status, StatusCode::FOUND, "{}", c.text());
        c.location().unwrap()
    } else {
        assert_eq!(
            s.callback.status,
            StatusCode::FOUND,
            "{}",
            s.callback.text()
        );
        s.callback.location().unwrap()
    };
    let q: HashMap<String, String> = code_url.query_pairs().into_owned().collect();
    assert_eq!(q["state"], "client-state-1");
    assert_eq!(q["iss"], format!("{PUBLIC}/o/{slug}"));
    let t = send(
        &r,
        post_form(
            &format!("/o/{slug}/oauth/token"),
            &[
                ("grant_type", "authorization_code"),
                ("code", &q["code"]),
                ("redirect_uri", REDIRECT),
                ("code_verifier", VERIFIER),
                ("client_id", client_id),
            ],
            &[],
        ),
    )
    .await;
    assert_eq!(t.status, StatusCode::OK, "{}", t.text());
    let j = t.json();
    (
        j["access_token"].as_str().unwrap().to_string(),
        j["refresh_token"].as_str().unwrap().to_string(),
    )
}

pub async fn call_tool(r: &Router, slug: &str, token: &str, name: &str, args: Value) -> Resp {
    send(r, post_json(&format!("/o/{slug}/mcp"), &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}}), Some(token))).await
}

pub fn tool_text(r: &Resp) -> Value {
    let j = r.json();
    assert!(j["error"].is_null(), "{j}");
    assert_eq!(j["result"]["isError"], false, "{j}");
    serde_json::from_str(j["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
}
