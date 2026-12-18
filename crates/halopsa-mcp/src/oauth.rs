//! The server as an OAuth 2.1 authorization server for MCP clients, per organization, with the person's own Halo sign-in behind it.
//!
//! `/o/<slug>/oauth/register` (dynamic client registration), `/o/<slug>/oauth/authorize` (sends the person to their organization's
//! Halo), `/o/<slug>/halo/callback` (Halo sends them back; then their first yes for this client), `/o/<slug>/oauth/token`
//! (authorization code with PKCE, and refresh with rotation). Public clients only, PKCE S256 required, redirect URIs matched exactly.
//!
//! Every route reads the organization from its path and runs every query under that organization's scope, so a row of another
//! organization is not found. Nothing is looked up before the organization is known except the slug itself (`hmcp.org_resolve`).
use crate::halo::{self, HaloError};
use crate::purge::purge_if_due;
use crate::ratelimit::ClientIp;
use crate::token::{self, Who};
use crate::{issuer, resource_url, App};
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, LOCATION, ORIGIN,
    REFERRER_POLICY, RETRY_AFTER, SET_COOKIE, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use hmcp_platform::audit::{self, ActorKind, Event};
use hmcp_platform::scope::{self, Scope};
use hmcp_store::{OrgRow, Subject};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use uuid::Uuid;

const HALO: &str = hmcp_store::HALO;
const FLOW_COOKIE_SECONDS: u32 = 600;

// ---- Helpers ----------------------------------------------------------------------------------------------------------

fn no_store(mut r: Response) -> Response {
    r.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r.headers_mut()
        .insert("pragma", HeaderValue::from_static("no-cache"));
    r
}

fn oauth_error(status: StatusCode, error: &str, desc: &str) -> Response {
    no_store(
        (
            status,
            Json(json!({"error": error, "error_description": desc})),
        )
            .into_response(),
    )
}

fn server_error(e: impl std::fmt::Display) -> Response {
    tracing::error!(error = %e, "oauth database error");
    oauth_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "server_error",
        "the server's database failed; try again",
    )
}

fn page_error(status: StatusCode, msg: &str) -> Response {
    no_store(
        (
            status,
            Json(json!({"error": "invalid_request", "error_description": msg})),
        )
            .into_response(),
    )
}

fn not_found() -> Response {
    no_store((StatusCode::NOT_FOUND, Json(json!({"error": "not_found"}))).into_response())
}

fn form(body: &[u8]) -> HashMap<String, String> {
    url::form_urlencoded::parse(body).into_owned().collect()
}
fn is_verifier(v: &str) -> bool {
    (43..=128).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
}
fn is_challenge(c: &str) -> bool {
    c.len() == 43
        && c.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
fn pkce_ok(verifier: &str, challenge: &str) -> bool {
    is_verifier(verifier) && B64.encode(Sha256::digest(verifier.as_bytes())) == challenge
}

/// The organization of a path, active, with its full row; `None` for an unknown slug and for a paused organization alike.
pub(crate) async fn org_ctx(app: &App, slug: &str) -> Result<Option<OrgRow>, sqlx::Error> {
    let Some(r) = app.store.org_by_slug(slug).await.map_err(|e| {
        tracing::error!(error = %format!("{e:#}"), "slug lookup failed");
        sqlx::Error::PoolClosed
    })?
    else {
        return Ok(None);
    };
    if r.state != "active" {
        return Ok(None);
    }
    Ok(app
        .store
        .org(r.id)
        .await
        .map_err(|e| {
            tracing::error!(error = %format!("{e:#}"), "org read failed");
            sqlx::Error::PoolClosed
        })?
        .filter(|o| o.state == "active"))
}

macro_rules! org_or_404 {
    ($app:expr, $slug:expr) => {
        match org_ctx(&$app, &$slug).await {
            Ok(Some(o)) => o,
            Ok(None) => return not_found(),
            Err(_) => return server_error("organization lookup"),
        }
    };
}

pub(crate) async fn audit_event(
    app: &App,
    org: Uuid,
    actor: &str,
    action: &str,
    target: Option<&str>,
    detail: Value,
) {
    if let Err(e) = audit::record(
        &app.p.db,
        Event {
            org: Some(org),
            actor,
            actor_kind: ActorKind::Person,
            action,
            target,
            detail,
            request_id: None,
        },
    )
    .await
    {
        tracing::error!(error = %e, action, "audit write failed");
    }
}

fn cookie_name(prefix: &str, tag: &str, secure: bool) -> String {
    if secure {
        format!("__Host-{prefix}_{tag}")
    } else {
        format!("{prefix}_{tag}")
    }
}
fn cookie_set(name: &str, value: &str, secure: bool) -> String {
    format!(
        "{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={FLOW_COOKIE_SECONDS}{}",
        if secure { "; Secure" } else { "" }
    )
}
fn cookie_clear(name: &str, secure: bool) -> String {
    format!(
        "{name}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{}",
        if secure { "; Secure" } else { "" }
    )
}
fn tag(s: &str) -> String {
    hex::encode(&Sha256::digest(s.as_bytes())[..4])
}
fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|p| p.trim().split_once('='))
        .filter(|(k, _)| *k == name)
        .map(|(_, v)| v.to_string())
        // Two cookies of the same name (one planted from a sibling name, say) are no cookie: nothing is guessed about which is ours.
        .try_fold(
            None,
            |seen: Option<String>, v| {
                if seen.is_some() {
                    Err(())
                } else {
                    Ok(Some(v))
                }
            },
        )
        .unwrap_or(None)
}
fn cookie_matches(stored: &[u8], presented: Option<&str>) -> bool {
    presented.is_some_and(|v| !v.is_empty() && token::sha256(v.as_bytes()) == stored)
}

fn redirect_to(url: &str) -> Response {
    let mut r = no_store(StatusCode::FOUND.into_response());
    if let Ok(v) = HeaderValue::from_str(url) {
        r.headers_mut().insert(LOCATION, v);
    }
    r.headers_mut()
        .insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    r
}

fn back_to_client(redirect_uri: &str, iss: &str, params: &[(&str, &str)]) -> Response {
    let Ok(mut u) = url::Url::parse(redirect_uri) else {
        return page_error(
            StatusCode::BAD_REQUEST,
            "the registered redirect URI is unusable",
        );
    };
    {
        let mut q = u.query_pairs_mut();
        for (k, v) in params {
            q.append_pair(k, v);
        }
        q.append_pair("iss", iss);
    }
    redirect_to(u.as_str())
}

fn denied(redirect_uri: &str, iss: &str, error: &str, desc: &str, state: Option<&str>) -> Response {
    let mut p = vec![("error", error), ("error_description", desc)];
    if let Some(s) = state {
        p.push(("state", s));
    }
    back_to_client(redirect_uri, iss, &p)
}

fn with_cookie(mut r: Response, cookie: &str) -> Response {
    if let Ok(v) = HeaderValue::from_str(cookie) {
        r.headers_mut().append(SET_COOKIE, v);
    }
    r
}

// ---- Metadata ---------------------------------------------------------------------------------------------------------

pub async fn resource_metadata(State(app): State<App>, Path(slug): Path<String>) -> Response {
    let org = org_or_404!(app, slug);
    let base = &app.p.cfg.public_url;
    Json(json!({
        "resource": resource_url(base, &org.slug),
        "authorization_servers": [issuer(base, &org.slug)],
        "bearer_methods_supported": ["header"],
        "resource_name": format!("HaloPSA ({})", org.name),
    }))
    .into_response()
}

pub async fn server_metadata(State(app): State<App>, Path(slug): Path<String>) -> Response {
    let org = org_or_404!(app, slug);
    let iss = issuer(&app.p.cfg.public_url, &org.slug);
    Json(json!({
        "issuer": iss,
        "authorization_endpoint": format!("{iss}/oauth/authorize"),
        "token_endpoint": format!("{iss}/oauth/token"),
        "registration_endpoint": format!("{iss}/oauth/register"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "authorization_response_iss_parameter_supported": true,
    }))
    .into_response()
}

// ---- Dynamic client registration --------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct RegisterReq {
    client_name: Option<String>,
    redirect_uris: Option<Vec<String>>,
    token_endpoint_auth_method: Option<String>,
    grant_types: Option<Vec<String>>,
    response_types: Option<Vec<String>>,
}

/// Only an https URL, or http on a loopback address (a native app's listener). No fragment, no credentials in the URL.
pub fn valid_redirect_uri(u: &str) -> bool {
    if u.len() > 2000 || u.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let Ok(url) = url::Url::parse(u) else {
        return false;
    };
    if url.fragment().is_some() || !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    match (url.scheme(), url.host()) {
        ("https", Some(_)) => true,
        ("http", Some(url::Host::Domain(d))) => d.eq_ignore_ascii_case("localhost"),
        ("http", Some(url::Host::Ipv4(ip))) => ip.is_loopback(),
        ("http", Some(url::Host::Ipv6(ip))) => ip.is_loopback(),
        _ => false,
    }
}

fn hosts_of(uris: &[String]) -> Vec<String> {
    let mut v: Vec<String> = uris
        .iter()
        .filter_map(|u| {
            url::Url::parse(u)
                .ok()
                .and_then(|u| u.host_str().map(|h| h.chars().take(255).collect()))
        })
        .collect();
    v.sort();
    v.dedup();
    v
}

pub async fn register(
    State(app): State<App>,
    Path(slug): Path<String>,
    ClientIp(ip): ClientIp,
    body: Bytes,
) -> Response {
    let org = org_or_404!(app, slug);
    let local = &app.local;
    // Limited per address, per organization and in total: each registration writes rows and an audit line.
    if !local.register_ip.allow(&ip)
        || !local.register_org.allow(&org.id.to_string())
        || !local.register_global.allow("all")
    {
        let mut r = oauth_error(
            StatusCode::TOO_MANY_REQUESTS,
            "invalid_client_metadata",
            "too many registrations; try again later",
        );
        r.headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from_static("3600"));
        return r;
    }
    let bad = |e: &str, d: &str| oauth_error(StatusCode::BAD_REQUEST, e, d);
    let Ok(req) = serde_json::from_slice::<RegisterReq>(&body) else {
        return bad("invalid_client_metadata", "send a JSON object");
    };
    let uris = req.redirect_uris.unwrap_or_default();
    if uris.is_empty() || uris.len() > 10 {
        return bad(
            "invalid_redirect_uri",
            "send between 1 and 10 redirect_uris",
        );
    }
    if let Some(u) = uris.iter().find(|u| !valid_redirect_uri(u)) {
        return bad("invalid_redirect_uri", &format!("redirect URI {u:?} must be https, or http on localhost, 127.0.0.1 or [::1], with no fragment"));
    }
    if req
        .token_endpoint_auth_method
        .as_deref()
        .is_some_and(|m| m != "none")
    {
        return bad(
            "invalid_client_metadata",
            "only public clients are supported (token_endpoint_auth_method none)",
        );
    }
    if req.grant_types.as_ref().is_some_and(|g| {
        g.iter()
            .any(|g| g != "authorization_code" && g != "refresh_token")
    }) {
        return bad(
            "invalid_client_metadata",
            "grant_types may only be authorization_code and refresh_token",
        );
    }
    if req
        .response_types
        .as_ref()
        .is_some_and(|r| r.iter().any(|r| r != "code"))
    {
        return bad("invalid_client_metadata", "response_types may only be code");
    }
    let name: String = req
        .client_name
        .unwrap_or_default()
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(100)
        .collect();
    let name = if name.is_empty() {
        "Unnamed app".to_string()
    } else {
        name
    };

    let db = &app.p.db;
    purge_if_due(db, local).await;
    let client_id = format!("mcpc-{}", Uuid::new_v4().simple());
    let r: Result<(), sqlx::Error> = async {
        let mut tx = scope::begin(db, Scope::Org(org.id)).await?;
        // Registrations nobody used in a day are dropped, so an open registration endpoint can't fill the table.
        sqlx::query("delete from hmcp.mcp_client c where c.org_id = $1 and created_at < now() - interval '1 day'
                     and not exists (select 1 from hmcp.mcp_grant g where g.org_id = c.org_id and g.client_id = c.client_id)
                     and not exists (select 1 from hmcp.mcp_token t where t.org_id = c.org_id and t.client_id = c.client_id)").bind(org.id).execute(&mut *tx).await?;
        let total: i64 = sqlx::query_scalar("select count(*) from hmcp.mcp_client where org_id = $1").bind(org.id).fetch_one(&mut *tx).await?;
        if total >= 2_000 { return Err(sqlx::Error::RowNotFound); }
        sqlx::query("insert into hmcp.mcp_client (client_id, org_id, client_name, redirect_uris) values ($1, $2, $3, $4)").bind(&client_id).bind(org.id).bind(&name).bind(&uris).execute(&mut *tx).await?;
        audit::record_in(&mut tx, Event { org: Some(org.id), actor: "server", actor_kind: ActorKind::System, action: "mcp.client_register", target: Some(&client_id), detail: json!({"redirect_hosts": hosts_of(&uris), "redirect_count": uris.len()}), request_id: None }).await?;
        tx.commit().await
    }.await;
    match r {
        Ok(()) => {}
        Err(sqlx::Error::RowNotFound) => {
            return oauth_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "too many registered clients; try again later",
            )
        }
        Err(e) => return server_error(e),
    }
    no_store((StatusCode::CREATED, Json(json!({
        "client_id": client_id, "client_name": name, "redirect_uris": uris,
        "token_endpoint_auth_method": "none", "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
    }))).into_response())
}

// ---- Authorize: out to the person's Halo -------------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct AuthorizeQuery {
    response_type: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    state: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    resource: Option<String>,
}

struct Client {
    name: String,
    redirect_uris: Vec<String>,
}

async fn load_client(
    db: &sqlx::PgPool,
    org: Uuid,
    id: &str,
) -> Result<Option<Client>, sqlx::Error> {
    let mut tx = scope::begin(db, Scope::Org(org)).await?;
    let row: Option<(String, Vec<String>)> = sqlx::query_as("select client_name, redirect_uris from hmcp.mcp_client where org_id = $1 and client_id = $2").bind(org).bind(id).fetch_optional(&mut *tx).await?;
    tx.commit().await?;
    Ok(row.map(|(name, redirect_uris)| Client {
        name,
        redirect_uris,
    }))
}

fn halo_callback_url(public: &str, slug: &str) -> String {
    format!("{}/halo/callback", issuer(public, slug))
}

pub async fn authorize(
    State(app): State<App>,
    Path(slug): Path<String>,
    ClientIp(ip): ClientIp,
    Query(q): Query<AuthorizeQuery>,
) -> Response {
    let org = org_or_404!(app, slug);
    let p = &app.p;
    if !app.local.authorize_limit.allow(&ip) {
        let mut r = page_error(
            StatusCode::TOO_MANY_REQUESTS,
            "too many sign-in attempts from this address; wait a minute",
        );
        r.headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from_static("60"));
        return r;
    }
    let iss = issuer(&p.cfg.public_url, &org.slug);
    let Some(client_id) = q.client_id.as_deref() else {
        return page_error(StatusCode::BAD_REQUEST, "client_id is missing");
    };
    let client = match load_client(&p.db, org.id, client_id).await {
        Ok(Some(c)) => c,
        Ok(None) => {
            return page_error(
                StatusCode::BAD_REQUEST,
                "unknown client_id; register the client first",
            )
        }
        Err(e) => return server_error(e),
    };
    let Some(redirect_uri) = q
        .redirect_uri
        .as_deref()
        .filter(|r| client.redirect_uris.iter().any(|u| u == r))
    else {
        return page_error(
            StatusCode::BAD_REQUEST,
            "redirect_uri must be exactly one the client registered",
        );
    };
    let state = q
        .state
        .as_deref()
        .filter(|s| !s.is_empty() && s.len() <= 2048);
    if q.response_type.as_deref() != Some("code") {
        return denied(
            redirect_uri,
            &iss,
            "unsupported_response_type",
            "response_type must be code",
            state,
        );
    }
    let Some(client_state) = state else {
        return denied(
            redirect_uri,
            &iss,
            "invalid_request",
            "state is required",
            None,
        );
    };
    let challenge = q.code_challenge.as_deref().unwrap_or_default();
    if q.code_challenge_method.as_deref() != Some("S256") || !is_challenge(challenge) {
        return denied(redirect_uri, &iss, "invalid_request", "PKCE is required: send code_challenge (S256, 43 characters) and code_challenge_method=S256", state);
    }
    let expected = resource_url(&p.cfg.public_url, &org.slug);
    if q.resource.as_deref().is_some_and(|r| r != expected) {
        return denied(
            redirect_uri,
            &iss,
            "invalid_target",
            &format!("resource must be {expected}"),
            state,
        );
    }

    // The person signs in at their organization's Halo. Our state, our PKCE verifier and a browser cookie ride with the request.
    let provider = match app.store.provider(org.id).await {
        Ok(p) => p,
        Err(e) => {
            tracing::error!(error = %format!("{e:#}"), org = %org.slug, "no Halo provider for sign-in");
            return oauth_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "this organization's Halo sign-in isn't set up right now",
            );
        }
    };
    let halo_state = hmcp_oauth::new_state();
    let verifier = hmcp_oauth::new_verifier();
    let nonce = token::random_token();
    let r: Result<(), sqlx::Error> = async {
        let mut tx = scope::begin(&p.db, Scope::Org(org.id)).await?;
        sqlx::query("insert into hmcp.halo_login (state_hash, org_id, verifier, browser_hash, client_id, redirect_uri, code_challenge, client_state, resource, expires_at)
                     values ($1, $2, $3, $4, $5, $6, $7, $8, $9, now() + interval '10 minutes')")
            .bind(token::hash(&halo_state)).bind(org.id).bind(verifier.as_str()).bind(token::hash(&nonce)).bind(client_id).bind(redirect_uri).bind(challenge).bind(client_state).bind(q.resource.as_deref())
            .execute(&mut *tx).await?;
        tx.commit().await
    }.await;
    if let Err(e) = r {
        return server_error(e);
    }
    purge_if_due(&p.db, &app.local).await;
    let url = match hmcp_oauth::authorize_url(
        &provider,
        &halo_callback_url(&p.cfg.public_url, &org.slug),
        &halo_state,
        Some(&hmcp_oauth::challenge_for(&verifier)),
    ) {
        Ok(u) => u,
        Err(e) => {
            tracing::error!(error = %e, "authorize url");
            return oauth_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "this organization's Halo address is refused",
            );
        }
    };
    let cookie = cookie_set(
        &cookie_name("hmcp_flow", &tag(&halo_state), p.cfg.secure_cookies()),
        &nonce,
        p.cfg.secure_cookies(),
    );
    with_cookie(redirect_to(url.as_str()), &cookie)
}

// ---- The way back from Halo, and the person's first yes ------------------------------------------------------------------

#[derive(Deserialize)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

type LoginRow = (
    String,
    Vec<u8>,
    String,
    String,
    String,
    String,
    Option<String>,
);

pub async fn halo_callback(
    State(app): State<App>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let org = org_or_404!(app, slug);
    let p = &app.p;
    let secure = p.cfg.secure_cookies();
    let Some(state) = q
        .state
        .as_deref()
        .filter(|s| !s.is_empty() && s.len() <= 512)
    else {
        return page_error(StatusCode::BAD_REQUEST, "state is missing");
    };
    // Spend the state first, under THIS organization's scope: a state started at another organization's path isn't found, and a
    // second use finds nothing. Everything after this point is refused or finished; none of it can be retried with the same state.
    let row: Result<Option<LoginRow>, sqlx::Error> = async {
        let mut tx = scope::begin(&p.db, Scope::Org(org.id)).await?;
        let r = sqlx::query_as("delete from hmcp.halo_login where org_id = $1 and state_hash = $2 and expires_at > now() returning verifier, browser_hash, client_id, redirect_uri, code_challenge, client_state, resource")
            .bind(org.id).bind(token::hash(state)).fetch_optional(&mut *tx).await?;
        tx.commit().await?;
        Ok(r)
    }.await;
    let clear = cookie_clear(&cookie_name("hmcp_flow", &tag(state), secure), secure);
    let Some((verifier, browser_hash, client_id, redirect_uri, challenge, client_state, resource)) =
        (match row {
            Ok(r) => r,
            Err(e) => return server_error(e),
        })
    else {
        return with_cookie(page_error(StatusCode::BAD_REQUEST, "that sign-in expired or was already used; start the connection again from your app"), &clear);
    };
    let iss = issuer(&p.cfg.public_url, &org.slug);
    // A sign-in belongs to the browser that began it: a callback without that browser's cookie is refused before Halo is asked anything.
    if !cookie_matches(
        &browser_hash,
        cookie_value(&headers, &cookie_name("hmcp_flow", &tag(state), secure)).as_deref(),
    ) {
        audit_event(
            &app,
            org.id,
            "server",
            "halo.sign_in_refused",
            None,
            json!({"reason": "browser mismatch"}),
        )
        .await;
        return with_cookie(page_error(StatusCode::BAD_REQUEST, "this sign-in was started in a different browser; start the connection again from your app"), &clear);
    }
    if q.error.is_some() {
        return with_cookie(
            denied(
                &redirect_uri,
                &iss,
                "access_denied",
                "the Halo sign-in was not completed",
                Some(&client_state),
            ),
            &clear,
        );
    }
    let Some(code) = q
        .code
        .as_deref()
        .filter(|c| !c.is_empty() && c.len() <= 4096)
    else {
        return with_cookie(
            denied(
                &redirect_uri,
                &iss,
                "invalid_request",
                "Halo sent no code",
                Some(&client_state),
            ),
            &clear,
        );
    };

    // The code is exchanged only at THIS organization's token endpoint; its client secret is read by name from the key store.
    let provider = match app.store.provider(org.id).await {
        Ok(p) => p,
        Err(e) => {
            tracing::error!(error = %format!("{e:#}"), "provider on callback");
            return with_cookie(
                denied(
                    &redirect_uri,
                    &iss,
                    "temporarily_unavailable",
                    "this organization's Halo sign-in isn't set up right now",
                    Some(&client_state),
                ),
                &clear,
            );
        }
    };
    let tokens = match hmcp_oauth::exchange_code(
        &p.http,
        &provider,
        &halo_callback_url(&p.cfg.public_url, &org.slug),
        code,
        Some(&verifier),
    )
    .await
    {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(error = %format!("{e:#}"), org = %org.slug, "halo code exchange failed");
            return with_cookie(
                denied(
                    &redirect_uri,
                    &iss,
                    "access_denied",
                    "Halo refused the sign-in",
                    Some(&client_state),
                ),
                &clear,
            );
        }
    };
    let Some(refresh) = tokens.refresh_token.as_ref() else {
        audit_event(
            &app,
            org.id,
            "server",
            "halo.sign_in_refused",
            None,
            json!({"reason": "no refresh token"}),
        )
        .await;
        return with_cookie(denied(&redirect_uri, &iss, "server_error", "Halo gave no refresh token; the organization's Halo application must allow offline access", Some(&client_state)), &clear);
    };
    // Who signed in is Halo's answer for this token, never a claim from the browser.
    let agent = match halo::agent_me(&*app.halo, &org, &tokens.access_token).await {
        Ok(a) if a.disabled => {
            return with_cookie(
                denied(
                    &redirect_uri,
                    &iss,
                    "access_denied",
                    "that Halo agent is disabled",
                    Some(&client_state),
                ),
                &clear,
            )
        }
        Ok(a) => a,
        Err(e) => {
            tracing::warn!(error = ?e, org = %org.slug, "halo agent read failed");
            let m = if matches!(e, HaloError::Refused) {
                "Halo refused the sign-in"
            } else {
                "Halo couldn't say who signed in"
            };
            return with_cookie(
                denied(&redirect_uri, &iss, "access_denied", m, Some(&client_state)),
                &clear,
            );
        }
    };
    let who = Who {
        org: org.id,
        agent: agent.id,
        name: agent.name.clone(),
    };
    let r: Result<(), anyhow::Error> = async {
        let mut tx = scope::begin(&p.db, Scope::Org(org.id)).await?;
        sqlx::query("insert into hmcp.person (org_id, halo_agent_id, name, email) values ($1, $2, $3, $4)
                     on conflict (org_id, halo_agent_id) do update set name = excluded.name, email = excluded.email, last_seen_at = now()")
            .bind(org.id).bind(agent.id).bind(&agent.name).bind(&agent.email).execute(&mut *tx).await?;
        tx.commit().await?;
        let now = chrono::Utc::now();
        let access_exp = tokens.expires_in.map(|s| now + chrono::Duration::seconds(s));
        let refresh_exp = tokens.refresh_expires_in.map(|s| now + chrono::Duration::seconds(s));
        let scopes: Vec<String> = tokens.scope.as_deref().map(hmcp_oauth::split_scopes).unwrap_or_else(|| provider.scopes.clone());
        let s = Subject::new(org.id, agent.id);
        app.store.put_refresh(&s, HALO, refresh, &scopes, access_exp, refresh_exp).await?;
        if let Some(exp) = access_exp { app.store.cache_access(&s, HALO, tokens.access_token.clone(), exp); }
        Ok(())
    }.await;
    if let Err(e) = r {
        tracing::error!(error = %format!("{e:#}"), "storing the sign-in failed");
        return with_cookie(
            denied(
                &redirect_uri,
                &iss,
                "server_error",
                "the sign-in couldn't be stored",
                Some(&client_state),
            ),
            &clear,
        );
    }
    audit_event(
        &app,
        org.id,
        &format!("agent:{}", agent.id),
        "halo.sign_in",
        Some(&client_id),
        json!({}),
    )
    .await;

    // Standing yes for this client? Then the code; otherwise ask, once.
    let granted: Result<bool, sqlx::Error> = async {
        let mut tx = scope::begin(&p.db, Scope::Org(org.id)).await?;
        let g = sqlx::query_scalar("select exists (select 1 from hmcp.mcp_grant where org_id = $1 and agent_id = $2 and client_id = $3)").bind(org.id).bind(agent.id).bind(&client_id).fetch_one(&mut *tx).await?;
        tx.commit().await?;
        Ok(g)
    }.await;
    let granted = match granted {
        Ok(g) => g,
        Err(e) => return server_error(e),
    };
    if granted || !app.local.opts.require_consent {
        return match issue_code(
            &app,
            &who,
            &client_id,
            &redirect_uri,
            &challenge,
            resource.as_deref(),
        )
        .await
        {
            Ok(code) => with_cookie(
                back_to_client(
                    &redirect_uri,
                    &iss,
                    &[("code", &code), ("state", &client_state)],
                ),
                &clear,
            ),
            Err(e) => server_error(e),
        };
    }
    let client = match load_client(&p.db, org.id, &client_id).await {
        Ok(Some(c)) => c,
        Ok(None) => return page_error(StatusCode::BAD_REQUEST, "unknown client"),
        Err(e) => return server_error(e),
    };
    let ticket = token::new_secret(token::TICKET_PREFIX);
    let nonce = token::random_token();
    let r: Result<(), sqlx::Error> = async {
        let mut tx = scope::begin(&p.db, Scope::Org(org.id)).await?;
        sqlx::query("insert into hmcp.mcp_consent (ticket_hash, org_id, agent_id, client_id, redirect_uri, code_challenge, state, resource, browser_hash, expires_at) values ($1, $2, $3, $4, $5, $6, $7, $8, $9, now() + interval '10 minutes')")
            .bind(token::hash(&ticket)).bind(org.id).bind(agent.id).bind(&client_id).bind(&redirect_uri).bind(&challenge).bind(&client_state).bind(resource.as_deref()).bind(token::hash(&nonce)).execute(&mut *tx).await?;
        tx.commit().await
    }.await;
    if let Err(e) = r {
        return server_error(e);
    }
    let host = url::Url::parse(&org.halo_base_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_default();
    let page = consent_page(
        &client.name,
        &redirect_uri,
        &agent.name,
        &org.name,
        &host,
        &ticket,
        &org.slug,
    );
    let page = with_cookie(page, &clear);
    with_cookie(
        page,
        &cookie_set(
            &cookie_name("hmcp_consent", &tag(&ticket), secure),
            &nonce,
            secure,
        ),
    )
}

async fn issue_code(
    app: &App,
    who: &Who,
    client_id: &str,
    redirect_uri: &str,
    challenge: &str,
    resource: Option<&str>,
) -> Result<String, sqlx::Error> {
    let code = token::new_secret(token::CODE_PREFIX);
    // The code's id is the family's: one authorize begins one family, which ends `family_ttl` from now whatever refreshes follow.
    let family = Uuid::new_v4();
    let mut tx = scope::begin(&app.p.db, Scope::Org(who.org)).await?;
    token::insert_family(&mut tx, family, who, client_id, app.local.opts.family_ttl).await?;
    sqlx::query("insert into hmcp.mcp_code (code_hash, id, org_id, agent_id, client_id, redirect_uri, code_challenge, resource, expires_at) values ($1, $2, $3, $4, $5, $6, $7, $8, now() + make_interval(secs => $9))")
        .bind(token::hash(&code)).bind(family).bind(who.org).bind(who.agent).bind(client_id).bind(redirect_uri).bind(challenge).bind(resource).bind(app.local.opts.code_ttl.as_secs() as f64).execute(&mut *tx).await?;
    tx.commit().await?;
    purge_if_due(&app.p.db, &app.local).await;
    audit_event(
        app,
        who.org,
        &format!("agent:{}", who.agent),
        "mcp.authorize",
        Some(client_id),
        json!({}),
    )
    .await;
    Ok(code)
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn consent_page(
    client_name: &str,
    redirect_uri: &str,
    agent_name: &str,
    org_name: &str,
    halo_host: &str,
    ticket: &str,
    slug: &str,
) -> Response {
    let host = url::Url::parse(redirect_uri)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_default();
    let html = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Connect an app to HaloPSA</title>
<style>body{{font:16px/1.5 system-ui,sans-serif;max-width:34rem;margin:3rem auto;padding:0 1rem;color:#1b1b1f}}h1{{font-size:1.3rem}}code{{background:#eee;padding:.1rem .3rem;border-radius:4px;word-break:break-all}}
button{{font:inherit;padding:.5rem 1.1rem;margin-right:.5rem;border-radius:6px;border:1px solid #888;background:#fff;cursor:pointer}}button.allow{{background:#1b1b1f;color:#fff}}.dim{{color:#555;font-size:.9rem}}</style></head>
<body><main><h1>Let <q>{name}</q> use HaloPSA as you?</h1>
<p>You signed in to <b>{halo}</b> ({org}) as <b>{agent}</b>. If you allow this, the app can read HaloPSA as you.</p>
<p class="dim">The app chose its own name, so don't rely on it. After you choose, your browser goes to <code>{uri}</code>, on <b>{host}</b>. Only allow this if you just started connecting an AI app yourself.</p>
<form method="post" action="/o/{slug}/oauth/authorize/consent"><input type="hidden" name="ticket" value="{ticket}">
<button class="allow" name="decision" value="allow">Allow</button><button name="decision" value="deny">Cancel</button></form></main></body></html>"#,
        name = esc(client_name),
        halo = esc(halo_host),
        org = esc(org_name),
        agent = esc(agent_name),
        uri = esc(redirect_uri),
        host = esc(&host),
        ticket = esc(ticket),
        slug = esc(slug)
    );
    let mut r = no_store((StatusCode::OK, html).into_response());
    let h = r.headers_mut();
    h.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    h.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'"));
    h.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    r
}

type ConsentRow = (i64, String, String, String, String, Option<String>, Vec<u8>);

pub async fn consent(
    State(app): State<App>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let org = org_or_404!(app, slug);
    let p = &app.p;
    let secure = p.cfg.secure_cookies();
    if headers
        .get(ORIGIN)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|o| o != p.cfg.public_url)
    {
        return page_error(StatusCode::FORBIDDEN, "that request came from another site");
    }
    let f = form(&body);
    let (Some(ticket), Some(decision)) = (f.get("ticket"), f.get("decision")) else {
        return page_error(StatusCode::BAD_REQUEST, "ticket and decision are required");
    };
    let cname = cookie_name("hmcp_consent", &tag(ticket), secure);
    // One statement spends the ticket, under this organization's scope.
    let row: Result<Option<ConsentRow>, sqlx::Error> = async {
        let mut tx = scope::begin(&p.db, Scope::Org(org.id)).await?;
        let r = sqlx::query_as("delete from hmcp.mcp_consent where org_id = $1 and ticket_hash = $2 and expires_at > now() returning agent_id, client_id, redirect_uri, code_challenge, state, resource, browser_hash")
            .bind(org.id).bind(token::hash(ticket)).fetch_optional(&mut *tx).await?;
        tx.commit().await?;
        Ok(r)
    }.await;
    let Some((agent, client_id, redirect_uri, challenge, state, resource, browser_hash)) =
        (match row {
            Ok(r) => r,
            Err(e) => return server_error(e),
        })
    else {
        return with_cookie(
            page_error(
                StatusCode::BAD_REQUEST,
                "that request expired; start the connection again from your app",
            ),
            &cookie_clear(&cname, secure),
        );
    };
    // The yes must come from the browser that signed in.
    if !cookie_matches(&browser_hash, cookie_value(&headers, &cname).as_deref()) {
        return with_cookie(
            page_error(
                StatusCode::FORBIDDEN,
                "that request was started in a different browser",
            ),
            &cookie_clear(&cname, secure),
        );
    }
    let iss = issuer(&p.cfg.public_url, &org.slug);
    let who = Who {
        org: org.id,
        agent,
        name: String::new(),
    };
    let actor = format!("agent:{agent}");
    if decision != "allow" {
        audit_event(
            &app,
            org.id,
            &actor,
            "mcp.consent",
            Some(&client_id),
            json!({"decision": "deny"}),
        )
        .await;
        // The Halo sign-in was stored at the callback, before this no; nothing is kept for someone who has said no.
        if let Err(e) = crate::purge::drop_if_unconsented(&p.db, org.id, agent).await {
            tracing::warn!(error = %e, "dropping the declined sign-in failed");
        }
        return with_cookie(
            denied(
                &redirect_uri,
                &iss,
                "access_denied",
                "the person declined",
                Some(&state),
            ),
            &cookie_clear(&cname, secure),
        );
    }
    let r: Result<(), sqlx::Error> = async {
        let mut tx = scope::begin(&p.db, Scope::Org(org.id)).await?;
        sqlx::query("insert into hmcp.mcp_grant (org_id, agent_id, client_id) values ($1, $2, $3) on conflict (org_id, agent_id, client_id) do update set granted_at = now()").bind(org.id).bind(agent).bind(&client_id).execute(&mut *tx).await?;
        tx.commit().await
    }.await;
    if let Err(e) = r {
        return server_error(e);
    }
    audit_event(
        &app,
        org.id,
        &actor,
        "mcp.consent",
        Some(&client_id),
        json!({"decision": "allow"}),
    )
    .await;
    match issue_code(
        &app,
        &who,
        &client_id,
        &redirect_uri,
        &challenge,
        resource.as_deref(),
    )
    .await
    {
        Ok(code) => with_cookie(
            back_to_client(&redirect_uri, &iss, &[("code", &code), ("state", &state)]),
            &cookie_clear(&cname, secure),
        ),
        Err(e) => server_error(e),
    }
}

// ---- Token ------------------------------------------------------------------------------------------------------------

pub async fn token(
    State(app): State<App>,
    Path(slug): Path<String>,
    ClientIp(ip): ClientIp,
    body: Bytes,
) -> Response {
    let org = org_or_404!(app, slug);
    let local = &app.local;
    let f = form(&body);
    let client_id = f.get("client_id").map(String::as_str).unwrap_or_default();
    if !local.token_ip_limit.allow(&ip) || !local.token_limit.allow(&format!("{ip}|{client_id}")) {
        let mut r = oauth_error(
            StatusCode::TOO_MANY_REQUESTS,
            "invalid_request",
            "too many token requests; slow down",
        );
        r.headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from_static("60"));
        return r;
    }
    let expected = resource_url(&app.p.cfg.public_url, &org.slug);
    if f.get("resource").is_some_and(|r| *r != expected) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_target",
            &format!("resource must be {expected}"),
        );
    }
    if client_id.is_empty() {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "client_id is required",
        );
    }
    match load_client(&app.p.db, org.id, client_id).await {
        Ok(Some(_)) => {}
        Ok(None) => {
            return oauth_error(StatusCode::UNAUTHORIZED, "invalid_client", "unknown client")
        }
        Err(e) => return server_error(e),
    }
    match f.get("grant_type").map(String::as_str) {
        Some("authorization_code") => code_grant(&app, &org, client_id, &f).await,
        Some("refresh_token") => refresh_grant(&app, &org, client_id, &f).await,
        _ => oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "grant_type must be authorization_code or refresh_token",
        ),
    }
}

fn token_response(i: token::Issued) -> Response {
    no_store(Json(json!({"access_token": i.access_token, "token_type": "Bearer", "expires_in": i.expires_in, "refresh_token": i.refresh_token})).into_response())
}

async fn code_grant(
    app: &App,
    org: &OrgRow,
    client_id: &str,
    f: &HashMap<String, String>,
) -> Response {
    let db = &app.p.db;
    let invalid = |d: &str| oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", d);
    let (Some(code), Some(redirect_uri)) = (f.get("code"), f.get("redirect_uri")) else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "code and redirect_uri are required",
        );
    };
    let Some(verifier) = f.get("code_verifier") else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "code_verifier is required",
        );
    };
    type Claimed = (Uuid, i64, String, String, String, Option<String>);
    // One statement claims the code, so two requests with the same code can't both win; a code of another organization isn't found.
    let claimed: Result<Option<Claimed>, sqlx::Error> = async {
        let mut tx = scope::begin(db, Scope::Org(org.id)).await?;
        let r = sqlx::query_as("update hmcp.mcp_code set used_at = now() where org_id = $1 and code_hash = $2 and used_at is null and expires_at > now() returning id, agent_id, client_id, redirect_uri, code_challenge, resource")
            .bind(org.id).bind(token::hash(code)).fetch_optional(&mut *tx).await?;
        tx.commit().await?;
        Ok(r)
    }.await;
    let claimed = match claimed {
        Ok(c) => c,
        Err(e) => return server_error(e),
    };
    let Some((family, agent, c_client, c_redirect, c_challenge, c_resource)) = claimed else {
        // Not claimable: unknown, expired, or already used. A code used twice takes back what its first use issued.
        let seen: Result<Option<(Uuid, bool)>, sqlx::Error> = async {
            let mut tx = scope::begin(db, Scope::Org(org.id)).await?;
            let r = sqlx::query_as("select id, used_at is not null from hmcp.mcp_code where org_id = $1 and code_hash = $2").bind(org.id).bind(token::hash(code)).fetch_optional(&mut *tx).await?;
            tx.commit().await?;
            Ok(r)
        }.await;
        if let Ok(Some((family, true))) = seen {
            let n = token::revoke_family(db, org.id, family).await.unwrap_or(0);
            audit_event(
                app,
                org.id,
                "token-endpoint",
                "mcp.code_reuse",
                Some(client_id),
                json!({"tokens_revoked": n}),
            )
            .await;
        }
        return invalid("that code is invalid, expired or already used");
    };
    if c_client != client_id {
        return invalid("that code was issued to another client");
    }
    if &c_redirect != redirect_uri {
        return invalid("redirect_uri doesn't match the authorization request");
    }
    if c_resource.is_some()
        && f.get("resource")
            .is_some_and(|r| Some(r) != c_resource.as_ref())
    {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_target",
            "resource doesn't match the authorization request",
        );
    }
    if !pkce_ok(verifier, &c_challenge) {
        return invalid("the code_verifier doesn't match the code_challenge");
    }
    let who = Who {
        org: org.id,
        agent,
        name: String::new(),
    };
    let o = &app.local.opts;
    match token::issue_pair(db, &who, client_id, family, o.access_ttl, o.refresh_ttl).await {
        Ok(i) => {
            audit_event(
                app,
                org.id,
                &format!("agent:{agent}"),
                "mcp.token_issue",
                Some(client_id),
                json!({"grant": "authorization_code"}),
            )
            .await;
            token_response(i)
        }
        Err(token::IssueError::Gone) => invalid(
            "that authorization was revoked or has ended; start the connection again from your app",
        ),
        Err(token::IssueError::Db(e)) => server_error(e),
    }
}

/// Whether the person's Halo connection is live and their organization is active.
pub(crate) async fn halo_connected(
    db: &sqlx::PgPool,
    org: Uuid,
    agent: i64,
) -> Result<bool, sqlx::Error> {
    let mut tx = scope::begin(db, Scope::Org(org)).await?;
    let ok = sqlx::query_scalar("select exists (select 1 from hmcp.connection c join hmcp.org o on o.id = c.org_id where c.org_id = $1 and c.agent_id = $2 and c.vendor = 'halo' and c.state = 'connected' and o.state = 'active')")
        .bind(org).bind(agent).fetch_one(&mut *tx).await?;
    tx.commit().await?;
    Ok(ok)
}

async fn refresh_grant(
    app: &App,
    org: &OrgRow,
    client_id: &str,
    f: &HashMap<String, String>,
) -> Response {
    let db = &app.p.db;
    let invalid = |d: &str| oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", d);
    let Some(refresh) = f.get("refresh_token") else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "refresh_token is required",
        );
    };
    let h = token::hash(refresh);
    // One statement claims the token, and only while its family is live (not revoked, not past its absolute end).
    let claimed: Result<Option<(Uuid, i64)>, sqlx::Error> = async {
        let mut tx = scope::begin(db, Scope::Org(org.id)).await?;
        let r = sqlx::query_as(
            "update hmcp.mcp_token t set used_at = now()
             where t.org_id = $1 and t.token_hash = $2 and t.kind = 'refresh' and t.client_id = $3 and t.used_at is null and t.revoked_at is null and t.expires_at > now()
               and exists (select 1 from hmcp.mcp_family f where f.org_id = t.org_id and f.family_id = t.family_id and f.revoked_at is null and f.expires_at > now())
             returning t.family_id, t.agent_id").bind(org.id).bind(&h).bind(client_id).fetch_optional(&mut *tx).await?;
        tx.commit().await?;
        Ok(r)
    }.await;
    let claimed = match claimed {
        Ok(c) => c,
        Err(e) => return server_error(e),
    };
    let Some((family, agent)) = claimed else {
        let seen: Result<Option<(Uuid, bool, bool)>, sqlx::Error> = async {
            let mut tx = scope::begin(db, Scope::Org(org.id)).await?;
            let r = sqlx::query_as(
                "select t.family_id, t.used_at is not null, coalesce(f.revoked_at is null and f.expires_at > now(), false)
                 from hmcp.mcp_token t left join hmcp.mcp_family f on f.org_id = t.org_id and f.family_id = t.family_id
                 where t.org_id = $1 and t.token_hash = $2 and t.kind = 'refresh' and t.client_id = $3").bind(org.id).bind(&h).bind(client_id).fetch_optional(&mut *tx).await?;
            tx.commit().await?;
            Ok(r)
        }.await;
        return match seen {
            // A refresh token that was already rotated is a sign it leaked: revoke the whole family, so neither side keeps access.
            Ok(Some((family, true, _))) => {
                let n = token::revoke_family(db, org.id, family).await.unwrap_or(0);
                audit_event(app, org.id, "token-endpoint", "mcp.refresh_reuse", Some(client_id), json!({"tokens_revoked": n})).await;
                invalid("that refresh token is invalid, expired or already used")
            }
            Ok(Some((_, false, false))) => invalid("this connection was revoked or has reached its maximum age; authorize the app again"),
            _ => invalid("that refresh token is invalid, expired or already used"),
        };
    };
    // The person's Halo sign-in must still be live (the refresher marks it needs_sign_in when Halo refuses it). If it isn't, every
    // family of theirs ends here and the app goes through authorize, which sends them to Halo again.
    match halo_connected(db, org.id, agent).await {
        Ok(true) => {}
        Ok(false) => {
            let n = token::revoke_person(db, org.id, agent, false)
                .await
                .unwrap_or(0);
            audit_event(
                app,
                org.id,
                &format!("agent:{agent}"),
                "mcp.sign_in_ended",
                Some(client_id),
                json!({"reason": "halo connection not live", "tokens_revoked": n}),
            )
            .await;
            return invalid(
                "your Halo sign-in has ended; connect the app again to sign in to Halo",
            );
        }
        Err(e) => return server_error(e),
    }
    let who = Who {
        org: org.id,
        agent,
        name: String::new(),
    };
    let o = &app.local.opts;
    match token::issue_pair(db, &who, client_id, family, o.access_ttl, o.refresh_ttl).await {
        Ok(i) => {
            audit_event(
                app,
                org.id,
                &format!("agent:{agent}"),
                "mcp.token_issue",
                Some(client_id),
                json!({"grant": "refresh_token"}),
            )
            .await;
            token_response(i)
        }
        Err(token::IssueError::Gone) => invalid(
            "this connection was revoked or has reached its maximum age; authorize the app again",
        ),
        Err(token::IssueError::Db(e)) => server_error(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_uris_are_https_or_loopback() {
        for ok in [
            "https://claude.ai/api/mcp/auth_callback",
            "http://127.0.0.1:33418/callback",
            "http://localhost:8080/cb",
            "http://[::1]:9/cb",
            "https://app.example/cb?x=1",
        ] {
            assert!(valid_redirect_uri(ok), "{ok}");
        }
        for bad in [
            "http://example.com/cb",
            "http://127.0.0.1.example.com/cb",
            "https://app.example/cb#frag",
            "https://user:pw@app.example/cb",
            "myapp://cb",
            "javascript:alert(1)",
            "",
            "https://a b/cb",
            "/relative",
        ] {
            assert!(!valid_redirect_uri(bad), "{bad}");
        }
    }

    #[test]
    fn pkce_checks_the_s256_challenge() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert!(
            pkce_ok(verifier, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"),
            "the RFC 7636 example"
        );
        assert!(!pkce_ok(
            verifier,
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cN"
        ));
        assert!(
            !pkce_ok("short", &B64.encode(Sha256::digest(b"short"))),
            "a verifier under 43 characters is refused"
        );
    }
}

#[cfg(test)]
mod cookie_tests {
    use super::*;

    fn headers(c: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.append(COOKIE, HeaderValue::from_str(c).unwrap());
        h
    }

    #[test]
    fn one_cookie_is_read_and_two_of_the_same_name_are_none() {
        assert_eq!(
            cookie_value(&headers("a=1; b=2"), "b").as_deref(),
            Some("2")
        );
        assert_eq!(cookie_value(&headers("a=1"), "b"), None);
        assert_eq!(cookie_value(&headers("b=1; b=2"), "b"), None, "duplicates");
        let mut h = headers("b=1");
        h.append(COOKIE, HeaderValue::from_static("b=2"));
        assert_eq!(cookie_value(&h, "b"), None, "duplicates across headers");
    }
}
