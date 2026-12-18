//! The client against a fake vendor on 127.0.0.1. Every secret here is an obviously fake value.
use super::*;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::Router;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

#[derive(Clone, Debug)]
struct Seen {
    path: String,
    auth: Option<String>,
    form: HashMap<String, String>,
}

#[derive(Default)]
struct Vendor {
    seen: Vec<Seen>,
    answers: VecDeque<(u16, String)>,
}

type Shared = Arc<Mutex<Vendor>>;

async fn handle(
    State(v): State<Shared>,
    uri: axum::http::Uri,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, String) {
    let form: HashMap<String, String> = url::form_urlencoded::parse(&body).into_owned().collect();
    let auth = headers
        .get("authorization")
        .and_then(|h| h.to_str().ok())
        .map(str::to_string);
    let mut g = v.lock().unwrap();
    g.seen.push(Seen {
        path: uri.path().to_string(),
        auth,
        form,
    });
    let (s, b) = g.answers.pop_front().unwrap_or((200, "{}".into()));
    (StatusCode::from_u16(s).unwrap(), b)
}

async fn vendor(answers: &[(u16, &str)]) -> (String, Shared) {
    let v: Shared = Arc::new(Mutex::new(Vendor {
        seen: vec![],
        answers: answers.iter().map(|(s, b)| (*s, b.to_string())).collect(),
    }));
    let app = Router::new()
        .route("/token", post(handle))
        .route("/revoke", post(handle))
        .with_state(v.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (base, v)
}

fn provider(base: &str) -> Provider {
    Provider {
        slug: "fake".into(),
        client_id: "test-client".into(),
        client_secret: Some(Zeroizing::new("test-secret-not-real".into())),
        authorize_url: format!("{base}/authorize"),
        token_url: format!("{base}/token"),
        revoke_url: Some(format!("{base}/revoke")),
        scopes: vec!["read".into(), "write".into()],
        uses_pkce: true,
        token_auth: TokenAuth::Post,
        extra_authorize_params: vec![("audience".into(), "api".into())],
    }
}

fn http() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

#[tokio::test]
async fn authorize_url_carries_pkce_state_scopes_and_extras() {
    let p = provider("http://127.0.0.1:9");
    let verifier = new_verifier();
    let u = authorize_url(
        &p,
        "https://mcp.example.test/oauth/callback",
        "st-1",
        Some(&challenge_for(&verifier)),
    )
    .unwrap();
    let q: HashMap<String, String> = u.query_pairs().into_owned().collect();
    assert_eq!(u.path(), "/authorize");
    assert_eq!(q["response_type"], "code");
    assert_eq!(q["client_id"], "test-client");
    assert_eq!(q["redirect_uri"], "https://mcp.example.test/oauth/callback");
    assert_eq!(q["scope"], "read write");
    assert_eq!(q["state"], "st-1");
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(q["code_challenge"], challenge_for(&verifier));
    assert_eq!(q["audience"], "api");
    assert!(
        !u.as_str().contains(&*verifier),
        "the verifier never appears in the URL"
    );
    let mut no_pkce = p.clone();
    no_pkce.uses_pkce = false;
    let u = authorize_url(&no_pkce, "https://x.test/cb", "s", Some("abc")).unwrap();
    assert!(
        !u.query().unwrap().contains("code_challenge"),
        "no PKCE, no challenge"
    );
}

#[test]
fn pkce_challenge_is_the_rfc_7636_vector() {
    // RFC 7636 appendix B.
    assert_eq!(
        challenge_for("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );
    let v = new_verifier();
    assert_eq!(v.len(), 43);
    assert_ne!(*v, *new_verifier(), "verifiers are random");
}

#[tokio::test]
async fn the_code_exchange_sends_the_verifier_and_the_right_client_auth() {
    let ok = r#"{"access_token":"at-fake","refresh_token":"rt-fake","expires_in":"3600","scope":"read,write","refresh_expires_in":7776000}"#;
    let (base, seen) = vendor(&[(200, ok), (200, ok)]).await;
    let mut p = provider(&base);
    let ts = exchange_code(
        &http(),
        &p,
        "https://x.test/cb",
        "code-1",
        Some("verifier-1"),
    )
    .await
    .unwrap();
    assert_eq!(&**ts.access_token, "at-fake");
    assert_eq!(
        ts.refresh_token.as_deref().map(String::as_str),
        Some("rt-fake")
    );
    assert_eq!(ts.expires_in, Some(3600), "a numeric string counts");
    assert_eq!(
        ts.scope.as_deref(),
        Some("read write"),
        "comma-separated scopes are normalized"
    );
    assert_eq!(ts.refresh_expires_in, Some(7776000));
    let s = seen.lock().unwrap().seen[0].clone();
    assert_eq!(s.form["grant_type"], "authorization_code");
    assert_eq!(s.form["code"], "code-1");
    assert_eq!(s.form["code_verifier"], "verifier-1");
    assert_eq!(s.form["client_id"], "test-client");
    assert_eq!(s.form["client_secret"], "test-secret-not-real");
    assert!(s.auth.is_none(), "Post sends no Basic header");

    // Basic: the secret is in the header, not the body.
    p.token_auth = TokenAuth::Basic;
    exchange_code(&http(), &p, "https://x.test/cb", "code-2", Some("v2"))
        .await
        .unwrap();
    let s = seen.lock().unwrap().seen[1].clone();
    let want = format!(
        "Basic {}",
        B64_STD.encode("test-client:test-secret-not-real")
    );
    assert_eq!(s.auth.as_deref(), Some(want.as_str()));
    assert!(!s.form.contains_key("client_secret") && !s.form.contains_key("client_id"));
}

#[tokio::test]
async fn a_provider_without_pkce_sends_no_verifier() {
    let (base, seen) = vendor(&[(200, r#"{"access_token":"a"}"#)]).await;
    let mut p = provider(&base);
    p.uses_pkce = false;
    exchange_code(&http(), &p, "https://x.test/cb", "c", Some("v"))
        .await
        .unwrap();
    assert!(!seen.lock().unwrap().seen[0]
        .form
        .contains_key("code_verifier"));
}

#[tokio::test]
async fn refresh_reads_rotation_and_a_missing_refresh_token() {
    let (base, seen) = vendor(&[
        (
            200,
            r#"{"access_token":"a1","refresh_token":"r2","expires_in":3599.0}"#,
        ),
        (200, r#"{"access_token":"a2","expires_in":60}"#),
    ])
    .await;
    let p = provider(&base);
    let t = refresh(&http(), &p, "r1").await.unwrap();
    assert_eq!(t.refresh_token.as_deref().map(String::as_str), Some("r2"));
    assert_eq!(t.expires_in, Some(3599), "a float counts");
    let t = refresh(&http(), &p, "r2").await.unwrap();
    assert!(
        t.refresh_token.is_none(),
        "no refresh token in the answer: the caller keeps the old one"
    );
    let g = seen.lock().unwrap();
    assert_eq!(g.seen[0].form["grant_type"], "refresh_token");
    assert_eq!(g.seen[0].form["refresh_token"], "r1");
    assert!(!g.seen[0].form.contains_key("scope"));
}

#[tokio::test]
async fn refresh_scoped_sends_the_scope() {
    let (base, seen) = vendor(&[(200, r#"{"access_token":"a"}"#)]).await;
    refresh_scoped(
        &http(),
        &provider(&base),
        "r",
        Some("openid offline_access"),
    )
    .await
    .unwrap();
    assert_eq!(
        seen.lock().unwrap().seen[0].form["scope"],
        "openid offline_access"
    );
}

#[test]
fn refusals_and_transients_are_classified() {
    for code in [
        "invalid_grant",
        "invalid_token",
        "interaction_required",
        "consent_required",
        "invalid_client",
        "unauthorized_client",
    ] {
        for status in [400u16, 401, 403] {
            let body = format!(
                r#"{{"error":"{code}","error_description":"AADSTS70000 the refresh token abc.def is wrong"}}"#
            );
            match classify(status, body.as_bytes()) {
                Err(RefreshError::Refused(r)) => {
                    assert!(r.contains(code), "{r}");
                    assert!(
                        !r.contains("AADSTS") && !r.contains("abc.def"),
                        "the vendor's description never reaches the reason: {r}"
                    );
                }
                other => panic!("{status} {code}: {other:?}"),
            }
        }
    }
    assert_eq!(
        classify(400, br#"{"error":"interaction_required"}"#)
            .unwrap_err()
            .to_string(),
        "the vendor requires a new sign-in (interaction_required)"
    );
    // Any other 4xx but 408 and 429, with or without a body.
    assert!(matches!(classify(404, b""), Err(RefreshError::Refused(_))));
    assert!(matches!(
        classify(422, b"not json"),
        Err(RefreshError::Refused(_))
    ));
    assert!(
        matches!(classify(401, b""), Err(RefreshError::Refused(r)) if r == "the vendor refused the request (HTTP 401)")
    );
    for status in [408u16, 429, 500, 502, 503, 504] {
        assert!(
            matches!(
                classify(status, br#"{"error":"invalid_grant"}"#),
                Err(RefreshError::Transient(_))
            ),
            "{status}"
        );
    }
    // A vendor that says "try later" with a 400.
    assert!(matches!(
        classify(400, br#"{"error":"temporarily_unavailable"}"#),
        Err(RefreshError::Transient(_))
    ));
    // A 200 that is really an error, and one with nothing useful.
    assert!(matches!(
        classify(200, br#"{"error":"invalid_grant"}"#),
        Err(RefreshError::Refused(_))
    ));
    assert!(matches!(
        classify(200, b"<html>"),
        Err(RefreshError::Transient(_))
    ));
    assert!(matches!(
        classify(200, br#"{"access_token":""}"#),
        Err(RefreshError::Transient(_))
    ));
}

#[test]
fn an_error_code_that_isnt_a_plain_token_is_dropped() {
    // A vendor that echoes a secret into `error` must not see it surface.
    let body = br#"{"error":"bad token eyJhbGciOi.secret value"}"#;
    let r = classify(400, body).unwrap_err().to_string();
    assert_eq!(r, "the vendor refused the request (HTTP 400)");
    let long = format!(r#"{{"error":"{}"}}"#, "a".repeat(200));
    assert_eq!(
        classify(400, long.as_bytes()).unwrap_err().to_string(),
        "the vendor refused the request (HTTP 400)"
    );
}

#[tokio::test]
async fn refresh_against_the_fake_maps_statuses() {
    let (base, _) = vendor(&[
        (400, r#"{"error":"invalid_grant"}"#),
        (503, "down"),
        (429, "{}"),
    ])
    .await;
    let p = provider(&base);
    assert!(matches!(
        refresh(&http(), &p, "r").await,
        Err(RefreshError::Refused(_))
    ));
    assert!(matches!(
        refresh(&http(), &p, "r").await,
        Err(RefreshError::Transient(_))
    ));
    assert!(matches!(
        refresh(&http(), &p, "r").await,
        Err(RefreshError::Transient(_))
    ));
    // Nothing is listening: a network error is transient, and its message names no URL.
    let dead = provider("http://127.0.0.1:1");
    match refresh(&http(), &dead, "r").await {
        Err(RefreshError::Transient(m)) => {
            assert!(!m.contains("127.0.0.1") && !m.contains("token"), "{m}")
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_timeout_is_transient() {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            std::mem::forget(s);
        }
    });
    let e = Egress::loopback_for_tests().with_timeout(std::time::Duration::from_millis(150));
    assert!(
        matches!(token_request_with(&e, &provider(&base), &[("grant_type", "refresh_token"), ("refresh_token", "r")]).await, Err(RefreshError::Transient(m)) if m == "the vendor timed out")
    );
}

#[tokio::test]
async fn revoke_posts_the_token_and_ignores_a_provider_without_an_endpoint() {
    let (base, seen) = vendor(&[(200, ""), (500, "boom")]).await;
    let p = provider(&base);
    revoke(&http(), &p, "rt-to-revoke").await.unwrap();
    {
        let g = seen.lock().unwrap();
        assert_eq!(g.seen[0].path, "/revoke");
        assert_eq!(g.seen[0].form["token"], "rt-to-revoke");
        assert_eq!(g.seen[0].form["token_type_hint"], "refresh_token");
    }
    let err = revoke(&http(), &p, "t").await.unwrap_err().to_string();
    assert_eq!(err, "the vendor's revoke answered HTTP 500");
    let mut none = p.clone();
    none.revoke_url = None;
    revoke(&http(), &none, "t").await.unwrap();
    assert_eq!(seen.lock().unwrap().seen.len(), 2, "no endpoint, no call");
}

#[test]
fn a_provider_that_would_send_secrets_in_the_clear_is_refused() {
    let mut p = provider("http://127.0.0.1:9");
    assert!(validate(&p).is_ok(), "loopback http is for tests");
    p.token_url = "http://idp.example.test/token".into();
    assert!(validate(&p).unwrap_err().to_string().contains("https"));
    p.token_url = "https://user:pw@idp.example.test/token".into();
    assert!(validate(&p).is_err(), "credentials in a URL");
    p.token_url = "https://idp.example.test/token".into();
    p.revoke_url = Some("ftp://idp.example.test/revoke".into());
    assert!(validate(&p).is_err());
    p.revoke_url = None;
    p.authorize_url = "not a url".into();
    assert!(validate(&p).is_err());
}

#[tokio::test]
async fn a_cleartext_token_url_is_never_called() {
    let mut p = provider("http://127.0.0.1:9");
    p.token_url = "http://idp.example.test/token".into();
    assert!(
        matches!(refresh(&http(), &p, "r").await, Err(RefreshError::Transient(m)) if m.contains("https"))
    );
}

#[test]
fn debug_output_holds_no_secret() {
    let p = provider("http://127.0.0.1:9");
    let ts = TokenSet {
        access_token: Zeroizing::new("at-secret-value".into()),
        refresh_token: Some(Zeroizing::new("rt-secret-value".into())),
        expires_in: Some(1),
        scope: None,
        refresh_expires_in: None,
    };
    let out = format!("{p:?} {ts:?} {:#?} {:#?}", p, ts);
    for s in ["test-secret-not-real", "at-secret-value", "rt-secret-value"] {
        assert!(!out.contains(s), "{s} leaked into Debug");
    }
    assert!(out.contains("<redacted>"));
}

#[test]
fn scopes_split_on_spaces_and_commas() {
    assert_eq!(split_scopes("a b,c ,, d"), vec!["a", "b", "c", "d"]);
    assert!(split_scopes("").is_empty());
}

// ---- Egress: the token and revoke requests are guarded like the spec fetch ----------------------------------------------

/// A caller's client that follows redirects, the default. The guard must not depend on the caller having turned that off.
fn following_http() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_millis(500))
        .build()
        .unwrap()
}

#[tokio::test]
async fn a_token_endpoint_that_redirects_is_an_error_and_the_target_is_never_called() {
    let (target, target_seen) = vendor(&[(200, r#"{"access_token":"must-not-be-issued"}"#)]).await;
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let to = format!("{target}/token");
    let app = Router::new()
        .route(
            "/token",
            post(move || {
                let to = to.clone();
                async move { (StatusCode::TEMPORARY_REDIRECT, [("location", to)]) }
            }),
        )
        .route(
            "/revoke",
            post({
                let to = format!("{target}/revoke");
                move || {
                    let to = to.clone();
                    async move { (StatusCode::TEMPORARY_REDIRECT, [("location", to)]) }
                }
            }),
        );
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let p = provider(&base);
    match refresh(&following_http(), &p, "r").await {
        Err(RefreshError::Transient(m)) => {
            assert!(m.contains("redirect"), "the reason names the redirect: {m}")
        }
        other => panic!("{other:?}"),
    }
    let e = revoke(&following_http(), &p, "t")
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("redirect"), "{e}");
    assert!(
        target_seen.lock().unwrap().seen.is_empty(),
        "a 307 would have replayed the secret to the target; nothing may reach it"
    );
}

#[tokio::test]
async fn a_private_or_metadata_address_is_never_connected_to() {
    // Literal hosts: refused before any connection, and the refusal says why without echoing the URL.
    for host in [
        "169.254.169.254",
        "10.0.0.5",
        "192.168.1.1",
        "100.64.0.1",
        "[fd00:ec2::254]",
        "0.0.0.0",
        "224.0.0.1",
        "[::ffff:169.254.169.254]",
    ] {
        let mut p = provider("http://127.0.0.1:9");
        p.token_url = format!("https://{host}/token?code=secret-in-query");
        p.revoke_url = Some(format!("https://{host}/revoke"));
        match refresh(&following_http(), &p, "r").await {
            Err(RefreshError::Transient(m)) => {
                assert!(m.contains("isn't reachable"), "{host}: {m}");
                assert!(
                    !m.contains(host.trim_matches(|c| c == '[' || c == ']'))
                        && !m.contains("secret-in-query"),
                    "{host}: the URL isn't echoed: {m}"
                );
            }
            other => panic!("{host}: {other:?}"),
        }
        let e = revoke(&following_http(), &p, "t")
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("isn't reachable"), "{host}: {e}");
    }
}

/// The tests above run under the `testing` feature's policy, where 127.0.0.1 is reachable. The strict policy, the only one a
/// server build has, refuses loopback in every spelling, before connecting, and nothing reaches the fake.
#[tokio::test]
async fn the_strict_policy_refuses_loopback_and_never_calls_it() {
    let strict = Egress::strict();
    let (base, seen) =
        vendor(&[(200, r#"{"access_token":"must-not-be-issued"}"#), (200, "")]).await;
    let port = base.rsplit(':').next().unwrap();
    for host in [
        format!("127.0.0.1:{port}"),
        format!("localhost:{port}"),
        format!("[::1]:{port}"),
        format!("127.0.0.2:{port}"),
    ] {
        let mut p = provider(&format!("https://{host}"));
        p.token_url = format!("https://{host}/token");
        p.revoke_url = Some(format!("https://{host}/revoke"));
        assert!(
            matches!(token_request_with(&strict, &p, &[("grant_type", "refresh_token")]).await, Err(RefreshError::Transient(m)) if m.contains("isn't reachable")),
            "{host}"
        );
        assert!(
            revoke_with(&strict, &p, "t")
                .await
                .unwrap_err()
                .to_string()
                .contains("isn't reachable"),
            "{host}"
        );
        assert!(validate_with(&strict, &p).is_err(), "{host}");
    }
    // Plain http to the fake, which only the test policy allows.
    let p = provider(&base);
    assert!(
        token_request_with(&strict, &p, &[("grant_type", "refresh_token")])
            .await
            .is_err()
    );
    assert!(
        seen.lock().unwrap().seen.is_empty(),
        "the fake vendor saw no request"
    );
}

#[tokio::test]
async fn a_name_that_resolves_somewhere_internal_is_refused_at_the_pin() {
    // The DNS answer is the attacker's: the check has to be on the address, after resolution.
    let strict = Egress::strict();
    let u = Url::parse("https://idp.example.test/token").unwrap();
    let sa = |s: &str| std::net::SocketAddr::new(s.parse().unwrap(), 443);
    assert!(strict.client_pinned(&u, &[sa("169.254.169.254")]).is_err());
    assert!(strict
        .client_pinned(&u, &[sa("8.8.8.8"), sa("10.0.0.5")])
        .is_err());
    assert!(strict.client_pinned(&u, &[sa("8.8.8.8")]).is_ok());
}

#[test]
fn urls_with_credentials_and_odd_spellings_of_loopback_are_refused_by_validate() {
    let strict = Egress::strict();
    let mut p = provider("https://idp.example.test");
    assert!(validate_with(&strict, &p).is_ok());
    for bad in [
        "https://2130706433/token",
        "https://0x7f.0.0.1/token",
        "https://user:pw@idp.example.test/token",
        "https://169.254.169.254/token",
    ] {
        p.token_url = bad.into();
        assert!(validate_with(&strict, &p).is_err(), "{bad}");
    }
    p.token_url = "https://idp.example.test/token".into();
    p.authorize_url = "https://10.0.0.8/authorize".into();
    assert!(
        validate_with(&strict, &p)
            .unwrap_err()
            .to_string()
            .contains("authorize URL"),
        "the redirect target for a person's browser is checked too"
    );
}

/// The proxy from the environment would connect for us and skip the pin.
#[tokio::test]
async fn the_environment_proxy_is_not_used() {
    let (proxy, proxy_seen) = vendor(&[]).await;
    let (base, seen) = vendor(&[(200, r#"{"access_token":"a"}"#)]).await;
    // Single test using process env: HTTP_PROXY is honored by a default reqwest client for http URLs, so if the guard's client
    // used it the proxy fake would see the request.
    std::env::set_var("HTTP_PROXY", &proxy);
    std::env::set_var("http_proxy", &proxy);
    std::env::remove_var("NO_PROXY");
    std::env::remove_var("no_proxy");
    let r = refresh(&following_http(), &provider(&base), "r").await;
    std::env::remove_var("HTTP_PROXY");
    std::env::remove_var("http_proxy");
    assert!(r.is_ok(), "{r:?}");
    assert_eq!(seen.lock().unwrap().seen.len(), 1);
    assert!(proxy_seen.lock().unwrap().seen.is_empty());
}

// ---- security review 2, N5: a vendor's number is never trusted to be a sane lifetime -----------------------------------------

fn lives(body: &str) -> (Option<i64>, Option<i64>) {
    let ts = classify(200, body.as_bytes()).unwrap();
    (ts.expires_in, ts.refresh_expires_in)
}

#[test]
fn an_absurd_lifetime_is_clamped_to_ten_years_and_a_nonsense_one_is_unknown() {
    let ten_years = 10 * 365 * 24 * 3600;
    assert_eq!(MAX_LIFETIME_SECS, ten_years);
    // The three that panicked chrono's `Duration::seconds` (about 9.2e12 and up).
    for huge in [
        r#"9223372036854775807"#,
        r#"1e30"#,
        r#""99999999999999999""#,
        r#"1e300"#,
        r#"9300000000000"#,
    ] {
        let body = format!(
            r#"{{"access_token":"at-fake","expires_in":{huge},"refresh_expires_in":{huge}}}"#
        );
        assert_eq!(lives(&body), (Some(ten_years), Some(ten_years)), "{huge}");
    }
    assert_eq!(
        lives(r#"{"access_token":"a","expires_in":3600,"refresh_expires_in":86400}"#),
        (Some(3600), Some(86400)),
        "a sane value is left alone"
    );
    assert_eq!(lives(r#"{"access_token":"a","expires_in":0}"#).0, Some(0));
    // Negative, NaN and not-a-number are unknown, never zero and never a wrapped value.
    for bad in [
        r#"-5"#,
        r#"-1e30"#,
        r#""NaN""#,
        r#""nan""#,
        r#""-Infinity""#,
        r#""soon""#,
        r#"null"#,
        r#"true"#,
        r#"[]"#,
    ] {
        let body = format!(
            r#"{{"access_token":"at-fake","expires_in":{bad},"refresh_expires_in":{bad}}}"#
        );
        assert_eq!(lives(&body), (None, None), "{bad}");
    }
    assert_eq!(
        lives(r#"{"access_token":"a","expires_in":"Infinity"}"#).0,
        Some(ten_years),
        "an infinite lifetime is the longest one we allow"
    );
}
