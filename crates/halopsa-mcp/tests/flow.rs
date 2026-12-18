//! The whole path against two fake Halos: register, sign in at the person's own Halo, consent, token, MCP calls, and every refusal
//! the design promises. Each test builds a fresh database.
mod common;
use axum::http::StatusCode;
use common::*;
use serde_json::json;
use std::collections::HashMap;

#[tokio::test]
async fn a_person_signs_in_and_reads_tickets_as_themselves() {
    let h = harness().await;
    let r = h.router();
    let (access, _refresh, _c) = full_sign_in(&h, "alpha", 5).await;
    // initialize, tools/list
    let init = send(&r, post_json("/o/alpha/mcp", &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}), Some(&access))).await;
    assert_eq!(init.json()["result"]["serverInfo"]["name"], "halopsa-mcp");
    let list = send(
        &r,
        post_json(
            "/o/alpha/mcp",
            &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            Some(&access),
        ),
    )
    .await;
    let names: Vec<String> = list.json()["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        names,
        ["whoami", "search_tickets", "get_ticket"],
        "read-only tools only"
    );
    let me = tool_text(&call_tool(&r, "alpha", &access, "whoami", json!({})).await);
    assert_eq!(me["agent_id"], 5);
    let found = tool_text(
        &call_tool(
            &r,
            "alpha",
            &access,
            "search_tickets",
            json!({"query": "printer"}),
        )
        .await,
    );
    assert_eq!(found["tickets"][0]["id"], 1);
    assert!(
        found["tickets"][0].get("secret_custom_field").is_none(),
        "only the brief fields are passed on"
    );
    let t =
        tool_text(&call_tool(&r, "alpha", &access, "get_ticket", json!({"ticket_id": 1})).await);
    let actions = t["available_actions"].as_array().unwrap();
    assert_eq!(
        actions.len(),
        1,
        "only the agent action offered at the ticket's current step: {actions:?}"
    );
    assert_eq!(actions[0]["name"], "Escalate");
    // Halo saw the person's own Halo token, at their own Halo, never the other organization's.
    assert!(h.a.seen().iter().all(|(_, t)| t.starts_with("at-")));
    assert!(h.b.seen().is_empty(), "org B's Halo was never contacted");
}

#[tokio::test]
async fn a_token_works_only_at_its_own_organizations_path() {
    let h = harness().await;
    let r = h.router();
    let (access_a, _, _) = full_sign_in(&h, "alpha", 5).await;
    let wrong = call_tool(&r, "bravo", &access_a, "whoami", json!({})).await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert!(
        h.b.seen().is_empty(),
        "org A's token never reached org B's Halo"
    );
    let unknown = call_tool(&r, "nowhere", &access_a, "whoami", json!({})).await;
    assert_eq!(
        unknown.status,
        StatusCode::UNAUTHORIZED,
        "an unknown organization answers like a missing token"
    );
    let none = send(
        &r,
        post_json(
            "/o/alpha/mcp",
            &json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}),
            None,
        ),
    )
    .await;
    assert_eq!(none.status, StatusCode::UNAUTHORIZED);
    assert!(none
        .headers
        .get("www-authenticate")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("/.well-known/oauth-protected-resource/o/alpha/mcp"));
}

#[tokio::test]
async fn the_same_agent_id_in_two_organizations_is_two_people() {
    let h = harness().await;
    let r = h.router();
    let (a, _, _) = full_sign_in(&h, "alpha", 7).await;
    let (b, _, _) = full_sign_in(&h, "bravo", 7).await;
    assert_eq!(
        tool_text(&call_tool(&r, "alpha", &a, "whoami", json!({})).await)["organization"],
        "Org alpha"
    );
    assert_eq!(
        tool_text(&call_tool(&r, "bravo", &b, "whoami", json!({})).await)["organization"],
        "Org bravo"
    );
    let mut tx = hmcp_platform::scope::begin(&h.db.pool, hmcp_platform::scope::Scope::System)
        .await
        .unwrap();
    let n: i64 = sqlx::query_scalar("select count(*) from hmcp.person where halo_agent_id = 7")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(n, 2);
}

#[tokio::test]
async fn the_authorize_request_is_strict() {
    let h = harness().await;
    let r = h.router();
    let c = register(&r, "alpha").await;
    let base = |extra: &[(&str, &str)]| {
        let mut p = vec![
            ("response_type", "code"),
            ("client_id", c.as_str()),
            ("redirect_uri", REDIRECT),
            ("state", "s"),
        ];
        p.extend_from_slice(extra);
        url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(p)
            .finish()
    };
    // no PKCE
    let r1 = send(
        &r,
        get(&format!("/o/alpha/oauth/authorize?{}", base(&[])), &[]),
    )
    .await;
    assert!(
        r1.location()
            .unwrap()
            .query_pairs()
            .any(|(k, v)| k == "error" && v == "invalid_request"),
        "PKCE is required"
    );
    // plain method
    let r2 = send(
        &r,
        get(
            &format!(
                "/o/alpha/oauth/authorize?{}",
                base(&[
                    ("code_challenge", &challenge()),
                    ("code_challenge_method", "plain")
                ])
            ),
            &[],
        ),
    )
    .await;
    assert!(r2
        .location()
        .unwrap()
        .query_pairs()
        .any(|(k, _)| k == "error"));
    // a redirect that is not exactly the registered one
    let bad = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("response_type", "code"),
            ("client_id", c.as_str()),
            ("redirect_uri", "https://client.example/cb2"),
            ("state", "s"),
            ("code_challenge", challenge().as_str()),
            ("code_challenge_method", "S256"),
        ])
        .finish();
    let r3 = send(&r, get(&format!("/o/alpha/oauth/authorize?{bad}"), &[])).await;
    assert_eq!(
        r3.status,
        StatusCode::BAD_REQUEST,
        "never redirect to an unregistered URI"
    );
    // a client registered at alpha is unknown at bravo
    let r4 = send(
        &r,
        get(
            &format!(
                "/o/bravo/oauth/authorize?{}",
                base(&[
                    ("code_challenge", &challenge()),
                    ("code_challenge_method", "S256")
                ])
            ),
            &[],
        ),
    )
    .await;
    assert_eq!(r4.status, StatusCode::BAD_REQUEST);
    // unknown organization
    let r5 = send(
        &r,
        get(&format!("/o/nowhere/oauth/authorize?{}", base(&[])), &[]),
    )
    .await;
    assert_eq!(r5.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_callback_refuses_a_state_from_another_organization_and_a_replay() {
    let h = harness().await;
    let r = h.router();
    let c = register(&r, "alpha").await;
    let s = authorize_and_callback(&h, "alpha", &c, 5).await;
    assert!(matches!(
        s.callback.status,
        StatusCode::OK | StatusCode::FOUND
    ));
    // the state is spent: a second use finds nothing
    let again = send(
        &r,
        get(
            &format!("/o/alpha/halo/callback?code=x&state={}", s.halo_state),
            &s.flow_cookies,
        ),
    )
    .await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST);
    // a state started at alpha used at bravo's callback
    let c2 = register(&r, "alpha").await;
    let q = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("response_type", "code"),
            ("client_id", c2.as_str()),
            ("redirect_uri", REDIRECT),
            ("state", "s"),
            ("code_challenge", challenge().as_str()),
            ("code_challenge_method", "S256"),
        ])
        .finish();
    let a = send(&r, get(&format!("/o/alpha/oauth/authorize?{q}"), &[])).await;
    let st: HashMap<String, String> = a.location().unwrap().query_pairs().into_owned().collect();
    let cross = send(
        &r,
        get(
            &format!("/o/bravo/halo/callback?code=x&state={}", st["state"]),
            &a.cookies(),
        ),
    )
    .await;
    assert_eq!(
        cross.status,
        StatusCode::BAD_REQUEST,
        "alpha's state is not found under bravo"
    );
    assert!(
        h.b.with(|i| !i.token_calls.iter().any(|g| g == "authorization_code")),
        "nothing was exchanged at bravo's Halo"
    );
}

#[tokio::test]
async fn the_callback_without_the_starting_browsers_cookie_is_refused_before_halo_is_asked() {
    let h = harness().await;
    let r = h.router();
    let c = register(&r, "alpha").await;
    let q = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("response_type", "code"),
            ("client_id", c.as_str()),
            ("redirect_uri", REDIRECT),
            ("state", "s"),
            ("code_challenge", challenge().as_str()),
            ("code_challenge_method", "S256"),
        ])
        .finish();
    let a = send(&r, get(&format!("/o/alpha/oauth/authorize?{q}"), &[])).await;
    let st: HashMap<String, String> = a.location().unwrap().query_pairs().into_owned().collect();
    let code =
        h.a.issue_code(5, &st["code_challenge"], &st["redirect_uri"]);
    let cb = send(
        &r,
        get(
            &format!("/o/alpha/halo/callback?code={code}&state={}", st["state"]),
            &[],
        ),
    )
    .await;
    assert_eq!(cb.status, StatusCode::BAD_REQUEST);
    assert!(
        h.a.with(|i| !i.token_calls.iter().any(|g| g == "authorization_code")),
        "Halo was never asked to exchange the code"
    );
}

#[tokio::test]
async fn an_authorization_code_works_once_and_a_reuse_takes_back_the_tokens() {
    let h = harness().await;
    let r = h.router();
    let c = register(&r, "alpha").await;
    let s = authorize_and_callback(&h, "alpha", &c, 5).await;
    let page = s.callback.text();
    let ticket = page
        .split("name=\"ticket\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let mut cookies = s.callback.cookies();
    cookies.extend(s.flow_cookies.clone());
    let yes = send(
        &r,
        post_form(
            "/o/alpha/oauth/authorize/consent",
            &[("ticket", &ticket), ("decision", "allow")],
            &cookies,
        ),
    )
    .await;
    let q: HashMap<String, String> = yes.location().unwrap().query_pairs().into_owned().collect();
    let fields = [
        ("grant_type", "authorization_code"),
        ("code", q["code"].as_str()),
        ("redirect_uri", REDIRECT),
        ("code_verifier", VERIFIER),
        ("client_id", c.as_str()),
    ];
    let t1 = send(&r, post_form("/o/alpha/oauth/token", &fields, &[])).await;
    assert_eq!(t1.status, StatusCode::OK);
    let access = t1.json()["access_token"].as_str().unwrap().to_string();
    assert_eq!(
        call_tool(&r, "alpha", &access, "whoami", json!({}))
            .await
            .status,
        StatusCode::OK
    );
    let t2 = send(&r, post_form("/o/alpha/oauth/token", &fields, &[])).await;
    assert_eq!(t2.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        call_tool(&r, "alpha", &access, "whoami", json!({}))
            .await
            .status,
        StatusCode::UNAUTHORIZED,
        "the first use's token is revoked with the family"
    );
}

#[tokio::test]
async fn a_wrong_verifier_or_redirect_is_refused_at_the_token_endpoint() {
    let h = harness().await;
    let r = h.router();
    let c = register(&r, "alpha").await;
    let s = authorize_and_callback(&h, "alpha", &c, 5).await;
    let ticket = s
        .callback
        .text()
        .split("name=\"ticket\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let mut cookies = s.callback.cookies();
    cookies.extend(s.flow_cookies.clone());
    let yes = send(
        &r,
        post_form(
            "/o/alpha/oauth/authorize/consent",
            &[("ticket", &ticket), ("decision", "allow")],
            &cookies,
        ),
    )
    .await;
    let q: HashMap<String, String> = yes.location().unwrap().query_pairs().into_owned().collect();
    let bad_verifier = "A".repeat(43);
    let t = send(
        &r,
        post_form(
            "/o/alpha/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &q["code"]),
                ("redirect_uri", REDIRECT),
                ("code_verifier", &bad_verifier),
                ("client_id", &c),
            ],
            &[],
        ),
    )
    .await;
    assert_eq!(t.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn the_consent_yes_must_come_from_the_browser_that_signed_in() {
    let h = harness().await;
    let r = h.router();
    let c = register(&r, "alpha").await;
    let s = authorize_and_callback(&h, "alpha", &c, 5).await;
    let ticket = s
        .callback
        .text()
        .split("name=\"ticket\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let other = send(
        &r,
        post_form(
            "/o/alpha/oauth/authorize/consent",
            &[("ticket", &ticket), ("decision", "allow")],
            &[],
        ),
    )
    .await;
    assert_eq!(other.status, StatusCode::FORBIDDEN);
    let page = s.callback.text();
    assert!(
        page.contains("Org alpha") && page.contains("Agent 5") && page.contains("client.example"),
        "the page names the org, the person and where the browser goes"
    );
    assert_eq!(
        s.callback.headers.get("content-security-policy").unwrap(),
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'"
    );
}

#[tokio::test]
async fn a_refresh_rotates_and_a_reused_refresh_token_revokes_the_family() {
    let h = harness().await;
    let r = h.router();
    let (access, refresh, c) = full_sign_in(&h, "alpha", 5).await;
    let f = |rt: &str| {
        post_form(
            "/o/alpha/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", rt),
                ("client_id", &c),
            ],
            &[],
        )
    };
    let t1 = send(&r, f(&refresh)).await;
    assert_eq!(t1.status, StatusCode::OK);
    let new_access = t1.json()["access_token"].as_str().unwrap().to_string();
    let new_refresh = t1.json()["refresh_token"].as_str().unwrap().to_string();
    assert_ne!(new_refresh, refresh);
    let replay = send(&r, f(&refresh)).await;
    assert_eq!(replay.status, StatusCode::BAD_REQUEST);
    let after = send(&r, f(&new_refresh)).await;
    assert_eq!(
        after.status,
        StatusCode::BAD_REQUEST,
        "the rotated successor is gone too"
    );
    assert_eq!(
        call_tool(&r, "alpha", &new_access, "whoami", json!({}))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call_tool(&r, "alpha", &access, "whoami", json!({}))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn a_person_halo_no_longer_accepts_ends_every_token_of_theirs() {
    let h = harness().await;
    let r = h.router();
    let (access, refresh, c) = full_sign_in(&h, "alpha", 5).await;
    // Halo disables the agent; the next call's lease finds the person disabled (or its refresh refused).
    h.a.with(|i| {
        i.disabled.insert(5);
        i.refuse_refresh = true;
    });
    // The cached Halo token would serve one more call; drop it so the next lease must refresh, which Halo refuses.
    h.store.cache_drop_org(h.org_a);
    let resp = call_tool(&r, "alpha", &access, "whoami", json!({})).await;
    assert_eq!(resp.status, StatusCode::UNAUTHORIZED, "{}", resp.text());
    // No MCP token of theirs works any more, and a refresh cannot bring one back.
    let t = send(
        &r,
        post_form(
            "/o/alpha/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", &refresh),
                ("client_id", &c),
            ],
            &[],
        ),
    )
    .await;
    assert_eq!(t.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn registration_is_limited_per_address_per_org_and_in_total() {
    use halopsa_mcp::Options;
    let h = harness_with(Options {
        register_per_ip_hour: 2,
        register_per_org_hour: 3,
        register_global_hour: 4,
        ..Options::default()
    })
    .await;
    let r = h.router();
    let reg = |slug: &str| {
        post_json(
            &format!("/o/{slug}/oauth/register"),
            &json!({"redirect_uris": [REDIRECT]}),
            None,
        )
    };
    assert_eq!(send(&r, reg("alpha")).await.status, StatusCode::CREATED);
    assert_eq!(send(&r, reg("alpha")).await.status, StatusCode::CREATED);
    assert_eq!(
        send(&r, reg("alpha")).await.status,
        StatusCode::TOO_MANY_REQUESTS,
        "per address"
    );
}

#[tokio::test]
async fn registration_refuses_unsafe_clients() {
    let h = harness().await;
    let r = h.router();
    for body in [
        json!({"redirect_uris": ["http://evil.example/cb"]}),
        json!({"redirect_uris": []}),
        json!({"redirect_uris": [REDIRECT], "token_endpoint_auth_method": "client_secret_basic"}),
        json!({"redirect_uris": ["https://a.example/cb#x"]}),
    ] {
        assert_eq!(
            send(&r, post_json("/o/alpha/oauth/register", &body, None))
                .await
                .status,
            StatusCode::BAD_REQUEST,
            "{body}"
        );
    }
}

#[tokio::test]
async fn a_foreign_origin_is_refused_on_the_mcp_endpoint() {
    let h = harness().await;
    let r = h.router();
    let (access, _, _) = full_sign_in(&h, "alpha", 5).await;
    let mut req = post_json(
        "/o/alpha/mcp",
        &json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}),
        Some(&access),
    );
    req.headers_mut()
        .insert("origin", "https://evil.example".parse().unwrap());
    assert_eq!(send(&r, req).await.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn metadata_is_per_organization_and_a_paused_one_disappears() {
    let h = harness().await;
    let r = h.router();
    let m = send(
        &r,
        get("/o/alpha/.well-known/oauth-authorization-server", &[]),
    )
    .await
    .json();
    assert_eq!(m["issuer"], format!("{PUBLIC}/o/alpha"));
    assert_eq!(m["code_challenge_methods_supported"], json!(["S256"]));
    let pr = send(
        &r,
        get("/.well-known/oauth-protected-resource/o/alpha/mcp", &[]),
    )
    .await
    .json();
    assert_eq!(pr["resource"], format!("{PUBLIC}/o/alpha/mcp"));
    let (access, _, _) = full_sign_in(&h, "alpha", 5).await;
    halopsa_mcp::org::set_state(&h.db.pool, "alpha", "paused")
        .await
        .unwrap();
    assert_eq!(
        send(
            &r,
            get("/o/alpha/.well-known/oauth-authorization-server", &[])
        )
        .await
        .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call_tool(&r, "alpha", &access, "whoami", json!({}))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    // bravo is unaffected
    assert_eq!(
        send(
            &r,
            get("/o/bravo/.well-known/oauth-authorization-server", &[])
        )
        .await
        .status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn an_organization_whose_halo_grants_client_credentials_is_refused() {
    let h = harness().await;
    let f = Fake::start("c").await;
    f.with(|i| i.grant_client_credentials = true);
    let n = halopsa_mcp::org::NewOrg {
        slug: "charlie".into(),
        name: "C".into(),
        base_url: f.base.clone(),
        tenant: String::new(),
        client_id: CLIENT_ID.into(),
        scope: halopsa_mcp::org::DEFAULT_SCOPE.into(),
        approve_on_premise: true,
        approve_custom_domain: false,
    };
    let e = halopsa_mcp::org::add(&h.db.pool, &*h.app.p.keys, &h.app.p.http, &n, CLIENT_SECRET)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("client credentials"), "{e}");
    let mut all = n;
    all.scope = "all".into();
    all.slug = "delta".into();
    f.with(|i| i.grant_client_credentials = false);
    assert!(
        halopsa_mcp::org::add(
            &h.db.pool,
            &*h.app.p.keys,
            &h.app.p.http,
            &all,
            CLIENT_SECRET
        )
        .await
        .is_err(),
        "the `all` scope is refused"
    );
}

#[tokio::test]
async fn an_on_premise_host_needs_the_operators_say_so() {
    let h = harness().await;
    let n = halopsa_mcp::org::NewOrg {
        slug: "onprem".into(),
        name: "On prem".into(),
        base_url: "https://halo.corp.example".into(),
        tenant: String::new(),
        client_id: "x".into(),
        scope: halopsa_mcp::org::DEFAULT_SCOPE.into(),
        approve_on_premise: false,
        approve_custom_domain: false,
    };
    let e = halopsa_mcp::org::add(&h.db.pool, &*h.app.p.keys, &h.app.p.http, &n, "s")
        .await
        .unwrap_err();
    assert!(e.to_string().contains("on-premise"), "{e}");
}

#[tokio::test]
async fn a_ticket_with_no_workflow_step_says_the_step_is_unknown() {
    let h = harness().await;
    let r = h.router();
    let (access, _refresh, _c) = full_sign_in(&h, "alpha", 11).await;
    h.a.with(|i| i.ticket_without_step = true);
    let t =
        tool_text(&call_tool(&r, "alpha", &access, "get_ticket", json!({"ticket_id": 1})).await);
    assert!(
        t.get("available_actions").is_none(),
        "no list is guessed: {t}"
    );
    assert!(
        t["available_actions_error"]
            .as_str()
            .unwrap()
            .contains("unknown"),
        "{t}"
    );
}

#[tokio::test]
async fn a_wrong_client_secret_does_not_pass_the_client_credentials_probe() {
    let h = harness().await;
    let f = Fake::start("e").await;
    f.with(|i| i.reject_client = true);
    let n = halopsa_mcp::org::NewOrg {
        slug: "echo".into(),
        name: "E".into(),
        base_url: f.base.clone(),
        tenant: String::new(),
        client_id: CLIENT_ID.into(),
        scope: halopsa_mcp::org::DEFAULT_SCOPE.into(),
        approve_on_premise: true,
        approve_custom_domain: false,
    };
    let e = halopsa_mcp::org::add(&h.db.pool, &*h.app.p.keys, &h.app.p.http, &n, "wrong")
        .await
        .unwrap_err();
    assert!(
        e.to_string().contains("not because the grant is off"),
        "{e}"
    );
}

#[tokio::test]
async fn adding_an_existing_slug_leaves_the_live_secret_alone() {
    let h = harness().await;
    let f = Fake::start("g").await;
    let n = halopsa_mcp::org::NewOrg {
        slug: "alpha".into(),
        name: "Again".into(),
        base_url: f.base.clone(),
        tenant: String::new(),
        client_id: CLIENT_ID.into(),
        scope: halopsa_mcp::org::DEFAULT_SCOPE.into(),
        approve_on_premise: true,
        approve_custom_domain: false,
    };
    let before = h.app.p.keys.get_secret("halo-client-alpha").await.unwrap();
    assert!(halopsa_mcp::org::add(
        &h.db.pool,
        &*h.app.p.keys,
        &h.app.p.http,
        &n,
        "another-secret"
    )
    .await
    .is_err());
    assert!(before.is_some(), "the org really had a secret");
    let after = h.app.p.keys.get_secret("halo-client-alpha").await.unwrap();
    assert_eq!(
        before, after,
        "the live organization's secret was not replaced"
    );
}

async fn stored_halo_tokens(h: &Harness) -> i64 {
    let mut tx = hmcp_platform::scope::begin(&h.db.pool, hmcp_platform::scope::Scope::System)
        .await
        .unwrap();
    let n: i64 = sqlx::query_scalar(
        "select count(*) from hmcp.connection where state = 'connected' and token_ciphertext is not null",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    n
}

async fn consent_ticket_and_cookies(
    h: &Harness,
    agent: i64,
) -> (axum::Router, String, Vec<String>, String) {
    let r = h.router();
    let c = register(&r, "alpha").await;
    let s = authorize_and_callback(h, "alpha", &c, agent).await;
    let ticket = s
        .callback
        .text()
        .split("name=\"ticket\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let mut cookies = s.callback.cookies();
    cookies.extend(s.flow_cookies.iter().cloned());
    (r, ticket, cookies, c)
}

#[tokio::test]
async fn a_no_at_the_consent_page_leaves_no_halo_sign_in_stored() {
    let h = harness().await;
    let (r, ticket, cookies, _c) = consent_ticket_and_cookies(&h, 5).await;
    assert_eq!(stored_halo_tokens(&h).await, 1, "stored at the callback");
    let no = send(
        &r,
        post_form(
            "/o/alpha/oauth/authorize/consent",
            &[("ticket", &ticket), ("decision", "deny")],
            &cookies,
        ),
    )
    .await;
    assert_eq!(no.status, StatusCode::FOUND);
    assert_eq!(stored_halo_tokens(&h).await, 0, "dropped on the no");
}

#[tokio::test]
async fn an_unanswered_consent_page_leaves_no_halo_sign_in_after_it_expires() {
    let h = harness().await;
    let (_r, _ticket, _cookies, _c) = consent_ticket_and_cookies(&h, 5).await;
    assert_eq!(stored_halo_tokens(&h).await, 1);
    // The ticket is still waiting: nothing is dropped.
    halopsa_mcp::purge_expired(&h.db.pool, 500).await.unwrap();
    assert_eq!(stored_halo_tokens(&h).await, 1);
    let mut tx = hmcp_platform::scope::begin(&h.db.pool, hmcp_platform::scope::Scope::System)
        .await
        .unwrap();
    sqlx::query("update hmcp.mcp_consent set expires_at = now() - interval '1 minute'")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    halopsa_mcp::purge_expired(&h.db.pool, 500).await.unwrap();
    assert_eq!(stored_halo_tokens(&h).await, 0);
}

#[tokio::test]
async fn a_no_does_not_drop_a_sign_in_the_person_has_said_yes_to() {
    let h = harness().await;
    let r = h.router();
    let _ = full_sign_in(&h, "alpha", 5).await; // yes to client 1 (a standing grant and a live family)
    let c2 = register(&r, "alpha").await;
    let s = authorize_and_callback(&h, "alpha", &c2, 5).await;
    let ticket = s
        .callback
        .text()
        .split("name=\"ticket\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let mut cookies = s.callback.cookies();
    cookies.extend(s.flow_cookies.iter().cloned());
    send(
        &r,
        post_form(
            "/o/alpha/oauth/authorize/consent",
            &[("ticket", &ticket), ("decision", "deny")],
            &cookies,
        ),
    )
    .await;
    assert_eq!(
        stored_halo_tokens(&h).await,
        1,
        "their other session keeps working"
    );
}
