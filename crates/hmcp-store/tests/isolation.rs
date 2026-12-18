//! One organization's session can't read or write another's rows, in any table that holds an organization's data.
//!
//! The suite proves it ran: every table is first seeded with one row per organization and read back under the system scope (so
//! the rows exist), then read under each organization's scope (its own row only) and with no scope at all (nothing). And the pool
//! is a role without BYPASSRLS (hmcp_platform::testing asserts it), so a pass can't be a superuser reading past the policy.
use hmcp_platform::audit::{self, ActorKind, Event};
use hmcp_platform::scope::{self, Scope};
use hmcp_platform::testing::{local_keys, TestDb};
use hmcp_store::{Store, Subject};
use sqlx::PgPool;
use uuid::Uuid;

const AGENT: i64 = 1; // the SAME Halo agent id in both organizations: a person is (org, agent), never the agent id alone

/// Every table that holds an organization's rows, with the org column. `org` itself is readable by design (see the migration).
const TABLES: &[&str] = &[
    "person",
    "connection",
    "halo_login",
    "mcp_client",
    "mcp_grant",
    "mcp_consent",
    "mcp_code",
    "mcp_family",
    "mcp_token",
    "org_schema",
    "run",
    "audit_event",
];

struct Fixture {
    db: TestDb,
    a: Uuid,
    b: Uuid,
}

async fn seed_org(pool: &PgPool, slug: &str, store: &Store) -> Uuid {
    let mut tx = scope::begin(pool, Scope::System).await.unwrap();
    let org: Uuid = sqlx::query_scalar("insert into hmcp.org (slug, name, halo_base_url, halo_client_id, halo_secret_ref) values ($1, $1, $2, 'client', 'secret-ref') returning id")
        .bind(slug).bind(format!("https://{slug}.halopsa.com")).fetch_one(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();

    let mut tx = scope::begin(pool, Scope::Org(org)).await.unwrap();
    sqlx::query("insert into hmcp.person (org_id, halo_agent_id, name) values ($1, $2, $3)")
        .bind(org)
        .bind(AGENT)
        .bind(format!("agent of {slug}"))
        .execute(&mut *tx)
        .await
        .unwrap();
    let client = format!("client-{slug}");
    sqlx::query("insert into hmcp.mcp_client (client_id, org_id, client_name, redirect_uris) values ($1, $2, 'c', array['https://x.example/cb'])").bind(&client).bind(org).execute(&mut *tx).await.unwrap();
    sqlx::query("insert into hmcp.mcp_grant (org_id, agent_id, client_id) values ($1, $2, $3)")
        .bind(org)
        .bind(AGENT)
        .bind(&client)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("insert into hmcp.halo_login (state_hash, org_id, verifier, browser_hash, client_id, redirect_uri, code_challenge, client_state, expires_at) values ($1, $2, 'v', $1, $3, 'https://x.example/cb', 'c', 's', now() + interval '10 minutes')")
        .bind(slug.as_bytes()).bind(org).bind(&client).execute(&mut *tx).await.unwrap();
    sqlx::query("insert into hmcp.mcp_consent (ticket_hash, org_id, agent_id, client_id, redirect_uri, code_challenge, state, browser_hash, expires_at) values ($1, $2, $3, $4, 'https://x.example/cb', 'c', 's', $1, now() + interval '10 minutes')")
        .bind(slug.as_bytes()).bind(org).bind(AGENT).bind(&client).execute(&mut *tx).await.unwrap();
    sqlx::query("insert into hmcp.mcp_code (code_hash, org_id, agent_id, client_id, redirect_uri, code_challenge, expires_at) values ($1, $2, $3, $4, 'https://x.example/cb', 'c', now() + interval '1 minute')")
        .bind(slug.as_bytes()).bind(org).bind(AGENT).bind(&client).execute(&mut *tx).await.unwrap();
    let family = Uuid::new_v4();
    sqlx::query("insert into hmcp.mcp_family (family_id, org_id, agent_id, client_id, expires_at) values ($1, $2, $3, $4, now() + interval '7 days')").bind(family).bind(org).bind(AGENT).bind(&client).execute(&mut *tx).await.unwrap();
    sqlx::query("insert into hmcp.mcp_token (family_id, org_id, agent_id, client_id, kind, token_hash, expires_at) values ($1, $2, $3, $4, 'access', $5, now() + interval '1 hour')")
        .bind(family).bind(org).bind(AGENT).bind(&client).bind(slug.as_bytes()).execute(&mut *tx).await.unwrap();
    sqlx::query(
        "insert into hmcp.org_schema (org_id, version, hash, body) values ($1, 1, 'h', '{}')",
    )
    .bind(org)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query("insert into hmcp.run (org_id, agent_id, kind) values ($1, $2, 'tool')")
        .bind(org)
        .bind(AGENT)
        .execute(&mut *tx)
        .await
        .unwrap();
    audit::record_in(
        &mut tx,
        Event {
            org: Some(org),
            actor: slug,
            actor_kind: ActorKind::Person,
            action: "test.seed",
            target: None,
            detail: serde_json::json!({}),
            request_id: None,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    // The connection goes through the store, so it is sealed the way production seals it.
    store
        .put_refresh(
            &Subject::new(org, AGENT),
            "halo",
            &format!("refresh-of-{slug}"),
            &["read:tickets".to_string()],
            None,
            None,
        )
        .await
        .unwrap();
    org
}

async fn fixture() -> Fixture {
    let db = TestDb::new().await;
    let store = Store::new(db.pool.clone(), local_keys());
    let a = seed_org(&db.pool, "alpha", &store).await;
    let b = seed_org(&db.pool, "bravo", &store).await;
    Fixture { db, a, b }
}

async fn count(pool: &PgPool, scope: Option<Scope>, table: &str) -> i64 {
    let q = format!("select count(*) from hmcp.{table}");
    match scope {
        Some(s) => {
            let mut tx = scope::begin(pool, s).await.unwrap();
            let n = sqlx::query_scalar(&q).fetch_one(&mut *tx).await.unwrap();
            tx.commit().await.unwrap();
            n
        }
        // A transaction begun any other way: no scope was ever set.
        None => {
            let mut tx = pool.begin().await.unwrap();
            let n = sqlx::query_scalar(&q).fetch_one(&mut *tx).await.unwrap();
            tx.commit().await.unwrap();
            n
        }
    }
}

#[tokio::test]
async fn every_table_shows_an_org_only_its_own_rows() {
    let f = fixture().await;
    let p = &f.db.pool;
    for t in TABLES {
        // It ran: both orgs' rows exist (the system scope sees all).
        let all = count(p, Some(Scope::System), t).await;
        assert!(
            all >= 2,
            "{t}: the fixture seeded one row per org, the system scope saw {all}"
        );
        let (na, nb) = (
            count(p, Some(Scope::Org(f.a)), t).await,
            count(p, Some(Scope::Org(f.b)), t).await,
        );
        assert_eq!(
            na + nb,
            all,
            "{t}: each org sees its own rows and the two together are every row"
        );
        assert!(na >= 1 && nb >= 1, "{t}: org A saw {na}, org B saw {nb}");
        assert_eq!(
            count(p, None, t).await,
            0,
            "{t}: a transaction with no scope sees nothing"
        );
    }
    f.db.drop_db().await;
}

#[tokio::test]
async fn an_org_cannot_write_into_or_change_another_orgs_rows() {
    let f = fixture().await;
    let p = &f.db.pool;
    // Updates and deletes under A find none of B's rows, in every table that has a plain column to touch.
    for (table, set) in [
        ("person", "name = 'x'"),
        ("connection", "refresh_failures = 9"),
        ("run", "status = 'failure'"),
        ("org_schema", "hash = 'x'"),
        ("mcp_family", "revoked_at = now()"),
    ] {
        let mut tx = scope::begin(p, Scope::Org(f.a)).await.unwrap();
        let n = sqlx::query(&format!("update hmcp.{table} set {set} where org_id = $1"))
            .bind(f.b)
            .execute(&mut *tx)
            .await
            .unwrap()
            .rows_affected();
        assert_eq!(n, 0, "{table}: org A changed {n} of org B's rows");
        let n = sqlx::query(&format!("delete from hmcp.{table} where org_id = $1"))
            .bind(f.b)
            .execute(&mut *tx)
            .await
            .unwrap()
            .rows_affected();
        assert_eq!(n, 0, "{table}: org A deleted {n} of org B's rows");
        tx.commit().await.unwrap();
    }
    // B's data is all still there, unchanged.
    assert_eq!(count(p, Some(Scope::Org(f.b)), "person").await, 1);
    let mut tx = scope::begin(p, Scope::Org(f.b)).await.unwrap();
    let name: String = sqlx::query_scalar("select name from hmcp.person where org_id = $1")
        .bind(f.b)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(name, "agent of bravo");
    tx.commit().await.unwrap();

    // Inserts naming B under A's scope are refused, for the person and for a sealed connection alike.
    let mut tx = scope::begin(p, Scope::Org(f.a)).await.unwrap();
    let e = sqlx::query(
        "insert into hmcp.person (org_id, halo_agent_id, name) values ($1, 2, 'intruder')",
    )
    .bind(f.b)
    .execute(&mut *tx)
    .await
    .unwrap_err();
    assert!(e.to_string().contains("row-level security"), "{e}");
    drop(tx);
    let mut tx = scope::begin(p, Scope::Org(f.a)).await.unwrap();
    let e = sqlx::query("insert into hmcp.run (org_id, agent_id, kind) values ($1, 1, 'tool')")
        .bind(f.b)
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("row-level security"), "{e}");
    drop(tx);
    // An org can't be created, changed or removed from an org scope: only the operator's system scope writes it.
    let mut tx = scope::begin(p, Scope::Org(f.a)).await.unwrap();
    assert!(sqlx::query("insert into hmcp.org (slug, name, halo_base_url, halo_client_id, halo_secret_ref) values ('mallory', 'm', 'https://m.halopsa.com', 'c', 's')").execute(&mut *tx).await.is_err());
    drop(tx);
    let mut tx = scope::begin(p, Scope::Org(f.a)).await.unwrap();
    assert_eq!(
        sqlx::query("update hmcp.org set halo_base_url = 'https://evil.example' where id = $1")
            .bind(f.b)
            .execute(&mut *tx)
            .await
            .unwrap()
            .rows_affected(),
        0
    );
    tx.commit().await.unwrap();
    f.db.drop_db().await;
}

#[tokio::test]
async fn a_row_cannot_join_one_orgs_person_or_client_to_another_org() {
    let f = fixture().await;
    let mut tx = scope::begin(&f.db.pool, Scope::System).await.unwrap();
    // The system scope sees everything, so only the foreign keys stand between org A's grant and org B's client.
    let e = sqlx::query(
        "insert into hmcp.mcp_grant (org_id, agent_id, client_id) values ($1, 1, 'client-bravo')",
    )
    .bind(f.a)
    .execute(&mut *tx)
    .await
    .unwrap_err();
    assert!(e.to_string().contains("foreign key"), "{e}");
    drop(tx);
    let mut tx = scope::begin(&f.db.pool, Scope::System).await.unwrap();
    let e = sqlx::query(
        "insert into hmcp.connection (org_id, agent_id, vendor) values ($1, 99, 'halo')",
    )
    .bind(f.a)
    .execute(&mut *tx)
    .await
    .unwrap_err();
    assert!(
        e.to_string().contains("foreign key"),
        "a connection needs a person of the same org: {e}"
    );
    drop(tx);
    f.db.drop_db().await;
}

#[tokio::test]
async fn the_store_reaches_only_its_own_orgs_connection() {
    let f = fixture().await;
    let store = Store::new(f.db.pool.clone(), local_keys());
    let (sa, sb) = (Subject::new(f.a, AGENT), Subject::new(f.b, AGENT));
    // Same agent id in both orgs, two different connections, each visible only to its own subject.
    assert_eq!(store.list(&sa).await.unwrap().len(), 1);
    assert_eq!(store.list(&sb).await.unwrap().len(), 1);
    // A subject of an org that doesn't exist sees nothing and can't be made to see another's by guessing its agent id.
    assert!(store
        .list(&Subject::new(Uuid::new_v4(), AGENT))
        .await
        .unwrap()
        .is_empty());
    // Revoking A's connection leaves B's untouched.
    store.revoke(&sa, "halo").await.unwrap();
    assert_eq!(store.list(&sa).await.unwrap()[0].state, "revoked");
    assert_eq!(store.list(&sb).await.unwrap()[0].state, "connected");
    f.db.drop_db().await;
}

#[tokio::test]
async fn each_org_has_its_own_audit_chain_that_verifies_alone() {
    let f = fixture().await;
    let p = &f.db.pool;
    for org in [f.a, f.b] {
        for n in 0..3 {
            audit::record(
                p,
                Event {
                    org: Some(org),
                    actor: "t",
                    actor_kind: ActorKind::App,
                    action: &format!("test.{n}"),
                    target: None,
                    detail: serde_json::json!({}),
                    request_id: None,
                },
            )
            .await
            .unwrap();
        }
    }
    audit::record(
        p,
        Event {
            org: None,
            actor: "t",
            actor_kind: ActorKind::System,
            action: "system.test",
            target: None,
            detail: serde_json::json!({}),
            request_id: None,
        },
    )
    .await
    .unwrap();
    for org in [Some(f.a), Some(f.b), None] {
        assert_eq!(
            audit::verify(p, org).await.unwrap(),
            None,
            "{org:?}'s chain holds"
        );
    }
    // The chains are separate: each org's first row has no predecessor, and an org's list holds none of the other's rows.
    for org in [f.a, f.b] {
        let rows = audit::list(p, org, 100, None).await.unwrap();
        assert!(rows.len() >= 4, "{} rows", rows.len());
        let mut tx = scope::begin(p, Scope::Org(org)).await.unwrap();
        let first_prev: Option<Vec<u8>> =
            sqlx::query_scalar("select prev_hash from hmcp.audit_event order by id limit 1")
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        assert!(
            first_prev.is_none(),
            "an org's chain starts at its own first row"
        );
        let foreign: i64 = sqlx::query_scalar(
            "select count(*) from hmcp.audit_event where org_id is distinct from $1",
        )
        .bind(org)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert_eq!(foreign, 0);
        tx.commit().await.unwrap();
    }
    // An org scope can't write into the system's chain, or another org's.
    let e = audit::record(
        p,
        Event {
            org: None,
            actor: "t",
            actor_kind: ActorKind::App,
            action: "x",
            target: None,
            detail: serde_json::json!({}),
            request_id: None,
        },
    );
    drop(e); // (record() scopes by the event's own org, so build the cross-write by hand:)
    let mut tx = scope::begin(p, Scope::Org(f.a)).await.unwrap();
    let err = audit::record_in(
        &mut tx,
        Event {
            org: Some(f.b),
            actor: "t",
            actor_kind: ActorKind::App,
            action: "x",
            target: None,
            detail: serde_json::json!({}),
            request_id: None,
        },
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("row-level security"), "{err}");
    drop(tx);
    // And the log is append-only.
    let mut tx = scope::begin(p, Scope::Org(f.a)).await.unwrap();
    assert!(sqlx::query("update hmcp.audit_event set action = 'edited'")
        .execute(&mut *tx)
        .await
        .is_err());
    drop(tx);
    f.db.drop_db().await;
}

#[tokio::test]
async fn no_table_holds_a_plain_access_token_or_secret() {
    let f = fixture().await;
    let cols: Vec<(String, String)> = sqlx::query_as("select table_name::text, column_name::text from information_schema.columns where table_schema = 'hmcp'").fetch_all(&f.db.pool).await.unwrap();
    assert!(
        cols.len() > 50,
        "the column listing ran ({} columns)",
        cols.len()
    );
    for (t, c) in &cols {
        assert!(
            !matches!(
                c.as_str(),
                "access_token"
                    | "refresh_token"
                    | "client_secret"
                    | "secret"
                    | "password"
                    | "bearer"
            ),
            "{t}.{c} looks like a stored credential"
        );
    }
    // The org holds the NAME of its client secret, never the secret.
    assert!(cols
        .iter()
        .any(|(t, c)| t == "org" && c == "halo_secret_ref"));
    // The one refresh token is ciphertext: it is not the plaintext bytes.
    let mut tx = scope::begin(&f.db.pool, Scope::System).await.unwrap();
    let ct: Vec<u8> =
        sqlx::query_scalar("select token_ciphertext from hmcp.connection where org_id = $1")
            .bind(f.a)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert!(!ct
        .windows(b"refresh-of-alpha".len())
        .any(|w| w == b"refresh-of-alpha"));
    // A run keeps ids and calls, never a result or output.
    for (t, c) in &cols {
        if t == "run" {
            assert!(
                !["result", "args", "output", "console", "logs"].contains(&c.as_str()),
                "run.{c}"
            );
        }
    }
    f.db.drop_db().await;
}

#[tokio::test]
async fn the_org_table_cannot_be_listed_and_the_slug_lookup_returns_no_secret_name() {
    let f = fixture().await;
    let p = &f.db.pool;
    let store = Store::new(p.clone(), local_keys());
    // The org table: each org scope sees its own row, no scope sees none, only the system scope sees them all.
    assert_eq!(count(p, Some(Scope::System), "org").await, 2);
    assert_eq!(count(p, Some(Scope::Org(f.a)), "org").await, 1);
    assert_eq!(count(p, None, "org").await, 0);
    let mut tx = scope::begin(p, Scope::Org(f.a)).await.unwrap();
    let other: Option<Uuid> = sqlx::query_scalar("select id from hmcp.org where id = $1")
        .bind(f.b)
        .fetch_optional(&mut *tx)
        .await
        .unwrap();
    assert!(other.is_none(), "org A reads org B's row");
    tx.commit().await.unwrap();
    // The slug lookup: exact match, four columns, nothing else.
    let r = store
        .org_by_slug("bravo")
        .await
        .unwrap()
        .expect("a registered slug resolves");
    assert_eq!(
        (
            r.id,
            r.state.as_str(),
            r.halo_base_url.as_str(),
            r.halo_tenant.as_str()
        ),
        (f.b, "active", "https://bravo.halopsa.com", "")
    );
    assert!(store.org_by_slug("nobody").await.unwrap().is_none());
    assert!(
        store.org_by_slug("%").await.unwrap().is_none(),
        "a pattern is not a listing"
    );
    assert!(store.org_by_slug("").await.unwrap().is_none());
    let cols: Vec<String> = sqlx::query_scalar("select attname::text from pg_attribute where attrelid = 'hmcp.org_resolve(text)'::regprocedure::oid and false union all select unnest(proargnames) from pg_proc where oid = 'hmcp.org_resolve(text)'::regprocedure").fetch_all(p).await.unwrap();
    assert!(
        !cols
            .iter()
            .any(|c| c.contains("secret") || c.contains("client")),
        "{cols:?}"
    );
    // The lookup puts the caller's scope back: after it, an unscoped transaction still sees nothing.
    let mut tx = p.begin().await.unwrap();
    let _ = sqlx::query("select * from hmcp.org_resolve('alpha')")
        .fetch_all(&mut *tx)
        .await
        .unwrap();
    let n: i64 = sqlx::query_scalar("select count(*) from hmcp.org")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(n, 0, "the lookup left the system scope on");
    tx.commit().await.unwrap();
    // The system walk the refresher uses lists both, and each org's full row is read under its own scope.
    assert_eq!(store.org_ids().await.unwrap().len(), 2);
    assert_eq!(store.org(f.a).await.unwrap().unwrap().slug, "alpha");
    f.db.drop_db().await;
}

#[tokio::test]
async fn prod_refuses_a_role_that_bypasses_row_level_security() {
    use hmcp_platform::config::Env;
    let f = fixture().await;
    // The test pool's role is bound by RLS: both environments accept it.
    hmcp_platform::require_rls_bound_role(&f.db.pool, &Env::Prod)
        .await
        .unwrap();
    // The admin connection (a superuser on the test server) is refused in prod and tolerated in dev.
    let admin = sqlx::PgPool::connect(&std::env::var("TEST_DATABASE_URL").unwrap())
        .await
        .unwrap();
    let is_super: bool = sqlx::query_scalar(
        "select rolsuper or rolbypassrls from pg_roles where rolname = current_user",
    )
    .fetch_one(&admin)
    .await
    .unwrap();
    assert!(is_super, "the admin role of the test server is expected to bypass RLS; otherwise this test proves nothing");
    assert!(hmcp_platform::require_rls_bound_role(&admin, &Env::Prod)
        .await
        .is_err());
    hmcp_platform::require_rls_bound_role(&admin, &Env::Dev)
        .await
        .unwrap();
    f.db.drop_db().await;
}
