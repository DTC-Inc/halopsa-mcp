//! What every crate shares: config, the per-org hash-chained audit log, key wrapping and named secrets (Key Vault), the pinned
//! egress guard, and the organization-scoped transaction. Moved from dtc-mcp's platform crate (commit eba832c, Glossa, 2026-12-18),
//! with Entra sign-in, sessions and roles left behind and the organization added.
#![allow(clippy::double_must_use)] // async_trait trips this lint on current clippy; the returned future is the only must_use
pub mod audit;
pub mod config;
pub mod egress;
pub mod error;
pub mod keys;
pub mod scope;
#[cfg(feature = "testing")]
pub mod testing;

use config::Config;
use sqlx::PgPool;
use std::sync::Arc;

pub struct AppState {
    pub cfg: Config,
    pub db: PgPool,
    pub http: reqwest::Client,
    pub keys: Arc<dyn keys::Keys>,
}

pub type Shared = Arc<AppState>;

/// Every table, in the `hmcp` schema: `migrations/` at the repo root, one dir, reserved number ranges per area.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

/// How the platform connects: every connection's search_path is `hmcp`, so sqlx keeps `_sqlx_migrations` there and nothing
/// lands in `public`. The role needs only CONNECT on the database and ownership of `hmcp`.
pub fn connect_options(url: &str) -> Result<sqlx::postgres::PgConnectOptions, sqlx::Error> {
    use std::str::FromStr;
    Ok(sqlx::postgres::PgConnectOptions::from_str(url)?.options([("search_path", "hmcp")]))
}

/// Brings the `hmcp` schema up to date. The schema is made by whoever owns the database, or here when pg_namespace has no row for it.
pub async fn migrate(db: &PgPool) -> anyhow::Result<()> {
    sqlx::query("do $$ begin if not exists (select 1 from pg_namespace where nspname = 'hmcp') then create schema hmcp; end if; end $$")
        .execute(db).await.map_err(|e| anyhow::anyhow!("the hmcp schema doesn't exist and couldn't be created: {e}"))?;
    MIGRATOR.run(db).await?;
    Ok(())
}

pub fn state(cfg: Config, db: PgPool) -> anyhow::Result<Shared> {
    let http = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .user_agent("halopsa-mcp")
        .build()?;
    let keys = keys::from_config(&cfg.keys, http.clone())?;
    Ok(Arc::new(AppState {
        cfg,
        db,
        http,
        keys,
    }))
}

/// Row-level security is the organization boundary, and a superuser or a role with BYPASSRLS reads past it. In prod the server
/// refuses to start as one; in dev it says so loudly (a local Postgres is usually one).
pub async fn require_rls_bound_role(db: &PgPool, env: &config::Env) -> anyhow::Result<()> {
    let (role, sup, byp): (String, bool, bool) = sqlx::query_as("select current_user::text, rolsuper, rolbypassrls from pg_roles where rolname = current_user").fetch_one(db).await?;
    if sup || byp {
        if *env == config::Env::Prod {
            anyhow::bail!("database role {role} is a superuser or has BYPASSRLS, which reads past the organization boundary; use a role without either");
        }
        tracing::warn!(role, "the database role bypasses row-level security: organization isolation is NOT enforced in this run");
    }
    Ok(())
}
