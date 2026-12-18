//! The standalone HaloPSA MCP server. The sign-in relay, the MCP endpoint and the tools are added on this branch;
//! for now the binary starts, reads its configuration and migrates the database.

use anyhow::Result;
use hmcp_platform::config::Config;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let cfg = Config::from_env()?;
    let opts = hmcp_platform::connect_options(&cfg.database_url)?;
    let db = sqlx::postgres::PgPoolOptions::new().max_connections(10).connect_with(opts).await?;
    hmcp_platform::require_rls_bound_role(&db, &cfg.env).await?;
    hmcp_platform::migrate(&db).await?;
    tracing::info!("migrated; the MCP endpoint is not wired yet");
    Ok(())
}
