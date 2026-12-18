//! The standalone HaloPSA MCP server.
//!
//!   halopsa-mcp                      serve (the default)
//!   halopsa-mcp org add --slug S --name N --url https://x.halopsa.com --client-id ID [--tenant T] [--scope "…"] [--approve-on-premise]
//!                                    reads the Halo application's client secret from stdin, never from an argument
//!   halopsa-mcp org list | pause SLUG | resume SLUG
use anyhow::{bail, Context, Result};
use halopsa_mcp::halo::{HaloAgentCheck, HttpHalo};
use halopsa_mcp::{org, router, App, Local, Options};
use hmcp_platform::config::{Config, Env};
use hmcp_store::{Leaser, Store};
use std::io::Read;
use std::net::SocketAddr;
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    if hmcp_platform::egress::relaxed_build() {
        bail!("this binary was built with the test-only relaxed egress policy; refusing to run");
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cfg = Config::from_env()?;
    let opts = sqlx::postgres::PgPoolOptions::new().max_connections(10);
    let db = opts
        .connect_with(hmcp_platform::connect_options(&cfg.database_url)?)
        .await
        .context("connecting to the database")?;
    hmcp_platform::require_rls_bound_role(&db, &cfg.env).await?;
    hmcp_platform::migrate(&db).await?;
    let st = hmcp_platform::state(cfg, db)?;

    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        [] | ["serve"] => serve(st).await,
        ["org", "add", rest @ ..] => {
            let flag = |name: &str| {
                rest.windows(2)
                    .find(|w| w[0] == name)
                    .map(|w| w[1].to_string())
            };
            let need = |name: &str| flag(name).with_context(|| format!("{name} is required"));
            let mut secret = String::new();
            std::io::stdin().read_to_string(&mut secret)?;
            let n = org::NewOrg {
                slug: need("--slug")?,
                name: need("--name")?,
                base_url: need("--url")?,
                tenant: flag("--tenant").unwrap_or_default(),
                client_id: need("--client-id")?,
                scope: flag("--scope").unwrap_or_else(|| org::DEFAULT_SCOPE.to_string()),
                approve_on_premise: rest.contains(&"--approve-on-premise"),
                approve_custom_domain: rest.contains(&"--approve-custom-domain"),
            };
            let id = org::add(&st.db, &*st.keys, &st.http, &n, secret.trim()).await?;
            println!(
                "added {} ({id}); its connector address is {}/o/{}/mcp",
                n.slug, st.cfg.public_url, n.slug
            );
            println!("register this redirect URL as the Halo application's login redirect: {}/o/{}/halo/callback", st.cfg.public_url, n.slug);
            Ok(())
        }
        ["org", "list"] => {
            for (slug, name, url, state) in org::list(&st.db).await? {
                println!("{slug}\t{state}\t{url}\t{name}");
            }
            Ok(())
        }
        ["org", "pause", slug] => {
            org::set_state(&st.db, slug, "paused").await?;
            println!("paused {slug}");
            Ok(())
        }
        ["org", "resume", slug] => {
            org::set_state(&st.db, slug, "active").await?;
            println!("resumed {slug}");
            Ok(())
        }
        _ => bail!(
            "usage: halopsa-mcp [serve | org add … | org list | org pause SLUG | org resume SLUG]"
        ),
    }
}

async fn serve(st: hmcp_platform::Shared) -> Result<()> {
    let halo: Arc<dyn halopsa_mcp::halo::HaloApi> = Arc::new(HttpHalo);
    let check = Arc::new(HaloAgentCheck {
        db: st.db.clone(),
        halo: halo.clone(),
    });
    let store = Arc::new(Store::new(st.db.clone(), st.keys.clone()).with_agent_check(check));
    let leaser = Arc::new(Leaser::new(store.clone(), st.http.clone()));
    let opts = Options::from_config(&st.cfg);
    if st.cfg.env == Env::Prod && !st.cfg.public_url.starts_with("https://") {
        bail!("HMCP_PUBLIC_URL must be https in prod");
    }
    let app = App {
        p: st.clone(),
        store: store.clone(),
        leaser,
        halo,
        local: Local::new(opts),
    };
    let _ = halopsa_mcp::purge_expired(&st.db, 500).await;

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let refresher = tokio::spawn(hmcp_store::refresher::run(store, st.http.clone(), stop_rx));
    let listener = tokio::net::TcpListener::bind(st.cfg.public_addr)
        .await
        .context("binding the public address")?;
    tracing::info!(addr = %st.cfg.public_addr, url = %st.cfg.public_url, "halopsa-mcp is serving");
    axum::serve(
        listener,
        router(app).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;
    let _ = stop_tx.send(true);
    let _ = refresher.await;
    Ok(())
}

/// Resolves on ctrl-c or SIGTERM. A rollout sends SIGTERM: without it the process is killed, and a refresh caught between Halo
/// spending the old refresh token and the new one being stored loses that person's sign-in. Draining lets in-flight requests and
/// the refresher finish (the pod's grace period is longer than the refresher's step).
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = term => {} }
    tracing::info!("shutting down: draining requests and letting the refresher finish");
}
