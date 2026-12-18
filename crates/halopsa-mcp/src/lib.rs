//! The standalone HaloPSA MCP server: per-organization connector URLs (`<public>/o/<slug>/mcp`), the OAuth authorization server
//! those connectors sign in through, and, behind it, each person's own sign-in at their organization's Halo. docs/protocol.md.
//!
//! Every route carries its organization in its path, so nothing is looked up before the organization is known, and a token is only
//! honored at the path of the organization that issued it.
#![allow(clippy::double_must_use)] // async_trait trips this lint on current clippy
#![allow(clippy::result_large_err)] // route helpers return a ready axum Response as their Err
pub mod guard;
pub mod halo;
pub mod oauth;
pub mod org;
mod purge;
pub mod ratelimit;
mod rpc;
pub mod token;
mod tools;

use axum::routing::{get, post};
use axum::Router;
use halo::HaloApi;
use hmcp_platform::Shared;
use hmcp_store::{Store, TokenSource};
use std::sync::Arc;
use std::time::Duration;

pub use purge::purge_expired;

/// Everything a route needs. Cheap to clone.
#[derive(Clone)]
pub struct App {
    pub p: Shared,
    pub store: Arc<Store>,
    pub leaser: Arc<dyn TokenSource>,
    pub halo: Arc<dyn HaloApi>,
    pub local: Arc<Local>,
}

/// Tunables, with the defaults docs/protocol.md states.
#[derive(Clone, Debug)]
pub struct Options {
    pub access_ttl: Duration,
    pub refresh_ttl: Duration,
    pub code_ttl: Duration,
    /// The most a token family lives from the authorize that began it. A refresh never extends it.
    pub family_ttl: Duration,
    /// Registrations per hour: from one address, for one organization, and for the whole process.
    pub register_per_ip_hour: u32,
    pub register_per_org_hour: u32,
    pub register_global_hour: u32,
    /// Token requests per minute: per address and client, and per address.
    pub token_per_minute: u32,
    /// Sign-in starts (`/oauth/authorize`) per address per minute.
    pub authorize_per_minute: u32,
    pub trusted_proxy_hops: usize,
    /// A person's first sign-in with a client waits for their yes. Off only in tests that aren't about consent.
    pub require_consent: bool,
}

impl Options {
    pub fn from_config(cfg: &hmcp_platform::config::Config) -> Options {
        Options {
            family_ttl: Duration::from_secs(cfg.family_ttl_hours.max(1) as u64 * 3600),
            trusted_proxy_hops: cfg.trusted_proxy_hops.unwrap_or(0),
            ..Options::default()
        }
    }
}

impl Default for Options {
    fn default() -> Options {
        Options {
            access_ttl: Duration::from_secs(3600),
            refresh_ttl: Duration::from_secs(30 * 24 * 3600),
            code_ttl: Duration::from_secs(300),
            family_ttl: Duration::from_secs(7 * 24 * 3600),
            register_per_ip_hour: 30,
            register_per_org_hour: 120,
            register_global_hour: 300,
            token_per_minute: 60,
            authorize_per_minute: 30,
            trusted_proxy_hops: 0,
            require_consent: true,
        }
    }
}

/// Process-wide state that isn't in the database: the options and the rate limiters.
pub struct Local {
    pub opts: Options,
    pub(crate) register_ip: ratelimit::Limiter,
    pub(crate) register_org: ratelimit::Limiter,
    pub(crate) register_global: ratelimit::Limiter,
    pub(crate) token_limit: ratelimit::Limiter,
    pub(crate) token_ip_limit: ratelimit::Limiter,
    pub(crate) authorize_limit: ratelimit::Limiter,
    pub(crate) purge_throttle: ratelimit::Limiter,
}

impl Local {
    pub fn new(opts: Options) -> Arc<Local> {
        let hour = Duration::from_secs(3600);
        let minute = Duration::from_secs(60);
        Arc::new(Local {
            register_ip: ratelimit::Limiter::new(opts.register_per_ip_hour, hour),
            register_org: ratelimit::Limiter::new(opts.register_per_org_hour, hour),
            register_global: ratelimit::Limiter::new(opts.register_global_hour, hour),
            token_limit: ratelimit::Limiter::new(opts.token_per_minute, minute),
            token_ip_limit: ratelimit::Limiter::new(opts.token_per_minute * 2, minute),
            authorize_limit: ratelimit::Limiter::new(opts.authorize_per_minute, minute),
            purge_throttle: ratelimit::Limiter::new(1, minute),
            opts,
        })
    }
}

/// `<public>/o/<slug>`: the issuer of an organization's authorization server.
pub(crate) fn issuer(public_url: &str, slug: &str) -> String {
    format!("{public_url}/o/{slug}")
}
/// `<public>/o/<slug>/mcp`: the connector URL, and the resource tokens are issued for and accepted at.
pub(crate) fn resource_url(public_url: &str, slug: &str) -> String {
    format!("{}/mcp", issuer(public_url, slug))
}

/// The whole HTTP surface. Serve it with connect info (`into_make_service_with_connect_info::<SocketAddr>()`): rate limits key on
/// the peer address.
pub fn router(app: App) -> Router {
    // Tokens, codes and consent tickets pass through these: never cached, security headers on every answer.
    let private = Router::new()
        .route(
            "/o/{slug}/mcp",
            post(rpc::post)
                .get(rpc::not_allowed)
                .delete(rpc::not_allowed),
        )
        .route("/o/{slug}/oauth/register", post(oauth::register))
        .route("/o/{slug}/oauth/authorize", get(oauth::authorize))
        .route("/o/{slug}/halo/callback", get(oauth::halo_callback))
        .route("/o/{slug}/oauth/authorize/consent", post(oauth::consent))
        .route("/o/{slug}/oauth/token", post(oauth::token))
        .layer(axum::middleware::map_response(guard::secure_response));
    Router::new()
        .route(
            "/o/{slug}/.well-known/oauth-protected-resource",
            get(oauth::resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/o/{slug}/mcp",
            get(oauth::resource_metadata),
        )
        .route(
            "/o/{slug}/.well-known/oauth-authorization-server",
            get(oauth::server_metadata),
        )
        .route(
            "/.well-known/oauth-authorization-server/o/{slug}",
            get(oauth::server_metadata),
        )
        .route("/healthz", get(|| async { "ok" }))
        .merge(private)
        .with_state(app)
}
