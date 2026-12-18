//! What every `/mcp` and `/oauth/*` request and response go through: the Origin rule and the response headers.
//!
//! **Origin.** The MCP spec's DNS-rebinding defense: a request that carries an `Origin` header is from a browser, and a browser
//! page may only reach this server from the platform's own origin (`PUBLIC_URL`) or a loopback one (a local inspector or
//! client). Anything else is a 403, before authentication. No `Origin` (a non-browser client) is fine. The header must be a
//! canonical origin (`scheme://host[:port]`, nothing else), so `null`, a path, a user name or a look-alike host is refused.
//!
//! **Headers.** Tokens, codes and consent tickets pass through these routes, so nothing is cached (`Cache-Control: no-store`),
//! and the same security headers as the admin site go on every answer.
use crate::App;
use axum::extract::FromRequestParts;
use axum::http::header::{CACHE_CONTROL, ORIGIN};
use axum::http::request::Parts;
use axum::http::HeaderValue;
use axum::response::Response;
use hmcp_platform::error::AppError;
use url::{Host, Url};

/// The canonical origin of a URL, when it is a plain http(s) origin and nothing more.
fn canonical(raw: &str) -> Option<(Url, String)> {
    let u = Url::parse(raw).ok()?;
    if !matches!(u.scheme(), "http" | "https") || !u.username().is_empty() || u.password().is_some()
    {
        return None;
    }
    u.host()?;
    let origin = u.origin().ascii_serialization();
    Some((u, origin))
}

fn loopback(u: &Url) -> bool {
    match u.host() {
        Some(Host::Domain(d)) => d == "localhost",
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// True when a browser at `origin` may call this server whose public URL is `public_url`.
pub(crate) fn origin_allowed(public_url: &str, origin: &str) -> bool {
    let Some((u, serialized)) = canonical(origin) else {
        return false;
    };
    // Exactly what a browser sends: a path, a query, a trailing slash or an upper-case host is not an Origin value.
    if serialized != origin {
        return false;
    }
    if loopback(&u) {
        return true;
    }
    canonical(public_url).is_some_and(|(_, own)| own == origin)
}

/// Extractor for the `/mcp` handlers: refuses a foreign `Origin` with 403 before the caller is even authenticated.
pub struct OriginOk;

impl FromRequestParts<App> for OriginOk {
    type Rejection = AppError;
    async fn from_request_parts(parts: &mut Parts, state: &App) -> Result<Self, AppError> {
        let Some(v) = parts.headers.get(ORIGIN) else {
            return Ok(OriginOk);
        };
        match v.to_str() {
            Ok(o) if origin_allowed(&state.p.cfg.public_url, o) => Ok(OriginOk),
            _ => Err(AppError::forbidden(
                "that request came from an origin this server doesn't accept",
            )),
        }
    }
}

/// A response layer for the routes tokens and codes pass through.
pub(crate) async fn secure_response(mut r: Response) -> Response {
    r.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    let h = r.headers_mut();
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn who_may_call_from_a_browser() {
        let own = "https://halo-mcp.example";
        for ok in [
            "https://halo-mcp.example",
            "http://localhost:6274",
            "http://localhost",
            "http://127.0.0.1:33418",
            "http://[::1]:5000",
            "https://localhost:3000",
            "http://127.0.0.2:81",
        ] {
            assert!(origin_allowed(own, ok), "{ok}");
        }
        for bad in [
            "null",
            "",
            "https://evil.example",
            "https://halo-mcp.example.evil.example",
            "http://halo-mcp.example",
            "https://halo-mcp.example:8443",
            "https://halo-mcp.example/",
            "https://halo-mcp.example/x",
            "https://user@halo-mcp.example",
            "https://HALO-MCP.example",
            "http://localhost.evil.example",
            "http://foo.localhost",
            "http://0.0.0.0",
            "http://[::]",
            "ftp://localhost",
            "file:///x",
            "localhost",
            "http://localhost:80@evil.example",
            "http://127.0.0.1:8080?x=1",
        ] {
            assert!(!origin_allowed(own, bad), "{bad:?}");
        }
        // The platform's own origin counts with its port, as configured.
        assert!(origin_allowed(
            "http://dev.example:8080",
            "http://dev.example:8080"
        ));
        assert!(!origin_allowed(
            "http://dev.example:8080",
            "http://dev.example"
        ));
        // A malformed PUBLIC_URL admits nothing but loopback.
        assert!(!origin_allowed("not a url", "https://evil.example"));
    }
}
