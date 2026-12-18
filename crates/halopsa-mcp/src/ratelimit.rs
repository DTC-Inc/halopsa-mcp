//! A fixed-window limiter in memory, keyed by a string (an address, a client). Enough to blunt registration and token guessing
//! on one replica; it is not a quota system.
use crate::App;
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::HeaderMap;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub struct Limiter {
    max: u32,
    window: Duration,
    hits: Mutex<HashMap<String, (Instant, u32)>>,
}

impl Limiter {
    pub fn new(max: u32, window: Duration) -> Limiter {
        Limiter {
            max,
            window,
            hits: Mutex::new(HashMap::new()),
        }
    }

    /// Counts one hit for `key` and says whether it is within the limit.
    pub fn allow(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut h = self.hits.lock().unwrap_or_else(|e| e.into_inner());
        if h.len() > 10_000 {
            let w = self.window;
            h.retain(|_, (t, _)| now.duration_since(*t) < w);
        }
        let e = h.entry(key.to_string()).or_insert((now, 0));
        if now.duration_since(e.0) >= self.window {
            *e = (now, 0);
        }
        e.1 += 1;
        e.1 <= self.max
    }
}

/// The key a caller's rate limits are counted under. With `hops` 0 (no trusted proxy) it is the socket's peer address and
/// `X-Forwarded-For` is ignored, because a caller can write anything in it. With `hops` N it is the Nth entry from the right,
/// the one the Nth proxy in the chain from the server appended; fewer entries than that, or one that isn't an address, means the
/// header can't be trusted and the peer address is used. IPv6 callers are counted by /64, since one host holds a whole /64.
pub fn client_ip(headers: &HeaderMap, peer: Option<IpAddr>, hops: usize) -> String {
    let from_header = (hops > 0)
        .then(|| {
            let all: Vec<&str> = headers
                .get_all("x-forwarded-for")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .flat_map(|v| v.split(','))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            all.len()
                .checked_sub(hops)
                .and_then(|i| all[i].parse::<IpAddr>().ok())
        })
        .flatten();
    // An IPv4 caller of a dual-stack listener arrives as `::ffff:a.b.c.d`: key it as the IPv4 address it is, not by its (all-zero) /64.
    match from_header.or(peer).map(|ip| match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }) {
        Some(IpAddr::V6(v6)) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
        Some(ip) => ip.to_string(),
        None => "unknown".into(),
    }
}

/// The caller's address for rate limiting (see `client_ip`), from the request's headers, the connection's peer address (the server
/// serves with connect info) and the process's `trusted_proxy_hops`.
pub struct ClientIp(pub String);

impl FromRequestParts<App> for ClientIp {
    type Rejection = std::convert::Infallible;
    async fn from_request_parts(parts: &mut Parts, app: &App) -> Result<ClientIp, Self::Rejection> {
        let hops = app.local.opts.trusted_proxy_hops;
        let peer = parts
            .extensions
            .get::<axum::extract::ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip());
        Ok(ClientIp(client_ip(&parts.headers, peer, hops)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(xff: &str) -> HeaderMap {
        let mut m = HeaderMap::new();
        m.append("x-forwarded-for", xff.parse().unwrap());
        m
    }
    fn ip(s: &str) -> Option<IpAddr> {
        Some(s.parse().unwrap())
    }

    #[test]
    fn without_a_trusted_proxy_the_header_is_ignored() {
        assert_eq!(
            client_ip(&h("1.2.3.4"), ip("10.0.0.7"), 0),
            "10.0.0.7",
            "a caller can't pick its own key"
        );
        assert_eq!(client_ip(&h("1.2.3.4"), None, 0), "unknown");
    }

    #[test]
    fn with_n_proxies_the_nth_entry_from_the_right_is_the_caller() {
        // client, then a CDN, then the ingress appended the CDN's address: two hops from the server's side.
        let x = h("6.6.6.6, 198.51.100.7, 203.0.113.9");
        assert_eq!(client_ip(&x, ip("10.0.0.7"), 1), "203.0.113.9");
        assert_eq!(client_ip(&x, ip("10.0.0.7"), 2), "198.51.100.7");
        assert_eq!(client_ip(&x, ip("10.0.0.7"), 3), "6.6.6.6");
        assert_eq!(
            client_ip(&x, ip("10.0.0.7"), 4),
            "10.0.0.7",
            "fewer entries than trusted hops: the header isn't believed"
        );
        assert_eq!(
            client_ip(&h("not-an-address"), ip("10.0.0.7"), 1),
            "10.0.0.7"
        );
        let mut two = HeaderMap::new();
        two.append("x-forwarded-for", "6.6.6.6".parse().unwrap());
        two.append("x-forwarded-for", "203.0.113.9".parse().unwrap());
        assert_eq!(
            client_ip(&two, ip("10.0.0.7"), 1),
            "203.0.113.9",
            "separate header lines count as one list"
        );
        assert_eq!(client_ip(&HeaderMap::new(), ip("10.0.0.7"), 1), "10.0.0.7");
    }

    #[test]
    fn an_ipv6_caller_is_counted_by_its_64() {
        assert_eq!(
            client_ip(&h("2001:db8:1:2:aaaa::1"), None, 1),
            client_ip(&h("2001:db8:1:2:bbbb::9"), None, 1)
        );
        assert_ne!(
            client_ip(&h("2001:db8:1:2::1"), None, 1),
            client_ip(&h("2001:db8:1:3::1"), None, 1)
        );
    }
    #[test]
    fn an_ipv4_caller_on_a_dual_stack_socket_keeps_its_own_key() {
        // Linux reports an IPv4 peer of a `[::]` listener as `::ffff:a.b.c.d`: counted by /64 that would be one bucket for everyone.
        assert_eq!(
            client_ip(&HeaderMap::new(), ip("::ffff:203.0.113.9"), 0),
            "203.0.113.9"
        );
        assert_ne!(
            client_ip(&HeaderMap::new(), ip("::ffff:203.0.113.9"), 0),
            client_ip(&HeaderMap::new(), ip("::ffff:203.0.113.10"), 0)
        );
        assert_eq!(
            client_ip(&HeaderMap::new(), ip("::ffff:203.0.113.9"), 0),
            client_ip(&HeaderMap::new(), ip("203.0.113.9"), 0),
            "mapped and plain are one caller"
        );
        assert_eq!(
            client_ip(&h("::ffff:198.51.100.7"), ip("10.0.0.7"), 1),
            "198.51.100.7",
            "also from a header"
        );
    }

    #[test]
    fn counts_per_key_and_resets() {
        let l = Limiter::new(2, Duration::from_millis(50));
        assert!(l.allow("a") && l.allow("a"));
        assert!(!l.allow("a"), "the third hit in the window is refused");
        assert!(l.allow("b"), "another key has its own count");
        std::thread::sleep(Duration::from_millis(60));
        assert!(l.allow("a"), "a new window starts");
    }
}
