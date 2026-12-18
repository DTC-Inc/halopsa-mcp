//! Fetching a spec by URL with the SSRF guard.
//!
//! Every hop (the first request and each of at most three redirects) is checked the same way: https only, no
//! credentials in the URL, the host resolved here, every resolved address checked, and the connection pinned to the
//! address that passed (so a second DNS answer cannot swap in an internal one). Proxies from the environment are off,
//! because a proxy would connect for us and skip the pin.
use anyhow::{anyhow, bail, Context, Result};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::time::{Duration, Instant};
use url::{Host, Url};

const MAX_REDIRECTS: usize = 3;

/// What `fetch` may reach and how much it may read. `strict()` is what the server uses.
#[derive(Clone, Debug)]
pub struct FetchPolicy {
    pub max_bytes: usize,
    pub total_timeout: Duration,
    allow_http: bool,
    /// Exact addresses that skip the address check (a test's local server). Empty in production.
    exempt: Vec<SocketAddr>,
}

impl FetchPolicy {
    /// https only, nothing private, 40 MB, 30 seconds in all.
    pub fn strict() -> Self {
        Self {
            max_bytes: 40 * 1024 * 1024,
            total_timeout: Duration::from_secs(30),
            allow_http: false,
            exempt: Vec::new(),
        }
    }

    pub fn with_limits(mut self, max_bytes: usize, total_timeout: Duration) -> Self {
        self.max_bytes = max_bytes;
        self.total_timeout = total_timeout;
        self
    }

    /// Plain http allowed, and the given local addresses (and only those) allowed. Tests only.
    #[cfg(any(test, feature = "test-relaxed-fetch"))]
    pub fn relaxed_for_tests(exempt: Vec<SocketAddr>) -> Self {
        Self {
            allow_http: true,
            exempt,
            ..Self::strict()
        }
    }
}

/// Fetches a spec URL with the SSRF guard (strict policy). The client argument is kept for API compatibility and is
/// not used to connect: each hop needs its own client pinned to the validated address.
pub async fn fetch(_http: &reqwest::Client, url: &str) -> Result<Vec<u8>> {
    fetch_with_policy(&FetchPolicy::strict(), url).await
}

pub async fn fetch_with_policy(policy: &FetchPolicy, url: &str) -> Result<Vec<u8>> {
    fetch_inner(policy, url, &system_resolver()).await
}

type Resolve = Box<
    dyn Fn(String, u16) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<SocketAddr>>> + Send>>
        + Send
        + Sync,
>;

fn system_resolver() -> Resolve {
    Box::new(|host, port| {
        Box::pin(async move {
            Ok(tokio::net::lookup_host((host.as_str(), port))
                .await?
                .collect::<Vec<_>>())
        })
    })
}

async fn fetch_inner(policy: &FetchPolicy, url: &str, resolve: &Resolve) -> Result<Vec<u8>> {
    let started = Instant::now();
    match tokio::time::timeout(policy.total_timeout, run(policy, url, resolve, started)).await {
        Ok(r) => r,
        Err(_) => bail!(
            "spec fetch took longer than {} s",
            policy.total_timeout.as_secs()
        ),
    }
}

async fn run(
    policy: &FetchPolicy,
    url: &str,
    resolve: &Resolve,
    started: Instant,
) -> Result<Vec<u8>> {
    let mut current = Url::parse(url).map_err(|_| anyhow!("not a valid URL"))?;
    for hop in 0..=MAX_REDIRECTS {
        let (host, addr) = validate(policy, &current, resolve).await?;
        let remaining = policy
            .total_timeout
            .saturating_sub(started.elapsed())
            .max(Duration::from_millis(1));
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .https_only(!policy.allow_http)
            .user_agent("dtc-mcp-spec/0.1")
            .connect_timeout(remaining)
            .timeout(remaining);
        if let Some(h) = &host {
            builder = builder.resolve(h, addr);
        }
        let client = builder.build().context("building the pinned client")?;
        let mut resp = client
            .get(current.clone())
            .header(
                "accept",
                "application/json, application/yaml;q=0.9, text/yaml;q=0.9, */*;q=0.5",
            )
            .send()
            .await
            .map_err(|e| {
                anyhow!(
                    "fetching the spec from {} failed: {}",
                    host_label(&current),
                    short_err(&e)
                )
            })?;
        let status = resp.status();
        if status.is_redirection() {
            if hop == MAX_REDIRECTS {
                bail!("too many redirects (more than {MAX_REDIRECTS})");
            }
            let loc = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| anyhow!("a redirect with no Location"))?;
            current = current
                .join(loc)
                .map_err(|_| anyhow!("a redirect to an invalid URL"))?;
            continue;
        }
        if !status.is_success() {
            bail!(
                "the spec server answered {} for {}",
                status.as_u16(),
                host_label(&current)
            );
        }
        if let Some(len) = resp.content_length() {
            if len > policy.max_bytes as u64 {
                bail!(
                    "the spec is {len} bytes, over the {} byte cap",
                    policy.max_bytes
                );
            }
        }
        let mut out = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| anyhow!("reading the spec failed: {}", short_err(&e)))?
        {
            if out.len() + chunk.len() > policy.max_bytes {
                bail!("the spec is over the {} byte cap", policy.max_bytes);
            }
            out.extend_from_slice(&chunk);
        }
        return Ok(out);
    }
    bail!("too many redirects")
}

fn host_label(u: &Url) -> String {
    u.host_str().unwrap_or("?").to_string()
}

fn short_err(e: &reqwest::Error) -> String {
    // reqwest errors can carry the URL (with a query that may hold a token): say only what kind of failure it was.
    if e.is_timeout() {
        "timed out".into()
    } else if e.is_connect() {
        "could not connect".into()
    } else if e.is_redirect() {
        "redirect refused".into()
    } else if e.is_body() || e.is_decode() {
        "bad body".into()
    } else {
        "request error".into()
    }
}

/// Checks one hop. Returns the host name to pin (None for an IP literal) and the validated address to pin it to.
async fn validate(
    policy: &FetchPolicy,
    u: &Url,
    resolve: &Resolve,
) -> Result<(Option<String>, SocketAddr)> {
    match u.scheme() {
        "https" => {}
        "http" if policy.allow_http => {}
        s => bail!("only https spec URLs are allowed (got {s})"),
    }
    if !u.username().is_empty() || u.password().is_some() {
        bail!("credentials in a spec URL are not allowed");
    }
    let port = u
        .port_or_known_default()
        .ok_or_else(|| anyhow!("no port"))?;
    let (name, addrs): (Option<String>, Vec<SocketAddr>) =
        match u.host().ok_or_else(|| anyhow!("the URL has no host"))? {
            Host::Ipv4(ip) => (None, vec![SocketAddr::new(IpAddr::V4(ip), port)]),
            Host::Ipv6(ip) => (None, vec![SocketAddr::new(IpAddr::V6(ip), port)]),
            Host::Domain(d) => {
                let addrs = resolve(d.to_string(), port)
                    .await
                    .map_err(|_| anyhow!("could not resolve {d}"))?;
                (Some(d.to_string()), addrs)
            }
        };
    if addrs.is_empty() {
        bail!("{} did not resolve to any address", host_label(u));
    }
    // Every answer must be allowed: a name with one public and one internal address is refused outright.
    for a in &addrs {
        if !policy.exempt.contains(a) && is_blocked(a.ip()) {
            bail!("{} resolves to an address that is not allowed (private, loopback, link-local, metadata or reserved)", host_label(u));
        }
    }
    Ok((name, addrs[0]))
}

/// True for every address a spec fetch must never reach.
pub(crate) fn is_blocked(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => blocked_v4(v4),
        IpAddr::V6(v6) => blocked_v6(v6),
    }
}

fn blocked_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local() // 169.254/16, which holds the cloud metadata address 169.254.169.254
        || ip.is_broadcast()
        || ip.is_multicast()
        || o[0] == 0 // 0.0.0.0/8 "this network"
        || (o[0] == 100 && (64..=127).contains(&o[1])) // 100.64/10 CGNAT (also Alibaba's metadata 100.100.100.200)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 IETF protocol assignments
        || (o[0] == 192 && o[1] == 0 && o[2] == 2) // TEST-NET-1
        || (o[0] == 198 && o[1] == 51 && o[2] == 100) // TEST-NET-2
        || (o[0] == 203 && o[1] == 0 && o[2] == 113) // TEST-NET-3
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18/15 benchmarking
        || o[0] >= 240 // 240/4 reserved
}

fn blocked_v6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return true;
    }
    let s = ip.segments();
    // v4-mapped (::ffff:a.b.c.d) and the deprecated v4-compatible (::a.b.c.d): judge by the embedded v4 address.
    if let Some(v4) = ip.to_ipv4_mapped() {
        return blocked_v4(v4);
    }
    if s[0..6] == [0, 0, 0, 0, 0, 0] {
        return blocked_v4(embedded_v4(s[6], s[7]));
    }
    // NAT64 well-known prefix 64:ff9b::/96 and the local-use 64:ff9b:1::/48: judge the embedded address (the latter is just refused).
    if s[0] == 0x64 && s[1] == 0xff9b {
        return s[2] != 0 || blocked_v4(embedded_v4(s[6], s[7]));
    }
    // 6to4 2002::/16 embeds a v4 address in segments 1 and 2.
    if s[0] == 0x2002 {
        return blocked_v4(embedded_v4(s[1], s[2]));
    }
    (s[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        || (s[0] & 0xffc0) == 0xfec0 // fec0::/10 site-local (deprecated)
        || (s[0] & 0xfe00) == 0xfc00 // fc00::/7 unique local (AWS's fd00:ec2::254 metadata address is in here)
        || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
        || (s[0] == 0x2001 && s[1] == 0) // Teredo
        || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0) // discard-only 100::/64
}

fn embedded_v4(hi: u16, lo: u16) -> Ipv4Addr {
    Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn every_blocked_class_is_blocked() {
        let blocked = [
            "0.0.0.0",
            "0.1.2.3",
            "127.0.0.1",
            "127.255.255.254",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "169.254.0.1",
            "100.64.0.1",
            "100.100.100.200",
            "100.127.255.255",
            "224.0.0.1",
            "239.255.255.255",
            "255.255.255.255",
            "192.0.0.8",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.9",
            "198.18.0.1",
            "240.0.0.1",
            "::",
            "::1",
            "ff02::1",
            "fe80::1",
            "febf::1",
            "fec0::1",
            "fc00::1",
            "fd00:ec2::254",
            "fdff::1",
            "2001:db8::1",
            "2001::1",
            // v4 inside v6
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:100.64.0.1",
            "::7f00:1",
            "64:ff9b::7f00:1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::1",
            "2002:7f00:1::1",
            "2002:a9fe:a9fe::1",
        ];
        for s in blocked {
            assert!(is_blocked(ip(s)), "{s} must be blocked");
        }
    }

    #[test]
    fn public_addresses_pass() {
        // The edge cases just outside each blocked range prove the checks are not blanket "block everything".
        let open = [
            "8.8.8.8",
            "1.1.1.1",
            "172.15.255.255",
            "172.32.0.1",
            "100.63.255.255",
            "100.128.0.1",
            "198.17.255.255",
            "198.20.0.1",
            "223.255.255.255",
            "169.253.255.255",
            "2606:4700:4700::1111",
            "2a00:1450:4001::1",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
            "2002:808:808::1",
        ];
        for s in open {
            assert!(!is_blocked(ip(s)), "{s} must pass");
        }
    }

    enum Reply {
        Spec,
        /// An error status whose body says things an admin must never be shown.
        Status(u16),
        Redirect(String),
        Big,
        Slow,
    }

    /// A raw one-connection-at-a-time HTTP server so a test controls the bytes exactly.
    async fn serve(
        handler: impl Fn(&str, SocketAddr) -> Reply + Send + Sync + 'static,
    ) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = Arc::new(handler);
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let handler = handler.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                    match handler(&path, addr) {
                        Reply::Spec => {
                            let body = r#"{"openapi":"3.0.0"}"#;
                            let _ = sock.write_all(format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}", body.len(), body).as_bytes()).await;
                        }
                        Reply::Status(code) => {
                            let body = "SECRET-BODY-MARKER token=abc123 password=hunter2";
                            let _ = sock.write_all(format!("HTTP/1.1 {code} Oops\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}", body.len(), body).as_bytes()).await;
                        }
                        Reply::Redirect(to) => {
                            let _ = sock.write_all(format!("HTTP/1.1 302 Found\r\nlocation: {to}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").as_bytes()).await;
                        }
                        Reply::Big => {
                            // No Content-Length: the cap has to hold on the bytes actually read.
                            let _ = sock
                                .write_all(b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n")
                                .await;
                            let chunk = vec![b'x'; 8192];
                            for _ in 0..32 {
                                if sock.write_all(&chunk).await.is_err() {
                                    return;
                                }
                            }
                        }
                        Reply::Slow => {
                            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100000\r\nconnection: close\r\n\r\nabc").await;
                            let _ = sock.flush().await;
                            tokio::time::sleep(Duration::from_secs(30)).await;
                        }
                    }
                    let _ = sock.shutdown().await;
                });
            }
        });
        addr
    }

    fn policy_for(addr: SocketAddr) -> FetchPolicy {
        FetchPolicy::relaxed_for_tests(vec![addr])
    }

    fn system() -> Resolve {
        system_resolver()
    }

    #[tokio::test]
    async fn fetches_from_an_allowed_local_server() {
        let addr = serve(|_, _| Reply::Spec).await;
        let body = fetch_inner(&policy_for(addr), &format!("http://{addr}/spec"), &system())
            .await
            .unwrap();
        assert_eq!(body, br#"{"openapi":"3.0.0"}"#);
    }

    #[tokio::test]
    async fn the_connection_is_pinned_to_the_validated_address() {
        let addr = serve(|_, _| Reply::Spec).await;
        // The resolver stands in for DNS. The name has no real DNS record: only a pinned connection can reach the server.
        let resolver: Resolve = Box::new(move |host, _| {
            Box::pin(async move {
                assert_eq!(host, "spec.pinned.test");
                Ok(vec![addr])
            })
        });
        let url = format!("http://spec.pinned.test:{}/spec", addr.port());
        let body = fetch_inner(&policy_for(addr), &url, &resolver)
            .await
            .unwrap();
        assert!(!body.is_empty());
    }

    #[tokio::test]
    async fn a_name_with_one_internal_address_is_refused() {
        // DNS answering both a public and an internal address must not slip through on the public one.
        let resolver: Resolve = Box::new(|_, port| {
            Box::pin(async move {
                Ok(vec![
                    SocketAddr::new(ip("8.8.8.8"), port),
                    SocketAddr::new(ip("10.1.2.3"), port),
                ])
            })
        });
        let err = fetch_inner(
            &FetchPolicy::strict(),
            "https://mixed.example/spec",
            &resolver,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("not allowed"), "{err}");
    }

    #[tokio::test]
    async fn a_rebinding_name_is_judged_on_what_it_resolves_to() {
        let resolver: Resolve = Box::new(|_, port| {
            Box::pin(async move { Ok(vec![SocketAddr::new(ip("169.254.169.254"), port)]) })
        });
        let err = fetch_inner(
            &FetchPolicy::strict(),
            "https://looks-public.example/spec",
            &resolver,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("not allowed"), "{err}");
    }

    #[tokio::test]
    async fn blocked_urls_are_refused_before_any_connection() {
        for url in [
            "https://127.0.0.1/spec",
            "https://[::1]/spec",
            "https://10.0.0.5/spec",
            "https://169.254.169.254/latest/meta-data",
            "https://[::ffff:169.254.169.254]/x",
            "https://[fd00:ec2::254]/x",
            "https://100.64.0.1/x",
            "https://224.0.0.1/x",
            "https://0.0.0.0/x",
            "https://localhost/spec",
        ] {
            let err = fetch_with_policy(&FetchPolicy::strict(), url)
                .await
                .unwrap_err()
                .to_string();
            assert!(err.contains("not allowed"), "{url}: {err}");
        }
    }

    #[tokio::test]
    async fn plain_http_and_url_credentials_are_refused() {
        let err = fetch_with_policy(&FetchPolicy::strict(), "http://example.com/spec")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("only https"), "{err}");
        let err = fetch_with_policy(&FetchPolicy::strict(), "https://user:pw@example.com/spec")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("credentials"), "{err}");
        let err = fetch_with_policy(&FetchPolicy::strict(), "file:///etc/passwd")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("only https"), "{err}");
    }

    #[tokio::test]
    async fn a_redirect_to_a_blocked_address_is_refused() {
        // The first hop is allowed (exempt); the redirect target is the cloud metadata address and is not.
        let addr = serve(|path, _| match path {
            "/meta" => Reply::Redirect("http://169.254.169.254/latest/meta-data".into()),
            "/loop-back" => Reply::Redirect("http://127.0.0.2:1/x".into()),
            _ => Reply::Spec,
        })
        .await;
        for p in ["/meta", "/loop-back"] {
            let err = fetch_inner(&policy_for(addr), &format!("http://{addr}{p}"), &system())
                .await
                .unwrap_err()
                .to_string();
            assert!(err.contains("not allowed"), "{p}: {err}");
        }
        // And the same server's plain path still works, so the refusal came from the redirect check.
        assert!(
            fetch_inner(&policy_for(addr), &format!("http://{addr}/ok"), &system())
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn redirects_are_followed_up_to_three() {
        let addr = serve(|path, a| match path {
            "/r0" => Reply::Redirect(format!("http://{a}/r1")),
            "/r1" => Reply::Redirect(format!("http://{a}/r2")),
            "/r2" => Reply::Redirect(format!("http://{a}/r3")),
            _ => Reply::Spec,
        })
        .await;
        // r0 -> r1 -> r2 -> r3 is three redirects: allowed. r3 is the spec.
        assert!(
            fetch_inner(&policy_for(addr), &format!("http://{addr}/r0"), &system())
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn a_redirect_loop_and_a_long_chain_stop_at_three() {
        let addr = serve(|path, a| match path {
            "/loop" => Reply::Redirect(format!("http://{a}/loop")),
            "/c0" => Reply::Redirect(format!("http://{a}/c1")),
            "/c1" => Reply::Redirect(format!("http://{a}/c2")),
            "/c2" => Reply::Redirect(format!("http://{a}/c3")),
            "/c3" => Reply::Redirect(format!("http://{a}/c4")),
            _ => Reply::Spec,
        })
        .await;
        for p in ["/loop", "/c0"] {
            let err = fetch_inner(&policy_for(addr), &format!("http://{addr}{p}"), &system())
                .await
                .unwrap_err()
                .to_string();
            assert!(err.contains("too many redirects"), "{p}: {err}");
        }
    }

    #[tokio::test]
    async fn an_oversized_body_is_cut_off() {
        let addr = serve(|_, _| Reply::Big).await;
        let policy = policy_for(addr).with_limits(100_000, Duration::from_secs(10));
        let err = fetch_inner(&policy, &format!("http://{addr}/big"), &system())
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("cap"), "{err}");
        // The same server under a roomy cap succeeds, so the cap was what stopped it.
        let roomy = policy_for(addr).with_limits(10_000_000, Duration::from_secs(10));
        assert_eq!(
            fetch_inner(&roomy, &format!("http://{addr}/big"), &system())
                .await
                .unwrap()
                .len(),
            8192 * 32
        );
    }

    #[tokio::test]
    async fn a_declared_length_over_the_cap_is_refused_up_front() {
        let addr = serve(|_, _| Reply::Slow).await;
        let policy = policy_for(addr).with_limits(1000, Duration::from_secs(10));
        let started = Instant::now();
        let err = fetch_inner(&policy, &format!("http://{addr}/slow"), &system())
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("cap"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn a_slow_body_hits_the_time_cap() {
        let addr = serve(|_, _| Reply::Slow).await;
        let policy = policy_for(addr).with_limits(1_000_000, Duration::from_millis(600));
        let started = Instant::now();
        let err = fetch_inner(&policy, &format!("http://{addr}/slow"), &system())
            .await
            .unwrap_err()
            .to_string();
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "took {:?}",
            started.elapsed()
        );
        assert!(
            err.contains("longer than") || err.contains("timed out"),
            "{err}"
        );
    }

    /// What an admin is shown names the host and the status or the kind of failure. Never the response body, and never the
    /// query string or user info of the URL they typed (a token can sit in either).
    #[tokio::test]
    async fn errors_never_echo_a_body_a_query_or_user_info() {
        let addr = serve(|_, _| Reply::Status(500)).await;
        let url = format!("http://{addr}/spec?token=SECRET-QUERY&api_key=abc123");
        let err = fetch_inner(&policy_for(addr), &url, &system())
            .await
            .unwrap_err();
        for text in [format!("{err}"), format!("{err:#}"), format!("{err:?}")] {
            assert!(text.contains("500"), "the status is said: {text}");
            for leak in [
                "SECRET-BODY-MARKER",
                "hunter2",
                "abc123",
                "SECRET-QUERY",
                "token=",
                "api_key",
            ] {
                assert!(!text.contains(leak), "{leak} leaked: {text}");
            }
        }
        // A connection that fails, a redirect to a bad place and a refused address, each with a secret in the URL.
        let closed = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let redirect = serve(|path, _| {
            if path.starts_with("/r") {
                Reply::Redirect("http://u:pw-in-url@169.254.169.254/x?token=SECRET-QUERY".into())
            } else {
                Reply::Spec
            }
        })
        .await;
        let cases = [
            (
                policy_for(closed),
                format!("http://{closed}/spec?token=SECRET-QUERY"),
            ),
            (
                policy_for(redirect),
                format!("http://{redirect}/r?token=SECRET-QUERY"),
            ),
            (
                FetchPolicy::strict(),
                "https://10.0.0.5/spec?token=SECRET-QUERY".to_string(),
            ),
            (
                FetchPolicy::strict(),
                "https://nobody.invalid/spec?token=SECRET-QUERY".to_string(),
            ),
            (
                FetchPolicy::strict(),
                "https://user:pw-in-url@example.com/spec?token=SECRET-QUERY".to_string(),
            ),
        ];
        for (policy, url) in cases {
            let err = fetch_inner(&policy, &url, &system()).await.unwrap_err();
            for text in [format!("{err}"), format!("{err:#}"), format!("{err:?}")] {
                for leak in ["SECRET-QUERY", "pw-in-url", "token="] {
                    assert!(!text.contains(leak), "{url}: {leak} leaked: {text}");
                }
            }
        }
    }
}
