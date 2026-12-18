//! Outbound requests to an address someone else chose (a URL an admin typed or a fetched spec named): what they may reach, and
//! a client that can only reach it.
//!
//! The guard, in the order it applies: https only; no credentials in the URL; the host resolved here and every answer checked
//! against `ip_blocked` (a name with one public and one internal address is refused outright); the connection pinned to the
//! address that passed, so a second DNS answer can't swap an internal one in; no redirects (a redirect would replay a secret to
//! wherever it points); no proxy from the environment (a proxy connects for us and skips the pin). Nothing here puts a URL, its
//! query or a response body in an error: the messages are fixed phrases.
//!
//! `Egress::strict()` is the only policy a server build has. The feature `relaxed-egress` adds `Egress::loopback_for_tests()`
//! for tests against a fake vendor on 127.0.0.1 and nothing else; it is turned on only through dev-dependencies, and
//! `relaxed_build()` lets the server refuse to start if it ever is on.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use url::{Host, Url};

/// Why a URL or a host was refused. The text is fixed, safe to show an admin and to log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EgressError(pub &'static str);

impl std::fmt::Display for EgressError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for EgressError {}

const NOT_HTTPS: EgressError = EgressError("it must be an https URL");
const CREDENTIALS: EgressError = EgressError("it must not carry a username or password");
const NO_HOST: EgressError = EgressError("it has no host");
const NOT_REACHABLE: EgressError = EgressError("its host isn't reachable from here (private, loopback, link-local, metadata or reserved address)");

/// True when the platform was built with the test-only relaxation. The server calls this at start-up and refuses to run if so.
pub const fn relaxed_build() -> bool {
    cfg!(feature = "relaxed-egress")
}

#[derive(Clone, Copy, Debug)]
pub struct Egress {
    /// Plain http and loopback addresses allowed (a test's local fake). Never set by `strict()`.
    allow_loopback: bool,
    pub timeout: Duration,
}

impl Egress {
    /// https only, nothing private, 30 seconds a request.
    pub const fn strict() -> Self {
        Egress {
            allow_loopback: false,
            timeout: Duration::from_secs(30),
        }
    }

    /// Like `strict()`, except that http to a loopback address is allowed. Nothing else is relaxed: a metadata or private
    /// address, credentials in a URL and redirects are refused as before. Tests only.
    #[cfg(feature = "relaxed-egress")]
    pub const fn loopback_for_tests() -> Self {
        Egress {
            allow_loopback: true,
            timeout: Duration::from_secs(30),
        }
    }

    /// The policy of this build: strict, except in a test build that enabled `relaxed-egress` (loopback http for a fake vendor).
    pub const fn for_build() -> Self {
        #[cfg(feature = "relaxed-egress")]
        {
            Egress::loopback_for_tests()
        }
        #[cfg(not(feature = "relaxed-egress"))]
        {
            Egress::strict()
        }
    }

    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    fn ip_ok(&self, ip: IpAddr) -> bool {
        !ip_blocked(ip) || (self.allow_loopback && is_loopback(ip))
    }

    /// What can be known from the URL alone: the scheme, credentials, and a literal host (an address, or `localhost`). A name
    /// that merely resolves somewhere private is caught by `pin` when a request is made. Used when an admin types a URL.
    pub fn check_url(&self, u: &Url) -> Result<(), EgressError> {
        let host = u.host().ok_or(NO_HOST)?;
        let loopback_host = match &host {
            Host::Ipv4(ip) => is_loopback(IpAddr::V4(*ip)),
            Host::Ipv6(ip) => is_loopback(IpAddr::V6(*ip)),
            Host::Domain(d) => is_local_name(d),
        };
        match u.scheme() {
            "https" => {}
            "http" if self.allow_loopback && loopback_host => {}
            _ => return Err(NOT_HTTPS),
        }
        if !u.username().is_empty() || u.password().is_some() {
            return Err(CREDENTIALS);
        }
        match host {
            Host::Ipv4(ip) if !self.ip_ok(IpAddr::V4(ip)) => Err(NOT_REACHABLE),
            Host::Ipv6(ip) if !self.ip_ok(IpAddr::V6(ip)) => Err(NOT_REACHABLE),
            Host::Domain(d) if is_local_name(d) && !self.allow_loopback => Err(NOT_REACHABLE),
            // Names that only ever mean the cloud's metadata service or a private network, whatever they resolve to today.
            Host::Domain(d) if is_internal_name(d) => Err(NOT_REACHABLE),
            _ => Ok(()),
        }
    }

    /// Chooses the address to connect to from a name's answers: every one must be allowed, or none is used.
    pub fn select(&self, addrs: &[SocketAddr]) -> Result<SocketAddr, EgressError> {
        if addrs.is_empty() {
            return Err(EgressError("its host didn't resolve to any address"));
        }
        if addrs.iter().any(|a| !self.ip_ok(a.ip())) {
            return Err(NOT_REACHABLE);
        }
        Ok(addrs[0])
    }

    /// A client for exactly one request to `u`: the host resolved and checked here, the connection pinned to the address that
    /// passed, redirects off, no environment proxy, https only (loopback http under the test policy).
    pub async fn client_for(&self, u: &Url) -> Result<reqwest::Client, EgressError> {
        let addrs = self.resolve(u).await?;
        self.client_pinned(u, &addrs)
    }

    /// `client_for` with the resolver's answers given, so a test can hand it any DNS answer.
    pub fn client_pinned(
        &self,
        u: &Url,
        answers: &[SocketAddr],
    ) -> Result<reqwest::Client, EgressError> {
        self.check_url(u)?;
        let addr = self.select(answers)?;
        let mut b = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .https_only(!self.allow_loopback)
            .user_agent("halopsa-mcp")
            .connect_timeout(self.timeout)
            .timeout(self.timeout);
        if let Host::Domain(d) = u.host().ok_or(NO_HOST)? {
            b = b.resolve(d, addr);
        }
        b.build()
            .map_err(|_| EgressError("the HTTP client couldn't be built"))
    }

    async fn resolve(&self, u: &Url) -> Result<Vec<SocketAddr>, EgressError> {
        self.check_url(u)?;
        let port = u
            .port_or_known_default()
            .ok_or(EgressError("it has no port"))?;
        match u.host().ok_or(NO_HOST)? {
            Host::Ipv4(ip) => Ok(vec![SocketAddr::new(IpAddr::V4(ip), port)]),
            Host::Ipv6(ip) => Ok(vec![SocketAddr::new(IpAddr::V6(ip), port)]),
            Host::Domain(d) => tokio::net::lookup_host((d, port))
                .await
                .map(|i| i.collect())
                .map_err(|_| EgressError("its host couldn't be resolved")),
        }
    }
}

fn is_local_name(d: &str) -> bool {
    let d = d.trim_end_matches('.').to_ascii_lowercase();
    d == "localhost" || d.ends_with(".localhost")
}

/// Names a stranger's URL must not use: the metadata services' names, and the suffixes of private and cluster-internal naming.
/// Resolution would be refused anyway when the answer is private; this refuses the name before any lookup, and doesn't depend on
/// what a DNS server says today.
fn is_internal_name(d: &str) -> bool {
    let d = d.trim_end_matches('.').to_ascii_lowercase();
    matches!(
        d.as_str(),
        "metadata" | "instance-data" | "metadata.google.internal"
    ) || [".internal", ".local", ".localdomain", ".home.arpa", ".svc"]
        .iter()
        .any(|s| d.ends_with(s))
}

fn is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// True for every address an outbound request to a stranger's URL must never reach: unspecified, loopback, private,
/// link-local (the cloud metadata address 169.254.169.254 is in here), CGNAT (also Alibaba's metadata address), multicast,
/// broadcast, reserved and documentation ranges, and the IPv6 forms that embed one of those.
pub fn ip_blocked(ip: IpAddr) -> bool {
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
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || o[0] == 0 // 0.0.0.0/8 "this network"
        || (o[0] == 100 && (64..=127).contains(&o[1])) // 100.64/10 CGNAT
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 IETF protocol assignments
        || (o[0] == 192 && o[1] == 0 && o[2] == 2) // TEST-NET-1
        || (o[0] == 198 && o[1] == 51 && o[2] == 100) // TEST-NET-2
        || (o[0] == 203 && o[1] == 0 && o[2] == 113) // TEST-NET-3
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18/15 benchmarking
        || o[0] >= 240 // 240/4 reserved
        || o == [168, 63, 129, 16] // Azure's virtual wire-server address (a public-looking address that answers only inside Azure)
}

fn blocked_v6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return true;
    }
    let s = ip.segments();
    // v4-mapped (::ffff:a.b.c.d) and the deprecated v4-compatible (::a.b.c.d): judged by the embedded v4 address.
    if let Some(v4) = ip.to_ipv4_mapped() {
        return blocked_v4(v4);
    }
    if s[0..6] == [0, 0, 0, 0, 0, 0] {
        return blocked_v4(embedded_v4(s[6], s[7]));
    }
    // NAT64 64:ff9b::/96 judged by the embedded address; the local-use 64:ff9b:1::/48 is just refused.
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

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }
    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn every_blocked_class_is_blocked() {
        for s in [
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
        ] {
            assert!(ip_blocked(ip(s)), "{s} must be blocked");
        }
    }

    #[test]
    fn the_azure_wire_server_and_internal_names_are_refused() {
        assert!(ip_blocked(ip("168.63.129.16")) && ip_blocked(ip("::ffff:168.63.129.16")));
        let e = Egress::strict();
        for bad in [
            "https://metadata.google.internal/",
            "https://METADATA.GOOGLE.INTERNAL./",
            "https://metadata/",
            "https://instance-data/latest",
            "https://ip-10-0-0-1.ec2.internal/",
            "https://vault.default.svc/",
            "https://a.cluster.local/",
            "https://printer.local/",
            "https://168.63.129.16/machine",
        ] {
            assert!(e.check_url(&url(bad)).is_err(), "{bad} must be refused");
        }
        assert!(
            e.check_url(&url("https://metadata.example.com/")).is_ok(),
            "a public name that merely contains the word passes"
        );
    }

    #[test]
    fn public_addresses_pass() {
        // Just outside each blocked range: the check is not a blanket "block everything".
        for s in [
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
        ] {
            assert!(!ip_blocked(ip(s)), "{s} must pass");
        }
    }

    #[test]
    fn the_literal_check_refuses_what_an_admin_must_not_set() {
        let e = Egress::strict();
        assert!(e
            .check_url(&url("https://idp.example.test/oauth/token"))
            .is_ok());
        assert!(e.check_url(&url("https://8.8.8.8/token")).is_ok());
        for bad in [
            "http://idp.example.test/token",
            "ftp://idp.example.test/token",
            "https://user@idp.example.test/token",
            "https://user:pw@idp.example.test/token",
            "https://127.0.0.1/token",
            "https://[::1]/token",
            "https://169.254.169.254/latest",
            "https://10.1.2.3/token",
            "https://192.168.0.1/",
            "https://100.64.0.9/",
            "https://0.0.0.0/",
            "https://224.0.0.1/",
            "https://[fd00:ec2::254]/",
            "https://[::ffff:10.0.0.1]/",
            "https://localhost/token",
            "https://LOCALHOST./token",
            "https://app.localhost/token",
            // The URL parser folds these spellings to the address they mean, so they can't slip past as a "name".
            "https://2130706433/token",
            "https://0x7f.1/token",
            "https://0177.0.0.1/token",
            "https://127.1/token",
            "https://2852039166/",
            // Loopback over plain http is the test policy's alone.
            "http://127.0.0.1:9/token",
        ] {
            assert!(e.check_url(&url(bad)).is_err(), "{bad} must be refused");
        }
    }

    #[test]
    fn errors_are_fixed_phrases_that_never_echo_the_url() {
        let e = Egress::strict()
            .check_url(&url("https://user:hunter2@10.0.0.1/token?code=abc"))
            .unwrap_err()
            .to_string();
        assert!(
            !e.contains("hunter2") && !e.contains("10.0.0.1") && !e.contains("abc"),
            "{e}"
        );
    }

    #[test]
    fn a_name_is_pinned_only_when_every_answer_is_allowed() {
        let e = Egress::strict();
        let sa = |s: &str| SocketAddr::new(ip(s), 443);
        assert_eq!(
            e.select(&[sa("8.8.8.8"), sa("1.1.1.1")]).unwrap(),
            sa("8.8.8.8")
        );
        assert!(
            e.select(&[sa("8.8.8.8"), sa("169.254.169.254")]).is_err(),
            "one public and one internal answer is refused outright"
        );
        assert!(e.select(&[sa("10.0.0.5")]).is_err());
        assert!(e.select(&[]).is_err());
        let u = url("https://idp.example.test/token");
        assert!(e.client_pinned(&u, &[sa("8.8.8.8")]).is_ok());
        assert!(
            e.client_pinned(&u, &[sa("127.0.0.1")]).is_err(),
            "a name that resolves to loopback is refused"
        );
        assert!(
            e.client_pinned(&url("http://idp.example.test/token"), &[sa("8.8.8.8")])
                .is_err(),
            "and plain http is refused even to a public address"
        );
    }

    #[tokio::test]
    async fn localhost_resolves_to_loopback_and_is_refused_when_strict() {
        // check_url already refuses the name; this goes through client_for to prove the resolve path refuses too.
        assert!(Egress::strict()
            .client_for(&url("https://localhost:8443/token"))
            .await
            .is_err());
        assert!(Egress::strict()
            .client_for(&url("https://127.0.0.1:8443/token"))
            .await
            .is_err());
    }

    #[cfg(feature = "relaxed-egress")]
    #[test]
    fn the_test_policy_relaxes_loopback_http_and_nothing_else() {
        let e = Egress::loopback_for_tests();
        assert!(relaxed_build());
        assert!(e.check_url(&url("http://127.0.0.1:9/token")).is_ok());
        assert!(e.check_url(&url("http://localhost:9/token")).is_ok());
        for bad in [
            "http://idp.example.test/token",
            "http://10.0.0.1/token",
            "https://169.254.169.254/",
            "https://10.0.0.1/",
            "https://100.64.0.1/",
            "https://u:p@127.0.0.1/",
        ] {
            assert!(
                e.check_url(&url(bad)).is_err(),
                "{bad} stays refused under the test policy"
            );
        }
    }
}
