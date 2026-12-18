//! Generic OAuth 2.0 authorization-code + PKCE client. docs/protocol.md, "The generic OAuth client".
//!
//! Three rules run through every function here:
//! - a vendor's response body is never logged, returned or put in an error: it can echo a code or a token. Only the HTTP
//!   status and the OAuth `error` code (checked to be a plain token, never free text) reach a message;
//! - a type that holds a secret has a hand-written `Debug` that prints nothing of it;
//! - a refresh failure is classified once, here, as `Refused` (a person must sign in again; never retried) or `Transient`.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use hmcp_platform::egress::Egress;
use rand::RngCore;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fmt;
use url::Url;
use zeroize::Zeroizing;

/// How the client proves itself at the token endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenAuth {
    /// HTTP Basic (RFC 6749 section 2.3.1). A public client (no secret) sends `client_id` in the body instead.
    Basic,
    /// `client_id` and `client_secret` in the form body.
    Post,
}

#[derive(Clone)]
pub struct Provider {
    pub slug: String,
    pub client_id: String,
    pub client_secret: Option<Zeroizing<String>>,
    pub authorize_url: String,
    pub token_url: String,
    pub revoke_url: Option<String>,
    pub scopes: Vec<String>,
    pub uses_pkce: bool,
    pub token_auth: TokenAuth,
    pub extra_authorize_params: Vec<(String, String)>,
}

impl fmt::Debug for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Provider")
            .field("slug", &self.slug)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("authorize_url", &self.authorize_url)
            .field("token_url", &self.token_url)
            .field("revoke_url", &self.revoke_url)
            .field("scopes", &self.scopes)
            .field("uses_pkce", &self.uses_pkce)
            .field("token_auth", &self.token_auth)
            .finish_non_exhaustive()
    }
}

pub struct TokenSet {
    pub access_token: Zeroizing<String>,
    pub refresh_token: Option<Zeroizing<String>>,
    /// Seconds, from `expires_in` (a number or a numeric string).
    pub expires_in: Option<i64>,
    /// Space-separated, whichever way the vendor separated them.
    pub scope: Option<String>,
    /// Seconds the refresh token lives, where the vendor says (`refresh_expires_in`, `refresh_token_expires_in`).
    pub refresh_expires_in: Option<i64>,
}

impl fmt::Debug for TokenSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenSet")
            .field("access_token", &"<redacted>")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "<redacted>"),
            )
            .field("expires_in", &self.expires_in)
            .field("scope", &self.scope)
            .field("refresh_expires_in", &self.refresh_expires_in)
            .finish()
    }
}

#[derive(Debug)]
pub enum RefreshError {
    /// The vendor said no (invalid_grant, interaction_required, any 4xx but 408 and 429). Not transient: the person must sign in
    /// again, and nothing retries. The text is plain, built from the error code only, and safe to show.
    Refused(String),
    /// Network, timeout, 5xx, 408, 429: try again later. The text is safe to log.
    Transient(String),
}

impl fmt::Display for RefreshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RefreshError::Refused(r) | RefreshError::Transient(r) => f.write_str(r),
        }
    }
}

impl std::error::Error for RefreshError {}

// ---- PKCE and state ---------------------------------------------------------------------------------------------------

/// A fresh PKCE code verifier: 32 random bytes, base64url, 43 characters (RFC 7636 section 4.1).
pub fn new_verifier() -> Zeroizing<String> {
    let mut b = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut b);
    Zeroizing::new(B64.encode(b))
}

/// The S256 challenge for a verifier.
pub fn challenge_for(verifier: &str) -> String {
    B64.encode(Sha256::digest(verifier.as_bytes()))
}

/// A fresh unguessable `state` value.
pub fn new_state() -> String {
    let mut b = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut b);
    B64.encode(b)
}

/// Splits a scope list the way vendors write it: spaces, commas or both.
pub fn split_scopes(s: &str) -> Vec<String> {
    s.split(|c: char| c.is_whitespace() || c == ',')
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .collect()
}

// ---- Checks on a provider ---------------------------------------------------------------------------------------------

/// The policy every request here follows: the one `hmcp_platform::egress` describes. Only a build with the `testing` feature
/// (dev-dependencies of crates whose tests run a fake vendor on 127.0.0.1) relaxes it, and then only for loopback over http.
fn egress() -> Egress {
    #[cfg(feature = "testing")]
    {
        Egress::loopback_for_tests()
    }
    #[cfg(not(feature = "testing"))]
    {
        Egress::strict()
    }
}

fn check_url(e: &Egress, what: &str, raw: &str) -> anyhow::Result<Url> {
    let u = Url::parse(raw).map_err(|_| anyhow::anyhow!("the {what} isn't a valid URL"))?;
    e.check_url(&u)
        .map_err(|r| anyhow::anyhow!("the {what} is refused: {r}"))?;
    Ok(u)
}

/// Refuses a provider whose URLs would send a secret in the clear, carry credentials or name an internal address, or aren't URLs.
/// Called when a provider is built, and again before every request. A name that only resolves somewhere internal is caught when a
/// request is made, by the pinned connection.
pub fn validate(p: &Provider) -> anyhow::Result<()> {
    validate_with(&egress(), p)
}

fn validate_with(e: &Egress, p: &Provider) -> anyhow::Result<()> {
    check_url(e, "authorize URL", &p.authorize_url)?;
    check_url(e, "token URL", &p.token_url)?;
    if let Some(r) = &p.revoke_url {
        check_url(e, "revoke URL", r)?;
    }
    Ok(())
}

// ---- The authorize URL ------------------------------------------------------------------------------------------------

/// The vendor's authorize URL. `code_challenge` (S256) is added only when the provider uses PKCE.
pub fn authorize_url(
    p: &Provider,
    redirect_uri: &str,
    state: &str,
    code_challenge: Option<&str>,
) -> anyhow::Result<Url> {
    let mut u = check_url(&egress(), "authorize URL", &p.authorize_url)?;
    {
        let mut q = u.query_pairs_mut();
        q.append_pair("response_type", "code")
            .append_pair("client_id", &p.client_id)
            .append_pair("redirect_uri", redirect_uri);
        if !p.scopes.is_empty() {
            q.append_pair("scope", &p.scopes.join(" "));
        }
        q.append_pair("state", state);
        if p.uses_pkce {
            if let Some(c) = code_challenge {
                q.append_pair("code_challenge", c)
                    .append_pair("code_challenge_method", "S256");
            }
        }
        for (k, v) in &p.extra_authorize_params {
            q.append_pair(k, v);
        }
    }
    Ok(u)
}

// ---- The token endpoint -----------------------------------------------------------------------------------------------

const MAX_BODY: usize = 1 << 20;

async fn read_capped(mut r: reqwest::Response) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    while let Ok(Some(chunk)) = r.chunk().await {
        if out.len() + chunk.len() > MAX_BODY {
            return None;
        }
        out.extend_from_slice(&chunk);
    }
    Some(out)
}

fn form_encode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// Adds the client's proof of identity to a token-endpoint request.
fn client_auth(
    p: &Provider,
    rb: reqwest::RequestBuilder,
    form: &mut Vec<(String, String)>,
) -> reqwest::RequestBuilder {
    match (p.token_auth, p.client_secret.as_ref()) {
        (TokenAuth::Basic, Some(secret)) => {
            let cred = B64_STD.encode(format!(
                "{}:{}",
                form_encode(&p.client_id),
                form_encode(secret)
            ));
            rb.header("Authorization", format!("Basic {cred}"))
        }
        (_, secret) => {
            form.push(("client_id".into(), p.client_id.clone()));
            if let Some(s) = secret {
                form.push(("client_secret".into(), s.to_string()));
            }
            rb
        }
    }
}

use base64::engine::general_purpose::STANDARD as B64_STD;

/// The longest lifetime (an access token's or a refresh token's) the platform believes from a vendor: ten years. A vendor that says
/// more (or `Infinity`) gets this; chrono's `Duration::seconds` panics from about 9.2e12 seconds, so an unclamped number from a
/// token endpoint could end a task (security review 2, N5).
pub const MAX_LIFETIME_SECS: i64 = 10 * 365 * 24 * 3600;

/// A lifetime in seconds from the first of `keys` the answer carries, as a number or a numeric string. Negative and not-a-number
/// are unknown (None); anything above `MAX_LIFETIME_SECS` is `MAX_LIFETIME_SECS`.
fn int_field(v: &Value, keys: &[&str]) -> Option<i64> {
    fn from_f64(f: f64) -> Option<i64> {
        if f.is_nan() || f < 0.0 {
            return None;
        }
        Some(if f >= MAX_LIFETIME_SECS as f64 {
            MAX_LIFETIME_SECS
        } else {
            f as i64
        })
    }
    keys.iter().find_map(|k| match v.get(*k)? {
        Value::Number(n) => match n.as_i64() {
            Some(i) => (i >= 0).then_some(i.min(MAX_LIFETIME_SECS)),
            None => n.as_f64().and_then(from_f64),
        },
        Value::String(s) => {
            let s = s.trim();
            match s.parse::<i64>() {
                Ok(i) => (i >= 0).then_some(i.min(MAX_LIFETIME_SECS)),
                // A digit string too long for i64 parses as a float; "Infinity" and "NaN" do as well.
                Err(_) => s.parse::<f64>().ok().and_then(from_f64),
            }
        }
        _ => None,
    })
}

fn scope_field(v: &Value) -> Option<String> {
    match v.get("scope")? {
        Value::String(s) => Some(split_scopes(s).join(" ")).filter(|s| !s.is_empty()),
        Value::Array(a) => Some(
            a.iter()
                .filter_map(|x| x.as_str())
                .collect::<Vec<_>>()
                .join(" "),
        )
        .filter(|s| !s.is_empty()),
        _ => None,
    }
}

/// An OAuth `error` value is a short token (RFC 6749 section 5.2). Anything else could be free text or an echo of a secret,
/// so it is dropped.
fn error_code(v: &Value) -> Option<&str> {
    let c = v.get("error")?.as_str()?;
    (!c.is_empty()
        && c.len() <= 64
        && c.chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.'))
    .then_some(c)
}

fn refusal(status: u16, code: Option<&str>) -> String {
    match code {
        Some(c @ ("invalid_grant" | "invalid_token")) => {
            format!("the vendor no longer accepts this sign-in ({c})")
        }
        Some(c @ "interaction_required") => format!("the vendor requires a new sign-in ({c})"),
        Some(c @ "consent_required") => format!("the vendor needs consent again ({c})"),
        Some(c @ "invalid_client") => {
            format!("the vendor rejected DTC's app registration ({c})")
        }
        Some(c @ "unauthorized_client") => {
            format!("the vendor doesn't allow this application to use that grant ({c})")
        }
        Some(c) => format!("the vendor refused the request (HTTP {status}, {c})"),
        None => format!("the vendor refused the request (HTTP {status})"),
    }
}

/// Turns a token endpoint's answer into a `TokenSet`, `Refused` or `Transient`. Pure, so every vendor quirk is a test.
pub fn classify(status: u16, body: &[u8]) -> Result<TokenSet, RefreshError> {
    let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let code = error_code(&v);
    match status {
        200..=299 => match v
            .get("access_token")
            .and_then(|t| t.as_str())
            .filter(|t| !t.is_empty())
        {
            Some(at) => Ok(TokenSet {
                access_token: Zeroizing::new(at.to_string()),
                refresh_token: v
                    .get("refresh_token")
                    .and_then(|t| t.as_str())
                    .filter(|t| !t.is_empty())
                    .map(|t| Zeroizing::new(t.to_string())),
                expires_in: int_field(&v, &["expires_in"]),
                scope: scope_field(&v),
                refresh_expires_in: int_field(
                    &v,
                    &["refresh_expires_in", "refresh_token_expires_in"],
                ),
            }),
            // Some vendors answer 200 with an error body.
            None if code.is_some() => classify(400, body),
            None => Err(RefreshError::Transient(
                "the vendor answered without a token".into(),
            )),
        },
        408 | 429 | 500..=599 => Err(RefreshError::Transient(format!(
            "the vendor answered HTTP {status}"
        ))),
        400..=499 => match code {
            Some("temporarily_unavailable" | "server_error") => Err(RefreshError::Transient(
                format!("the vendor is unavailable (HTTP {status})"),
            )),
            c => Err(RefreshError::Refused(refusal(status, c))),
        },
        _ => Err(RefreshError::Transient(format!(
            "the vendor answered HTTP {status}"
        ))),
    }
}

/// POSTs a grant to the token endpoint with the client's authentication and classifies the answer. `grant` carries everything
/// but the client's own proof. Used by `exchange_code` and `refresh`, and by callers with another grant (on-behalf-of).
///
/// `_http` is kept so callers don't change: it is not used to connect. Every request builds its own client, pinned to the address
/// the token URL resolved to after the egress guard passed it, with redirects and the environment proxy off (a token endpoint
/// that redirects is an error: following it would replay the client secret or a refresh token to wherever it points).
pub async fn token_request(
    _http: &reqwest::Client,
    p: &Provider,
    grant: &[(&str, &str)],
) -> Result<TokenSet, RefreshError> {
    token_request_with(&egress(), p, grant).await
}

async fn token_request_with(
    e: &Egress,
    p: &Provider,
    grant: &[(&str, &str)],
) -> Result<TokenSet, RefreshError> {
    let url = check_url(e, "token URL", &p.token_url)
        .map_err(|err| RefreshError::Transient(err.to_string()))?;
    let client = e
        .client_for(&url)
        .await
        .map_err(|err| RefreshError::Transient(format!("the token URL is refused: {err}")))?;
    let mut form: Vec<(String, String)> = grant
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let rb = client.post(url).header("Accept", "application/json");
    let rb = client_auth(p, rb, &mut form).form(&form);
    let resp = rb.send().await.map_err(transport)?;
    let status = resp.status().as_u16();
    if resp.status().is_redirection() {
        return Err(RefreshError::Transient(
            "the token endpoint answered with a redirect, which is refused".into(),
        ));
    }
    let body = read_capped(resp)
        .await
        .ok_or_else(|| RefreshError::Transient("the vendor's answer was unreadable".into()))?;
    classify(status, &body)
}

/// Never the reqwest error's text: it can carry the URL, and a URL can carry a query.
fn transport(e: reqwest::Error) -> RefreshError {
    if e.is_timeout() {
        RefreshError::Transient("the vendor timed out".into())
    } else {
        RefreshError::Transient("the vendor couldn't be reached".into())
    }
}

/// The callback's second half: the code for tokens. `verifier` is sent when the provider uses PKCE.
pub async fn exchange_code(
    http: &reqwest::Client,
    p: &Provider,
    redirect_uri: &str,
    code: &str,
    verifier: Option<&str>,
) -> anyhow::Result<TokenSet> {
    let mut grant = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect_uri),
    ];
    if p.uses_pkce {
        if let Some(v) = verifier {
            grant.push(("code_verifier", v));
        }
    }
    token_request(http, p, &grant).await.map_err(|e| match e {
        RefreshError::Refused(r) => anyhow::anyhow!("the vendor refused the sign-in code: {r}"),
        RefreshError::Transient(r) => anyhow::anyhow!("the code couldn't be exchanged: {r}"),
    })
}

/// Renews an access token. A rotated refresh token comes back in the set; when the vendor sends none, the caller keeps the old one.
pub async fn refresh(
    http: &reqwest::Client,
    p: &Provider,
    refresh_token: &str,
) -> Result<TokenSet, RefreshError> {
    refresh_scoped(http, p, refresh_token, None).await
}

/// `refresh` with an explicit `scope` (Entra wants one on a refresh).
pub async fn refresh_scoped(
    http: &reqwest::Client,
    p: &Provider,
    refresh_token: &str,
    scope: Option<&str>,
) -> Result<TokenSet, RefreshError> {
    let mut grant = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
    ];
    if let Some(s) = scope {
        grant.push(("scope", s));
    }
    token_request(http, p, &grant).await
}

/// RFC 7009: asks the vendor to forget a token. Ok when the provider has no revoke endpoint. Guarded like the token request;
/// `_http` is unused for the same reason.
pub async fn revoke(_http: &reqwest::Client, p: &Provider, token: &str) -> anyhow::Result<()> {
    revoke_with(&egress(), p, token).await
}

async fn revoke_with(e: &Egress, p: &Provider, token: &str) -> anyhow::Result<()> {
    let Some(raw) = &p.revoke_url else {
        return Ok(());
    };
    let url = check_url(e, "revoke URL", raw)?;
    let client = e
        .client_for(&url)
        .await
        .map_err(|err| anyhow::anyhow!("the revoke URL is refused: {err}"))?;
    let mut form = vec![
        ("token".to_string(), token.to_string()),
        ("token_type_hint".to_string(), "refresh_token".to_string()),
    ];
    let rb = client_auth(p, client.post(url), &mut form).form(&form);
    let resp = rb.send().await.map_err(|e| {
        anyhow::anyhow!(
            "{}",
            match transport(e) {
                RefreshError::Transient(t) | RefreshError::Refused(t) => t,
            }
        )
    })?;
    if resp.status().is_redirection() {
        anyhow::bail!("the revoke endpoint answered with a redirect, which is refused");
    }
    if !resp.status().is_success() {
        anyhow::bail!(
            "the vendor's revoke answered HTTP {}",
            resp.status().as_u16()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests;
