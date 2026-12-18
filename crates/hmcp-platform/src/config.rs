//! Everything the server reads from its environment, read once at start. A value that is a secret is read from a file
//! (`*_FILE`, a mounted Kubernetes secret) or, for local work only, the plain variable; it never appears in a log.
use anyhow::{bail, Context, Result};
use std::net::SocketAddr;
use zeroize::Zeroizing;

#[derive(Clone, Debug, PartialEq)]
pub enum Env {
    Dev,
    Prod,
}

/// Where wrapping keys and named secrets come from. A third provider is one more variant here, one more arm in
/// `keys::from_config`, and an implementation of `keys::Keys` (wrap and unwrap a data key under a key that never leaves the
/// provider, and read, write and delete named secrets); nothing else in the server knows which one is in use.
#[derive(Clone)]
pub enum KeysConfig {
    /// Azure Key Vault through workload identity (`AZURE_FEDERATED_TOKEN_FILE`), or the Azure CLI on a developer's machine.
    KeyVault {
        vault_url: String,
        authority: String,
        tenant_id: String,
        client_id: String,
        token_file: Option<String>,
        kek_name: String,
    },
    /// Local development and tests only: a 32-byte key (hex) wraps data keys, and secrets live in memory, or in the 0600 JSON file
    /// `HMCP_LOCAL_SECRETS_FILE` names, so `org add` and `serve` (two processes) see the same secrets.
    Local {
        kek_hex: Zeroizing<String>,
        secrets_file: Option<String>,
    },
}

#[derive(Clone)]
pub struct Config {
    pub env: Env,
    pub public_addr: SocketAddr,
    /// Where people reach the server, e.g. `https://halo-mcp.example.com`. Every MCP connector URL, metadata document and Halo
    /// callback is built from it, and an `Origin` header that isn't this is refused.
    pub public_url: String,
    pub database_url: Zeroizing<String>,
    pub keys: KeysConfig,
    /// How many reverse proxies stand in front (the caller is the Nth address from the right of X-Forwarded-For). Required in prod.
    pub trusted_proxy_hops: Option<usize>,
    /// The absolute life of an MCP token family, in hours (a refresh never extends it).
    pub family_ttl_hours: i64,
}

pub fn var(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.trim().is_empty())
}

/// A secret from `<K>_FILE`, else `<K>` (local work only; the deployment always mounts a file).
pub fn secret(k: &str) -> Result<Option<Zeroizing<String>>> {
    if let Some(f) = var(&format!("{k}_FILE")) {
        let v =
            std::fs::read_to_string(&f).with_context(|| format!("{k}_FILE could not be read"))?;
        return Ok(Some(Zeroizing::new(v.trim().to_string())));
    }
    Ok(var(k).map(Zeroizing::new))
}

/// Production serves over https only: cookies are `Secure` and `__Host-` prefixed only when `HMCP_PUBLIC_URL` is https, so a pod
/// that lost the variable would silently run without them.
pub fn check_public_url(env: &Env, public_url: &str) -> Result<()> {
    if *env == Env::Prod && !public_url.starts_with("https://") {
        bail!("HMCP_PUBLIC_URL must be an https URL when HMCP_ENV=prod");
    }
    Ok(())
}

/// The wrapping-key provider the environment names. Local keys are refused outside dev, whatever else is set.
pub fn keys_from_env(env: &Env) -> Result<KeysConfig> {
    Ok(match var("HMCP_KEYS_PROVIDER").as_deref() {
        Some("keyvault") => KeysConfig::KeyVault {
            vault_url: var("KEY_VAULT_URL")
                .context("KEY_VAULT_URL is required for HMCP_KEYS_PROVIDER=keyvault")?
                .trim_end_matches('/')
                .to_string(),
            authority: var("AZURE_AUTHORITY_HOST")
                .unwrap_or_else(|| "https://login.microsoftonline.com".into())
                .trim_end_matches('/')
                .to_string(),
            tenant_id: var("AZURE_TENANT_ID")
                .context("AZURE_TENANT_ID (workload identity) is required")?,
            client_id: var("AZURE_CLIENT_ID")
                .context("AZURE_CLIENT_ID (workload identity) is required")?,
            token_file: var("AZURE_FEDERATED_TOKEN_FILE"),
            kek_name: var("KEY_VAULT_KEK_NAME")
                .context("KEY_VAULT_KEK_NAME (the wrapping key) is required")?,
        },
        Some("local") => {
            if *env != Env::Dev {
                bail!("HMCP_KEYS_PROVIDER=local is for local development only");
            }
            KeysConfig::Local {
                kek_hex: secret("HMCP_LOCAL_KEK")?.context(
                    "HMCP_LOCAL_KEK (64 hex characters) is required for HMCP_KEYS_PROVIDER=local",
                )?,
                secrets_file: var("HMCP_LOCAL_SECRETS_FILE"),
            }
        }
        other => bail!("HMCP_KEYS_PROVIDER must be keyvault or local, not {other:?}"),
    })
}

impl Config {
    pub fn from_env() -> Result<Config> {
        let env = match var("HMCP_ENV").as_deref() {
            Some("prod") => Env::Prod,
            Some("dev") => Env::Dev,
            other => bail!("HMCP_ENV must be dev or prod, not {other:?}"),
        };
        let public_addr: SocketAddr = var("HMCP_PUBLIC_ADDR")
            .unwrap_or_else(|| "127.0.0.1:8080".into())
            .parse()
            .context("HMCP_PUBLIC_ADDR")?;
        let public_url = var("HMCP_PUBLIC_URL")
            .unwrap_or_else(|| format!("http://{public_addr}"))
            .trim_end_matches('/')
            .to_string();
        check_public_url(&env, &public_url)?;
        let database_url = secret("HMCP_DATABASE_URL")?
            .context("HMCP_DATABASE_URL or HMCP_DATABASE_URL_FILE is required")?;
        let keys = keys_from_env(&env)?;
        let trusted_proxy_hops = var("HMCP_TRUSTED_PROXY_HOPS")
            .map(|v| v.parse::<usize>())
            .transpose()
            .context("HMCP_TRUSTED_PROXY_HOPS")?;
        if env == Env::Prod && trusted_proxy_hops.is_none() {
            bail!("HMCP_TRUSTED_PROXY_HOPS must be set in prod (0 means no proxy in front)");
        }
        Ok(Config {
            env,
            public_addr,
            public_url,
            database_url,
            keys,
            trusted_proxy_hops,
            family_ttl_hours: var("HMCP_FAMILY_TTL_HOURS")
                .map(|v| v.parse())
                .transpose()
                .context("HMCP_FAMILY_TTL_HOURS")?
                .unwrap_or(168),
        })
    }

    /// Cookies are Secure unless this is local dev over plain http.
    pub fn secure_cookies(&self) -> bool {
        self.public_url.starts_with("https://")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_needs_an_https_public_url() {
        assert!(
            check_public_url(&Env::Prod, "http://127.0.0.1:8080").is_err(),
            "the default (http://<addr>) is refused in prod"
        );
        assert!(check_public_url(&Env::Prod, "http://halo-mcp.example.com").is_err());
        assert!(check_public_url(&Env::Prod, "https://halo-mcp.example.com").is_ok());
        assert!(
            check_public_url(&Env::Dev, "http://127.0.0.1:8080").is_ok(),
            "dev keeps plain http"
        );
    }

    #[test]
    fn local_keys_are_refused_in_prod() {
        // The refusal comes before the key is read, so nothing needs to be set for the test to prove it ran.
        std::env::set_var("HMCP_KEYS_PROVIDER", "local");
        std::env::set_var("HMCP_LOCAL_SECRETS_FILE", "/nonexistent/secrets.json");
        let r = keys_from_env(&Env::Prod);
        std::env::remove_var("HMCP_KEYS_PROVIDER");
        std::env::remove_var("HMCP_LOCAL_SECRETS_FILE");
        let e = r
            .err()
            .expect("local keys must be refused in prod")
            .to_string();
        assert!(e.contains("local development only"), "{e}");
    }
}
