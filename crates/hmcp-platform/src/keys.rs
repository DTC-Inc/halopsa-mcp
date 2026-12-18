//! Key wrapping and named secrets. A connection's refresh token is encrypted under a data key made for its row; this is where
//! that data key is wrapped by a key that never leaves Key Vault (wrap and unwrap are calls, the key is not exported), and
//! where an admin-entered client secret or service credential is written, by name, once.
use crate::config::KeysConfig;
use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

/// A data key, wrapped. Store all three columns; unwrap needs all three.
#[derive(Clone, Debug, PartialEq)]
pub struct Wrapped {
    pub kek_name: String,
    pub kek_version: String,
    pub bytes: Vec<u8>,
}

#[async_trait]
pub trait Keys: Send + Sync {
    /// Wraps a data key under the current version of the wrapping key.
    async fn wrap(&self, dek: &[u8]) -> Result<Wrapped>;
    async fn unwrap(&self, w: &Wrapped) -> Result<Zeroizing<Vec<u8>>>;
    /// A named secret (a client secret, a service credential, a vendor key). `None` when it doesn't exist.
    async fn get_secret(&self, name: &str) -> Result<Option<Zeroizing<String>>>;
    /// Writes (or adds a version of) a named secret. The value is never returned by any route and never logged.
    async fn set_secret(&self, name: &str, value: &str) -> Result<()>;
    /// Deletes a named secret that nothing refers to any more (a revoked service credential, a client secret an API no longer
    /// uses). Deleting one that doesn't exist is fine. Key Vault soft-deletes: the value is unreadable at once but kept for its
    /// retention period, and this platform never purges, so the secret stays recoverable by the vault's own administrators.
    async fn delete_secret(&self, name: &str) -> Result<()>;
}

pub fn from_config(cfg: &KeysConfig, http: reqwest::Client) -> Result<Arc<dyn Keys>> {
    Ok(match cfg {
        KeysConfig::Local {
            kek_hex,
            secrets_file,
        } => {
            let k = LocalKeys::new(kek_hex.trim())?;
            Arc::new(match secrets_file {
                Some(f) => k.with_secrets_file(f)?,
                None => k,
            })
        }
        KeysConfig::KeyVault { .. } => Arc::new(AzureKeys::new(cfg.clone(), http)),
    })
}

/// True when the file's folder, or any folder above it, holds a `.git` entry. The folder may not exist yet, so the nearest one that does is used.
fn inside_a_git_tree(path: &std::path::Path) -> bool {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|d| d.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    let mut dir = abs.parent();
    while let Some(d) = dir {
        if let Ok(real) = d.canonicalize() {
            return real.ancestors().any(|a| a.join(".git").exists());
        }
        dir = d.parent();
    }
    false
}

// ---- Local ------------------------------------------------------------------------------------------------------------

/// Development and tests: AES-256-GCM wraps the data key and secrets live in memory. Never in production (config refuses it).
pub struct LocalKeys {
    kek: [u8; 32],
    secrets: Mutex<HashMap<String, Zeroizing<String>>>,
    /// Where the secrets are kept between processes (0600, JSON), when asked for.
    file: Option<std::path::PathBuf>,
}

impl LocalKeys {
    pub fn new(kek_hex: &str) -> Result<LocalKeys> {
        let b = hex::decode(kek_hex).context("LOCAL_KEK must be hex")?;
        let kek: [u8; 32] = b
            .try_into()
            .map_err(|_| anyhow!("LOCAL_KEK must be 64 hex characters"))?;
        Ok(LocalKeys {
            kek,
            secrets: Mutex::new(HashMap::new()),
            file: None,
        })
    }

    /// Keeps the secrets in a file (mode 0600, written whole through a temporary file and renamed), loading what is there. For one
    /// developer's machine, so that `org add` and `serve` run as two processes see the same client secrets.
    pub fn with_secrets_file(mut self, path: &str) -> Result<LocalKeys> {
        use std::os::unix::fs::PermissionsExt;
        let path = std::path::PathBuf::from(path);
        if inside_a_git_tree(&path) {
            bail!("the local secrets file is inside a git working tree; keep it outside every repository");
        }
        if let Ok(meta) = std::fs::metadata(&path) {
            if meta.permissions().mode() & 0o077 != 0 {
                bail!("the local secrets file is readable by others; run chmod 600 on it, or delete it");
            }
        }
        if let Ok(text) = std::fs::read_to_string(&path) {
            let m: HashMap<String, String> =
                serde_json::from_str(&text).context("the local secrets file isn't JSON")?;
            *self.secrets.get_mut() = m.into_iter().map(|(k, v)| (k, Zeroizing::new(v))).collect();
        }
        self.file = Some(path);
        Ok(self)
    }

    fn persist(&self, m: &HashMap<String, Zeroizing<String>>) -> Result<()> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let Some(path) = &self.file else {
            return Ok(());
        };
        let plain: HashMap<&str, &str> = m.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let body = Zeroizing::new(serde_json::to_vec(&plain)?);
        let tmp = path.with_extension("tmp");
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .context("writing the local secrets file")?;
        f.write_all(&body)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path).context("replacing the local secrets file")?;
        Ok(())
    }
}

#[async_trait]
impl Keys for LocalKeys {
    async fn wrap(&self, dek: &[u8]) -> Result<Wrapped> {
        use aes_gcm::{
            aead::{Aead, KeyInit},
            Aes256Gcm, Nonce,
        };
        use rand::RngCore;
        let mut nonce = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce);
        let c = Aes256Gcm::new((&self.kek).into())
            .encrypt(Nonce::from_slice(&nonce), dek)
            .map_err(|_| anyhow!("wrap failed"))?;
        let mut bytes = nonce.to_vec();
        bytes.extend(c);
        Ok(Wrapped {
            kek_name: "local".into(),
            kek_version: "1".into(),
            bytes,
        })
    }
    async fn unwrap(&self, w: &Wrapped) -> Result<Zeroizing<Vec<u8>>> {
        use aes_gcm::{
            aead::{Aead, KeyInit},
            Aes256Gcm, Nonce,
        };
        if w.kek_name != "local" || w.bytes.len() < 13 {
            bail!("this wrapped key wasn't made by the local backend");
        }
        let (nonce, c) = w.bytes.split_at(12);
        let p = Aes256Gcm::new((&self.kek).into())
            .decrypt(Nonce::from_slice(nonce), c)
            .map_err(|_| anyhow!("unwrap failed"))?;
        Ok(Zeroizing::new(p))
    }
    async fn get_secret(&self, name: &str) -> Result<Option<Zeroizing<String>>> {
        Ok(self.secrets.lock().await.get(name).cloned())
    }
    async fn set_secret(&self, name: &str, value: &str) -> Result<()> {
        let mut g = self.secrets.lock().await;
        g.insert(name.to_string(), Zeroizing::new(value.to_string()));
        self.persist(&g)
    }
    async fn delete_secret(&self, name: &str) -> Result<()> {
        check_secret_name(name)?;
        let mut g = self.secrets.lock().await;
        g.remove(name);
        self.persist(&g)
    }
}

// ---- Azure Key Vault --------------------------------------------------------------------------------------------------

const TOKEN_MARGIN: Duration = Duration::from_secs(120);

/// Azure Key Vault over its REST API. The wrapping key is an RSA key in the vault; wrapkey and unwrapkey are calls to it, and
/// the private half never leaves. Grants needed: keys wrapKey and unwrapKey on the KEK, secrets get and set on the admin-only prefix.
pub struct AzureKeys {
    cfg: KeysConfig,
    http: reqwest::Client,
    token: Mutex<Option<(Zeroizing<String>, Instant)>>,
}

impl AzureKeys {
    pub fn new(cfg: KeysConfig, http: reqwest::Client) -> AzureKeys {
        AzureKeys {
            cfg,
            http,
            token: Mutex::new(None),
        }
    }

    #[allow(clippy::type_complexity)]
    fn parts(&self) -> Result<(&str, &str, &str, &str, &Option<String>, &str)> {
        match &self.cfg {
            KeysConfig::KeyVault {
                vault_url,
                authority,
                tenant_id,
                client_id,
                token_file,
                kek_name,
            } => Ok((
                vault_url, authority, tenant_id, client_id, token_file, kek_name,
            )),
            _ => bail!("not Key Vault"),
        }
    }

    /// A Key Vault token for the platform's own workload identity (federated token as the assertion), or, on a developer's
    /// machine, the Azure CLI's. Never a stored secret.
    async fn token(&self) -> Result<Zeroizing<String>> {
        let (_, authority, tenant_id, client_id, token_file, _) = self.parts()?;
        let mut c = self.token.lock().await;
        if let Some((t, until)) = &*c {
            if Instant::now() < *until {
                return Ok(t.clone());
            }
        }
        let (t, life) = match token_file {
            Some(f) => {
                let assertion = Zeroizing::new(
                    std::fs::read_to_string(f)
                        .context("the federated token file could not be read")?,
                );
                let r = self
                    .http
                    .post(format!("{authority}/{tenant_id}/oauth2/v2.0/token"))
                    .form(&[
                        ("grant_type", "client_credentials"),
                        ("client_id", client_id),
                        (
                            "client_assertion_type",
                            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                        ),
                        ("client_assertion", assertion.trim()),
                        ("scope", "https://vault.azure.net/.default"),
                    ])
                    .send()
                    .await
                    .map_err(|e| anyhow!("Entra unreachable: {}", e.without_url()))?;
                if !r.status().is_success() {
                    bail!("Entra answered {}", r.status())
                }
                let v: Value = r.json().await.context("Entra answered unexpectedly")?;
                let t = Zeroizing::new(
                    v["access_token"]
                        .as_str()
                        .ok_or_else(|| anyhow!("Entra gave no token"))?
                        .to_string(),
                );
                let life = v["expires_in"]
                    .as_u64()
                    .or_else(|| v["expires_in"].as_str().and_then(|s| s.parse().ok()))
                    .unwrap_or(0);
                (t, life)
            }
            None => {
                let out = tokio::process::Command::new("az")
                    .args([
                        "account",
                        "get-access-token",
                        "--resource",
                        "https://vault.azure.net",
                        "--query",
                        "accessToken",
                        "-o",
                        "tsv",
                    ])
                    .output()
                    .await
                    .context("no AZURE_FEDERATED_TOKEN_FILE and the Azure CLI isn't available")?;
                if !out.status.success() {
                    bail!("the Azure CLI couldn't get a Key Vault token (az login first)")
                }
                (
                    Zeroizing::new(String::from_utf8(out.stdout)?.trim().to_string()),
                    600,
                )
            }
        };
        *c = Some((
            t.clone(),
            Instant::now() + Duration::from_secs(life).saturating_sub(TOKEN_MARGIN),
        ));
        Ok(t)
    }

    async fn call(
        &self,
        method: reqwest::Method,
        path_and_query: &str,
        body: Option<Value>,
    ) -> Result<(reqwest::StatusCode, Value)> {
        let (vault, ..) = self.parts()?;
        let t = self.token().await?;
        let mut rb = self
            .http
            .request(method, format!("{vault}{path_and_query}"))
            .bearer_auth(t.as_str());
        if let Some(b) = body {
            rb = rb.json(&b);
        }
        let r = rb
            .send()
            .await
            .map_err(|e| anyhow!("Key Vault unreachable: {}", e.without_url()))?;
        let status = r.status();
        if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
            *self.token.lock().await = None;
        }
        // The status and the vault's error code only: a body can echo a value.
        let v: Value = r.json().await.unwrap_or(Value::Null);
        Ok((status, v))
    }
}

fn b64u(b: &[u8]) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    URL_SAFE_NO_PAD.encode(b)
}
fn unb64u(s: &str) -> Result<Vec<u8>> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    Ok(URL_SAFE_NO_PAD.decode(s.trim_end_matches('='))?)
}

#[async_trait]
impl Keys for AzureKeys {
    async fn wrap(&self, dek: &[u8]) -> Result<Wrapped> {
        let (.., kek) = self.parts()?;
        let (st, v) = self
            .call(
                reqwest::Method::POST,
                &format!("/keys/{kek}/wrapkey?api-version=7.4"),
                Some(json!({"alg": "RSA-OAEP-256", "value": b64u(dek)})),
            )
            .await?;
        if !st.is_success() {
            bail!("Key Vault wrapkey answered {st}")
        }
        // The kid ends .../keys/<name>/<version>: record which version wrapped it, so unwrap names it after a rotation.
        let version = v["kid"]
            .as_str()
            .and_then(|k| k.rsplit('/').next())
            .ok_or_else(|| anyhow!("Key Vault gave no key id"))?
            .to_string();
        let bytes = unb64u(
            v["value"]
                .as_str()
                .ok_or_else(|| anyhow!("Key Vault gave no wrapped key"))?,
        )?;
        Ok(Wrapped {
            kek_name: kek.to_string(),
            kek_version: version,
            bytes,
        })
    }
    async fn unwrap(&self, w: &Wrapped) -> Result<Zeroizing<Vec<u8>>> {
        let (st, v) = self
            .call(
                reqwest::Method::POST,
                &format!(
                    "/keys/{}/{}/unwrapkey?api-version=7.4",
                    w.kek_name, w.kek_version
                ),
                Some(json!({"alg": "RSA-OAEP-256", "value": b64u(&w.bytes)})),
            )
            .await?;
        if !st.is_success() {
            bail!("Key Vault unwrapkey answered {st}")
        }
        Ok(Zeroizing::new(unb64u(
            v["value"]
                .as_str()
                .ok_or_else(|| anyhow!("Key Vault gave no key"))?,
        )?))
    }
    async fn get_secret(&self, name: &str) -> Result<Option<Zeroizing<String>>> {
        check_secret_name(name)?;
        let (st, v) = self
            .call(
                reqwest::Method::GET,
                &format!("/secrets/{name}?api-version=7.4"),
                None,
            )
            .await?;
        if st == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !st.is_success() {
            bail!("Key Vault answered {st}")
        }
        Ok(Some(Zeroizing::new(
            v["value"]
                .as_str()
                .ok_or_else(|| anyhow!("Key Vault gave no value"))?
                .to_string(),
        )))
    }
    async fn set_secret(&self, name: &str, value: &str) -> Result<()> {
        check_secret_name(name)?;
        let path = format!("/secrets/{name}?api-version=7.4");
        let (mut st, _) = self
            .call(reqwest::Method::PUT, &path, Some(json!({"value": value})))
            .await?;
        if st == reqwest::StatusCode::CONFLICT {
            // The name was deleted and is soft-deleted, not gone: Key Vault refuses a write until it is recovered (it is never purged
            // here). Bring it back, wait for it to be readable, then write the new value as its next version.
            let (rst, _) = self
                .call(
                    reqwest::Method::POST,
                    &format!("/deletedsecrets/{name}/recover?api-version=7.4"),
                    None,
                )
                .await?;
            if !rst.is_success() {
                bail!("Key Vault answered {rst} recovering a deleted secret")
            }
            for _ in 0..20 {
                let (g, _) = self.call(reqwest::Method::GET, &path, None).await?;
                if g.is_success() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            st = self
                .call(reqwest::Method::PUT, &path, Some(json!({"value": value})))
                .await?
                .0;
        }
        if !st.is_success() {
            bail!("Key Vault answered {st} writing a secret")
        }
        Ok(())
    }
    async fn delete_secret(&self, name: &str) -> Result<()> {
        check_secret_name(name)?;
        let (st, _) = self
            .call(
                reqwest::Method::DELETE,
                &format!("/secrets/{name}?api-version=7.4"),
                None,
            )
            .await?;
        if st == reqwest::StatusCode::NOT_FOUND {
            return Ok(());
        }
        if !st.is_success() {
            bail!("Key Vault answered {st} deleting a secret")
        }
        Ok(())
    }
}

/// Key Vault secret names are letters, digits and hyphens. Ours also carry a prefix, so the vault's grant can be limited to it.
pub fn check_secret_name(n: &str) -> Result<()> {
    if n.is_empty() || n.len() > 127 || !n.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        bail!("{n:?} isn't a valid Key Vault secret name");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn local_wrap_roundtrips_and_refuses_tampering() {
        let k = LocalKeys::new(&"ab".repeat(32)).unwrap();
        let w = k.wrap(b"0123456789abcdef0123456789abcdef").await.unwrap();
        assert_eq!(
            &**k.unwrap(&w).await.unwrap(),
            b"0123456789abcdef0123456789abcdef"
        );
        let mut bad = w.clone();
        *bad.bytes.last_mut().unwrap() ^= 1;
        assert!(k.unwrap(&bad).await.is_err());
        let other = LocalKeys::new(&"cd".repeat(32)).unwrap();
        assert!(
            other.unwrap(&w).await.is_err(),
            "another key can't unwrap it"
        );
    }
    #[test]
    fn secret_names_are_vault_safe() {
        assert!(check_secret_name("hmcp-halo-oauth-secret").is_ok());
        assert!(check_secret_name("a/b").is_err());
        assert!(check_secret_name("a_b").is_err());
    }

    #[tokio::test]
    async fn a_secrets_file_is_shared_between_two_keys_objects_and_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("hmcp-keys-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("secrets.json");
        let path = f.to_str().unwrap();
        let a = LocalKeys::new(&"ab".repeat(32))
            .unwrap()
            .with_secrets_file(path)
            .unwrap();
        a.set_secret("halo-client-dtc-dev", "test-secret-not-real")
            .await
            .unwrap();
        assert_eq!(
            std::fs::metadata(&f).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Another process starting later reads it.
        let b = LocalKeys::new(&"ab".repeat(32))
            .unwrap()
            .with_secrets_file(path)
            .unwrap();
        assert_eq!(
            &**b.get_secret("halo-client-dtc-dev").await.unwrap().unwrap(),
            "test-secret-not-real"
        );
        b.delete_secret("halo-client-dtc-dev").await.unwrap();
        let c = LocalKeys::new(&"ab".repeat(32))
            .unwrap()
            .with_secrets_file(path)
            .unwrap();
        assert!(c.get_secret("halo-client-dtc-dev").await.unwrap().is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_secrets_file_inside_a_git_tree_is_refused() {
        let dir = std::env::temp_dir().join(format!("hmcp-keys-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join(".git")).unwrap();
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        for p in [
            dir.join("secrets.json"),
            dir.join("sub/secrets.json"),
            dir.join("not-yet/made/secrets.json"),
        ] {
            let r = LocalKeys::new(&"ab".repeat(32))
                .unwrap()
                .with_secrets_file(p.to_str().unwrap());
            assert!(r.is_err(), "{p:?} is inside a repository");
        }
        let outside = std::env::temp_dir().join(format!("hmcp-keys-out-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&outside).unwrap();
        assert!(LocalKeys::new(&"ab".repeat(32))
            .unwrap()
            .with_secrets_file(outside.join("s.json").to_str().unwrap())
            .is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::remove_dir_all(&outside).unwrap();
    }

    #[test]
    fn a_secrets_file_others_can_read_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("hmcp-keys-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("secrets.json");
        std::fs::write(&f, "{}").unwrap();
        for mode in [0o644, 0o640, 0o604] {
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(mode)).unwrap();
            let r = LocalKeys::new(&"ab".repeat(32))
                .unwrap()
                .with_secrets_file(f.to_str().unwrap());
            assert!(r.is_err(), "{mode:o} must be refused");
        }
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(LocalKeys::new(&"ab".repeat(32))
            .unwrap()
            .with_secrets_file(f.to_str().unwrap())
            .is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_local_secret_can_be_deleted_and_deleting_what_is_gone_is_fine() {
        let k = LocalKeys::new(&"ab".repeat(32)).unwrap();
        k.set_secret("hmcp-svc-x", "test-secret-not-real")
            .await
            .unwrap();
        k.delete_secret("hmcp-svc-x").await.unwrap();
        assert!(k.get_secret("hmcp-svc-x").await.unwrap().is_none());
        k.delete_secret("hmcp-svc-x").await.unwrap();
        k.delete_secret("never-existed").await.unwrap();
        assert!(
            k.delete_secret("a/b").await.is_err(),
            "a name Key Vault would refuse is refused here too"
        );
    }

    /// Azure Key Vault against a fake on 127.0.0.1: what the real vault is asked, and how its answers are read.
    mod azure {
        use super::*;
        use axum::extract::{Path, State};
        use axum::http::{Method, StatusCode};
        use axum::routing::{any, post};
        use axum::{Json, Router};
        use std::sync::Mutex as StdMutex;

        #[derive(Default)]
        struct Vault {
            calls: Vec<String>,
            secrets: HashMap<String, String>,
            deleted: Vec<String>,
            fail_delete: Option<u16>,
        }
        type Shared = Arc<StdMutex<Vault>>;

        async fn token() -> Json<Value> {
            Json(json!({"access_token": "tok-fake", "expires_in": 3600}))
        }

        async fn secret(
            State(v): State<Shared>,
            method: Method,
            Path(name): Path<String>,
            body: Option<Json<Value>>,
        ) -> (StatusCode, Json<Value>) {
            let mut g = v.lock().unwrap();
            g.calls.push(format!("{method} /secrets/{name}"));
            match method {
                Method::PUT => {
                    if g.deleted.contains(&name) {
                        return (
                            StatusCode::CONFLICT,
                            Json(
                                json!({"error": {"code": "Conflict", "message": "Secret is currently in a deleted but recoverable state"}}),
                            ),
                        );
                    }
                    g.secrets
                        .insert(name, body.unwrap().0["value"].as_str().unwrap().to_string());
                    (StatusCode::OK, Json(json!({})))
                }
                Method::GET => match g.secrets.get(&name) {
                    Some(val) => (StatusCode::OK, Json(json!({"value": val}))),
                    None => (
                        StatusCode::NOT_FOUND,
                        Json(json!({"error": {"code": "SecretNotFound"}})),
                    ),
                },
                Method::DELETE => {
                    if let Some(code) = g.fail_delete {
                        return (
                            StatusCode::from_u16(code).unwrap(),
                            Json(
                                json!({"error": {"code": "Forbidden", "message": "test-secret-not-real echoed"}}),
                            ),
                        );
                    }
                    if g.secrets.remove(&name).is_some() {
                        g.deleted.push(name);
                        (StatusCode::OK, Json(json!({"recoveryId": "x"})))
                    } else {
                        (
                            StatusCode::NOT_FOUND,
                            Json(json!({"error": {"code": "SecretNotFound"}})),
                        )
                    }
                }
                _ => (StatusCode::METHOD_NOT_ALLOWED, Json(json!({}))),
            }
        }

        async fn recover(
            State(v): State<Shared>,
            Path(name): Path<String>,
        ) -> (StatusCode, Json<Value>) {
            let mut g = v.lock().unwrap();
            g.calls.push(format!("POST /deletedsecrets/{name}/recover"));
            g.deleted.retain(|d| *d != name);
            g.secrets.insert(name, String::new());
            (StatusCode::OK, Json(json!({})))
        }

        async fn fake() -> (AzureKeys, Shared, std::path::PathBuf) {
            let v: Shared = Default::default();
            let app = Router::new()
                .route("/tenant/oauth2/v2.0/token", post(token))
                .route("/secrets/{name}", any(secret))
                .route("/deletedsecrets/{name}/recover", post(recover))
                .with_state(v.clone());
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", l.local_addr().unwrap());
            tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
            let file =
                std::env::temp_dir().join(format!("hmcp_fed_{}", uuid::Uuid::new_v4().simple()));
            std::fs::write(&file, "assertion-not-real").unwrap();
            let cfg = KeysConfig::KeyVault {
                vault_url: base.clone(),
                authority: base,
                tenant_id: "tenant".into(),
                client_id: "client".into(),
                token_file: Some(file.to_string_lossy().into()),
                kek_name: "kek".into(),
            };
            (AzureKeys::new(cfg, reqwest::Client::new()), v, file)
        }

        #[tokio::test]
        async fn delete_secret_sends_a_delete_and_a_missing_secret_is_fine() {
            let (k, v, f) = fake().await;
            k.set_secret("hmcp-svc-halo-1", "test-secret-not-real")
                .await
                .unwrap();
            k.delete_secret("hmcp-svc-halo-1").await.unwrap();
            assert!(v
                .lock()
                .unwrap()
                .calls
                .contains(&"DELETE /secrets/hmcp-svc-halo-1".to_string()));
            assert!(
                k.get_secret("hmcp-svc-halo-1").await.unwrap().is_none(),
                "the vault no longer answers for it"
            );
            k.delete_secret("hmcp-svc-halo-1")
                .await
                .expect("a 404 on delete means it is already gone");
            assert!(k.delete_secret("a/b").await.is_err());
            let _ = std::fs::remove_file(f);
        }

        #[tokio::test]
        async fn a_refused_delete_is_an_error_that_carries_no_body() {
            let (k, v, f) = fake().await;
            v.lock().unwrap().fail_delete = Some(403);
            let e = format!(
                "{:#}",
                k.delete_secret("hmcp-svc-halo-1").await.unwrap_err()
            );
            assert!(
                e.contains("403") && !e.contains("test-secret-not-real") && !e.contains("echoed"),
                "{e}"
            );
            let _ = std::fs::remove_file(f);
        }

        /// Key Vault soft-deletes: the name stays taken until it is purged (which this platform never does) or recovered.
        /// Writing a client secret again for an API whose secret was deleted must not fail on that.
        #[tokio::test]
        async fn writing_a_name_that_is_deleted_but_recoverable_recovers_it_first() {
            let (k, v, f) = fake().await;
            k.set_secret("hmcp-oauth-halo", "test-secret-not-real")
                .await
                .unwrap();
            k.delete_secret("hmcp-oauth-halo").await.unwrap();
            k.set_secret("hmcp-oauth-halo", "test-secret-two")
                .await
                .unwrap();
            assert!(v
                .lock()
                .unwrap()
                .calls
                .contains(&"POST /deletedsecrets/hmcp-oauth-halo/recover".to_string()));
            assert_eq!(
                k.get_secret("hmcp-oauth-halo")
                    .await
                    .unwrap()
                    .as_deref()
                    .map(String::as_str),
                Some("test-secret-two")
            );
            let _ = std::fs::remove_file(f);
        }
    }
}
