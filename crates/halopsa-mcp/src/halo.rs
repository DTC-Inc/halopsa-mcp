//! Talking to one organization's Halo, as one person. Every request goes to the organization's own pinned host (the base URL on its
//! org row, which the operator approved), over the egress guard: https only, no private address, no redirect, no environment proxy.
//! The path is ours and the host is the org's, so a token leased for org A has no way to reach org B's host (a test proves it).
//!
//! UNVERIFIED against a real instance (settled on the dev Halo, see the PR): which endpoint answers "who am I" for an agent
//! token (`/api/Agent/me` here, `/api/AuthInfo` as the fallback), and the exact field names of the answer. `AgentInfo::parse`
//! reads the several spellings Halo is known to use and fails closed when it finds no id.
use async_trait::async_trait;
use hmcp_platform::egress::Egress;
use hmcp_store::{AgentCheck, CheckError, OrgRow};
use serde_json::Value;
use sqlx::PgPool;
use url::Url;
use uuid::Uuid;

#[derive(Debug)]
pub enum HaloError {
    /// Halo refused the token (401/403): the person's Halo access is gone or too narrow.
    Refused,
    /// Halo answered, but not with what was asked for (404, 4xx).
    Status(u16),
    /// Couldn't reach Halo, or its answer was unusable. Never carries a URL or a body.
    Unavailable(String),
}

#[async_trait]
pub trait HaloApi: Send + Sync {
    /// GET `path` (ours, beginning with `/api/`) on the org's Halo with the person's access token; the JSON body.
    async fn get_json(
        &self,
        org: &OrgRow,
        token: &str,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<Value, HaloError>;
}

pub struct HttpHalo;

const MAX_BODY: usize = 4 << 20;

#[async_trait]
impl HaloApi for HttpHalo {
    async fn get_json(
        &self,
        org: &OrgRow,
        token: &str,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<Value, HaloError> {
        debug_assert!(path.starts_with("/api/"));
        let mut url = Url::parse(&format!("{}{}", org.halo_base_url, path)).map_err(|_| {
            HaloError::Unavailable("the organization's Halo address is unusable".into())
        })?;
        if !query.is_empty() {
            url.query_pairs_mut()
                .extend_pairs(query.iter().map(|(k, v)| (*k, v.as_str())));
        }
        let egress = Egress::for_build();
        let client = egress
            .client_for(&url)
            .await
            .map_err(|e| HaloError::Unavailable(format!("Halo's address is refused: {e}")))?;
        let mut resp = client
            .get(url)
            .bearer_auth(token)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| {
                HaloError::Unavailable(if e.is_timeout() {
                    "Halo timed out".into()
                } else {
                    "Halo couldn't be reached".into()
                })
            })?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(HaloError::Unavailable(
                "Halo answered with a redirect, which is refused".into(),
            ));
        }
        let mut body = Vec::new();
        while let Ok(Some(c)) = resp.chunk().await {
            if body.len() + c.len() > MAX_BODY {
                return Err(HaloError::Unavailable("Halo's answer was too large".into()));
            }
            body.extend_from_slice(&c);
        }
        match status.as_u16() {
            200..=299 => serde_json::from_slice(&body)
                .map_err(|_| HaloError::Unavailable("Halo's answer wasn't JSON".into())),
            401 | 403 => Err(HaloError::Refused),
            429 | 500..=599 => Err(HaloError::Unavailable(format!(
                "Halo answered HTTP {}",
                status.as_u16()
            ))),
            s => Err(HaloError::Status(s)),
        }
    }
}

/// Who a Halo token belongs to.
#[derive(Clone, Debug, PartialEq)]
pub struct AgentInfo {
    pub id: i64,
    pub name: String,
    pub email: String,
    pub disabled: bool,
}

impl AgentInfo {
    /// Reads an agent from Halo's answer, in the spellings Halo uses. No id means no agent: fail closed.
    pub fn parse(v: &Value) -> Option<AgentInfo> {
        // Some endpoints wrap the agent in `agent` or `user`.
        let a = ["agent", "user"]
            .iter()
            .find_map(|k| v.get(*k).filter(|x| x.is_object()))
            .unwrap_or(v);
        let id = ["id", "agent_id", "user_id", "uid"].iter().find_map(|k| {
            a.get(*k).and_then(|x| {
                x.as_i64()
                    .or_else(|| x.as_str().and_then(|s| s.parse().ok()))
            })
        })?;
        if id <= 0 {
            return None;
        }
        let text = |keys: &[&str]| {
            keys.iter()
                .find_map(|k| a.get(*k).and_then(Value::as_str))
                .unwrap_or_default()
                .chars()
                .filter(|c| !c.is_control())
                .take(200)
                .collect::<String>()
        };
        let flag = |keys: &[&str]| {
            keys.iter()
                .any(|k| a.get(*k).and_then(Value::as_bool) == Some(true))
        };
        Some(AgentInfo {
            id,
            name: text(&["name", "agent_name", "user_name"]),
            email: text(&["emailaddress", "email", "email_address"]),
            disabled: flag(&["inactive", "disabled", "isdisabled"]),
        })
    }
}

/// "Who am I", from the person's own token.
pub async fn agent_me(
    halo: &dyn HaloApi,
    org: &OrgRow,
    token: &str,
) -> Result<AgentInfo, HaloError> {
    for path in ["/api/Agent/me", "/api/AuthInfo"] {
        match halo.get_json(org, token, path, &[]).await {
            Ok(v) => {
                return AgentInfo::parse(&v)
                    .ok_or_else(|| HaloError::Unavailable("Halo's answer named no agent".into()))
            }
            Err(HaloError::Status(404)) => continue,
            Err(e) => return Err(e),
        }
    }
    Err(HaloError::Status(404))
}

/// The check the store runs after every refresh: the token still belongs to the agent it was issued to, and that agent is still
/// active. A refusal ends the sign-in; a transient failure leaves it for the next try.
pub struct HaloAgentCheck {
    pub db: PgPool,
    pub halo: std::sync::Arc<dyn HaloApi>,
}

#[async_trait]
impl AgentCheck for HaloAgentCheck {
    async fn check(
        &self,
        org: Uuid,
        expected_agent: i64,
        access_token: &str,
    ) -> Result<(), CheckError> {
        let o = hmcp_store::load_org(&self.db, org)
            .await
            .map_err(|e| CheckError::Transient(format!("{e:#}")))?
            .ok_or_else(|| CheckError::Refused("the organization no longer exists".into()))?;
        match agent_me(&*self.halo, &o, access_token).await {
            Ok(a) if a.id != expected_agent => Err(CheckError::Refused(
                "the sign-in no longer belongs to the same Halo agent".into(),
            )),
            Ok(a) if a.disabled => Err(CheckError::Refused("the Halo agent is disabled".into())),
            Ok(_) => Ok(()),
            Err(HaloError::Refused) => Err(CheckError::Refused(
                "Halo no longer accepts this sign-in".into(),
            )),
            Err(HaloError::Status(s)) => {
                Err(CheckError::Transient(format!("Halo answered HTTP {s}")))
            }
            Err(HaloError::Unavailable(m)) => Err(CheckError::Transient(m)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn an_agent_is_read_in_the_spellings_halo_uses() {
        let a = AgentInfo::parse(
            &json!({"id": 7, "name": "Ada", "emailaddress": "a@x.example", "inactive": false}),
        )
        .unwrap();
        assert_eq!(
            (a.id, a.name.as_str(), a.email.as_str(), a.disabled),
            (7, "Ada", "a@x.example", false)
        );
        assert!(
            AgentInfo::parse(&json!({"agent": {"agent_id": "9", "name": "B", "disabled": true}}))
                .unwrap()
                .disabled
        );
        assert!(AgentInfo::parse(&json!({"name": "no id"})).is_none());
        assert!(AgentInfo::parse(&json!({"id": 0})).is_none());
        assert!(AgentInfo::parse(&json!([])).is_none());
    }
}
