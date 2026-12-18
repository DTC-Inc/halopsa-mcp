//! The Halo engine. One copy of every security-sensitive part: the describer (a versioned description of one organization's Halo
//! configuration), the generated interface, and the broker that checks each call against the workflow and policy, makes it, and reads
//! the ticket back.
//!
//! It is a library with three doors and nothing else:
//! - [`Transport`]: how a request reaches one organization's Halo. The server builds one per call from the caller's organization
//!   (its pinned host, the caller's own token); the engine never holds a token or a URL.
//! - [`Clock`]: what time it is.
//! - [`AuditSink`]: where the record of a call goes.
//!
//! Layout for the build that follows this skeleton (docs/protocol.md, "The engine"): `describe` (reads Halo's configuration into a
//! schema), `interface` (the generated types and functions), `broker` (`advance`, forms, time, read-back), `policy` (who may do what).
//! They are added here as modules, behind these three traits.
#![allow(clippy::double_must_use)] // async_trait trips this lint on current clippy; the returned future is the only must_use
pub mod broker;
pub mod describe;
pub mod guard;
pub mod interface;
pub mod policy;
pub mod schema;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

/// Who is calling: a Halo agent of one organization. Both halves, always; an email is display only.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Caller {
    pub org: Uuid,
    pub org_slug: String,
    pub agent: i64,
    pub name: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Method {
    Get,
    Post,
    Put,
    Delete,
}

/// One request to the caller's Halo. `path` is under `/api` (for example `/Tickets/123`), never a full URL: the transport decides the
/// host, so a request can't name another one.
#[derive(Clone, Debug, PartialEq)]
pub struct HaloRequest {
    pub method: Method,
    pub path: String,
    pub query: Vec<(String, String)>,
    pub body: Option<Value>,
}

impl HaloRequest {
    pub fn get(path: impl Into<String>) -> HaloRequest {
        HaloRequest {
            method: Method::Get,
            path: path.into(),
            query: vec![],
            body: None,
        }
    }
    pub fn with_query(mut self, k: impl Into<String>, v: impl Into<String>) -> HaloRequest {
        self.query.push((k.into(), v.into()));
        self
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct HaloResponse {
    pub status: u16,
    pub body: Value,
}

/// Why a request didn't get an answer. Never carries a token, a URL's query or a response body.
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    /// The person has to sign in again; nothing else is tried in its place.
    #[error("sign in again: {0}")]
    NeedsSignIn(String),
    #[error("Halo can't be reached: {0}")]
    Unavailable(String),
    #[error("refused before it was sent: {0}")]
    Refused(String),
    /// The credential broker (the vault) refused the call. It names the rule and the key; the broker turns it into a named refusal and
    /// never retries it. Only the Gateway transport raises it.
    #[error("the credential broker refused {rule}: {key}")]
    Denied { rule: String, key: String },
    /// The request may or may not have reached Halo (a timeout after sending). A write that gets this is "unknown", then read back.
    #[error("no answer: {0}")]
    NoAnswer(String),
}

#[async_trait]
pub trait Transport: Send + Sync {
    async fn send(&self, who: &Caller, req: HaloRequest) -> Result<HaloResponse, TransportError>;

    /// True when the transport's own credential layer forces the suppressors (`sendemail`, `hiddenfromuser` and the like) on every
    /// write, so the broker must NOT put them in the body: the Gateway transport (the vault refuses those keys at any value).
    /// The person transport leaves it false and the broker sets them from the org's policy. Nothing else in the broker changes.
    fn suppressors_forced(&self) -> bool {
        false
    }
}

pub trait Clock: Send + Sync {
    fn now(&self) -> DateTime<Utc>;
}

pub struct SystemClock;
impl Clock for SystemClock {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

/// One line of the record. Ids, the operation and the outcome; never ticket text, arguments, results or tokens.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub org: Uuid,
    pub agent: i64,
    pub action: String,
    pub target: Option<String>,
    pub detail: Value,
}

#[derive(Debug, thiserror::Error)]
#[error("the audit record couldn't be written")]
pub struct AuditError;

#[async_trait]
pub trait AuditSink: Send + Sync {
    /// A failure to record fails the call: an action that can't be recorded doesn't happen.
    async fn record(&self, rec: AuditRecord) -> Result<(), AuditError>;
}
