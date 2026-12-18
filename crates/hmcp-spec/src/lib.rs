//! OpenAPI/Swagger import: normalize, $ref resolution, operation index, TypeScript declarations, securitySchemes.
//! The public API is docs/protocol.md, "Specs and the SDK". Pure: no database, no platform dependency.
use serde::{Deserialize, Serialize};
use serde_json::Value;

mod auth;
mod decl;
mod fetch;
mod parse;
mod search;

pub use decl::{body_placement, declarations, BodyPlacement};
pub use fetch::{fetch, fetch_with_policy, FetchPolicy};
pub use parse::{parse, parse_with_limits, ParseLimits, MAX_DEPTH};
pub use search::search_operations;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ParsedSpec {
    pub title: String,
    pub version: String,
    pub servers: Vec<String>,
    pub operations: Vec<Operation>,
    /// The schemes the spec's `security` requirements use (every declared scheme when the spec states no requirement).
    pub security: Vec<SecurityScheme>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Operation {
    /// Unique within the spec and a valid identifier (`operationId` cleaned up, or derived from method and path).
    pub operation_id: String,
    /// Upper case: GET, POST, ...
    pub method: String,
    pub path: String,
    pub summary: String,
    pub description: String,
    pub tags: Vec<String>,
    /// The HTTP method decides (GET, HEAD, OPTIONS); a spec cannot mark a POST as a read.
    pub read_only: bool,
    /// Path, query and header parameters, path-item parameters merged in. Sorted: path, query, header, then by name.
    pub params: Vec<Param>,
    /// JSON schema of the request body, $ref resolved, cycles cut.
    pub body: Option<Value>,
    /// Whether the spec marks the request body required.
    pub body_required: bool,
    /// JSON schema of the success response (the lowest 2xx that has a JSON body).
    pub response: Option<Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Param {
    pub name: String,
    pub location: ParamIn,
    pub required: bool,
    /// JSON schema; a parameter's description rides in it.
    pub schema: Value,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ParamIn {
    Path,
    Query,
    Header,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum SecurityScheme {
    Oauth2AuthCode {
        authorize_url: String,
        token_url: String,
        scopes: Vec<String>,
    },
    Oauth2ClientCredentials {
        token_url: String,
        scopes: Vec<String>,
    },
    ApiKey {
        location: ParamIn,
        name: String,
    },
    Bearer,
    Basic,
    /// Anything else the spec declares (oauth2 implicit or password flow, an API key in a cookie, OpenID Connect,
    /// mutual TLS, digest). Never per person here: it needs an admin's decision.
    Other {
        kind: String,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum AuthDetection {
    /// Per-person: the connector becomes per_person_oauth and an admin enters the OAuth client.
    Oauth2AuthCode {
        authorize_url: String,
        token_url: String,
        scopes: Vec<String>,
        summary: String,
    },
    /// A shared key or token: the connector is a service-credential exception an admin must approve.
    ServiceCredential {
        summary: String,
    },
    None {
        summary: String,
    },
}

/// Decides how a spec's authentication maps to a connector (per person, service credential, or none).
pub fn detect_auth(p: &ParsedSpec) -> AuthDetection {
    auth::detect(p)
}
