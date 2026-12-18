//! QuickJS host for agent code: limits and the host-function bridge. docs/protocol.md, "The sandbox".
//! No network, no filesystem, no credentials. `run` is the seam a WebAssembly isolation layer can later replace.
//!
//! Every run gets its own OS thread, QuickJS runtime and context, so nothing leaks from one run to the next.
//! The thread drives the script's event loop; host calls cross to the async side over channels, and only
//! [`MAX_IN_FLIGHT`] of them are ever awaited at once.
#![allow(clippy::double_must_use)] // async_trait trips this lint on current clippy; the returned future is the only must_use
use async_trait::async_trait;
use serde_json::Value;
use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

mod analyze;
mod engine;

pub use analyze::{analyze, AnalyzeError, MAX_NESTING, MAX_SOURCE_BYTES};

/// The most host calls awaited at the same time. Calls past it wait their turn.
pub const MAX_IN_FLIGHT: usize = 8;

#[derive(Clone, Debug)]
pub struct Limits {
    pub timeout: Duration,
    pub memory_bytes: usize,
    pub max_stack_bytes: usize,
    pub max_host_calls: u32,
    pub max_result_bytes: usize,
    pub max_log_bytes: usize,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            timeout: Duration::from_secs(30),
            memory_bytes: 64 << 20,
            max_stack_bytes: 512 << 10,
            max_host_calls: 200,
            max_result_bytes: 1 << 20,
            max_log_bytes: 64 << 10,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostErrorKind {
    NotPermitted,
    NeedsSignIn,
    NotConnected,
    VendorError,
    RateLimited,
    Invalid,
}

impl HostErrorKind {
    /// The wire name, also the `kind` property of the Error a script sees.
    pub fn as_str(self) -> &'static str {
        match self {
            HostErrorKind::NotPermitted => "not_permitted",
            HostErrorKind::NeedsSignIn => "needs_sign_in",
            HostErrorKind::NotConnected => "not_connected",
            HostErrorKind::VendorError => "vendor_error",
            HostErrorKind::RateLimited => "rate_limited",
            HostErrorKind::Invalid => "invalid",
        }
    }
}

#[derive(Clone, Debug)]
pub struct HostError {
    pub kind: HostErrorKind,
    pub message: String,
}

/// The only way out of the sandbox. The implementation (the connector runtime) re-checks every call.
#[async_trait]
pub trait Host: Send + Sync {
    async fn call(&self, api: &str, operation: &str, args: Value) -> Result<Value, HostError>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SandboxError {
    Timeout,
    Memory,
    TooManyCalls,
    ResultTooLarge,
    Script(String),
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SandboxError::Timeout => write!(f, "the script ran out of time"),
            SandboxError::Memory => write!(f, "the script ran out of memory"),
            SandboxError::TooManyCalls => write!(f, "the script made too many calls"),
            SandboxError::ResultTooLarge => write!(f, "the result is too large"),
            SandboxError::Script(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for SandboxError {}

/// `host_calls` counts the calls the script made, including any the allow-list of [`run_restricted`] refused.
#[derive(Debug)]
pub struct Outcome {
    pub result: Result<Value, SandboxError>,
    pub logs: Vec<String>,
    pub host_calls: u32,
}

/// Runs `code` (the body of an async function, in strict mode) with `args` and `dtc.<api>.<operation>(args)` for each api named.
pub async fn run(
    code: &str,
    args: Value,
    apis: &[String],
    limits: Limits,
    host: Arc<dyn Host>,
) -> Outcome {
    engine::run(code, args, apis, None, limits, host).await
}

/// Like [`run`], but the bridge itself refuses any `(api, operation)` not in `allowed` with a `not_permitted`
/// error, before the call reaches the host. Defense in depth for saved programs, whose `uses` list an admin approved.
pub async fn run_restricted(
    code: &str,
    args: Value,
    apis: &[String],
    allowed: &BTreeSet<(String, String)>,
    limits: Limits,
    host: Arc<dyn Host>,
) -> Outcome {
    engine::run(
        code,
        args,
        apis,
        Some(Arc::new(allowed.clone())),
        limits,
        host,
    )
    .await
}
