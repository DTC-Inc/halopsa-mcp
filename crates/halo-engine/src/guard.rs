//! The method and path allow-list. Every request the broker makes goes through [`check`] first, so there is no way round it: no DELETE,
//! no PUT, no configuration writes, no body key that bypasses Halo's own checks or sets money. A fixed rule: not per-org, not data.
use crate::{HaloRequest, Method};
use serde_json::Value;

/// First path segments the broker may read.
const READ_ROOTS: &[&str] = &[
    "Tickets",
    "Actions",
    "Outcome",
    "FieldInfo",
    "Workflow",
    "TicketType",
    "TicketTypeField",
    "Status",
    "Team",
    "Agent",
    "BudgetType",
    "Appointment",
    "Attachment",
    "Lookup",
];

/// The only paths a write may reach, exactly.
const WRITE_PATHS: &[&str] = &["/Actions", "/Appointment", "/Attachment"];

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GuardRefusal {
    #[error("{0:?} is never allowed: the engine does not delete, replace or change configuration")]
    Method(Method),
    #[error("{0} is not a path the engine may read")]
    ReadPath(String),
    #[error("{0} is not a path the engine may write")]
    WritePath(String),
    #[error("the body key `{0}` is never sent (it bypasses Halo's checks or sets money)")]
    BodyKey(String),
    #[error("a write body is an array of flat objects")]
    BodyShape,
    #[error("the path `{0}` is malformed")]
    Malformed(String),
}

fn forbidden_key(k: &str) -> bool {
    let l = k.to_ascii_lowercase();
    l.starts_with('_')
        || l.contains("charge")
        || l.contains("billable")
        || l.contains("invoice")
        || l.contains("contract")
        || l == "dont_do_rules"
        || l == "ignore_mandatory"
}

fn scan(v: &Value) -> Result<(), GuardRefusal> {
    match v {
        Value::Object(m) => {
            for (k, v) in m {
                if forbidden_key(k) {
                    return Err(GuardRefusal::BodyKey(k.clone()));
                }
                scan(v)?;
            }
            Ok(())
        }
        Value::Array(a) => a.iter().try_for_each(scan),
        _ => Ok(()),
    }
}

pub fn check(req: &HaloRequest) -> Result<(), GuardRefusal> {
    let p = req.path.as_str();
    if !p.starts_with('/')
        || p.contains("..")
        || p.contains("//")
        || p.contains('?')
        || p.contains('#')
        || p.contains('%')
    {
        return Err(GuardRefusal::Malformed(p.to_string()));
    }
    match req.method {
        Method::Delete | Method::Put => Err(GuardRefusal::Method(req.method)),
        Method::Get => {
            let root = p.trim_start_matches('/').split('/').next().unwrap_or("");
            if READ_ROOTS.contains(&root) {
                Ok(())
            } else {
                Err(GuardRefusal::ReadPath(p.to_string()))
            }
        }
        Method::Post => {
            if !WRITE_PATHS.contains(&p) {
                return Err(GuardRefusal::WritePath(p.to_string()));
            }
            let Some(Value::Array(items)) = &req.body else {
                return Err(GuardRefusal::BodyShape);
            };
            if items.is_empty() || !items.iter().all(Value::is_object) {
                return Err(GuardRefusal::BodyShape);
            }
            scan(req.body.as_ref().expect("checked"))
        }
    }
}
