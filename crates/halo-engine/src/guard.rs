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

/// Every bypass flag the v2 spec lists on Actions, Appointment and Attachment (read 2026-12-18), named so the fixed list is explicit and
/// a test can walk it. The `_` prefix rule below also catches any a later Halo adds. Not per-org: no policy turns one on.
pub const BYPASS_KEYS: &[&str] = &[
    "_agent01_ok",
    "_agent02_ok",
    "_agent03_ok",
    "_apply_ai_suggestions",
    "_appointment01_ok",
    "_appointment_force",
    "_can_edit_billing_time",
    "_canupdate",
    "_canupdateuservisibility",
    "_changeprivate",
    "_dont_fire_automations",
    "_dontupdate_devops",
    "_dontupdate_jira",
    "_dontupdate_pagerduty",
    "_download_email_result",
    "_faultForce",
    "_forcereassign",
    "_ignore_ai",
    "_ignore_closure_comment_mandatory",
    "_ignore_response_reassign",
    "_ignore_translate",
    "_importtype",
    "_includeticketinresponse",
    "_is_azure_mailbox",
    "_iscountersign",
    "_isimport",
    "_isinboundsales",
    "_isnotify",
    "_isoutboundsales",
    "_isportalagentnote",
    "_isreplyaction",
    "_kbduplicate01_ok",
    "_maintenance01_ok",
    "_maintenancesuggest01_ok",
    "_match_additional_id",
    "_match_integration_id",
    "_match_integration_name",
    "_match_thirdparty_id",
    "_novalidate",
    "_prevent_outgoing",
    "_sendtweet",
    "_slackaction",
    "_ticketclash01_ok",
    "_validate_travel",
    "_warning",
    "_cancomplete",
    "_candelete",
    "_collectionmaster",
    "_dont_trigger_mentions",
    "_dont_update_ticket",
    "_force",
    "_importemail",
    "_iscloning",
    "_recurringmaster",
    "_validateonly",
    "_alreadyuploaded",
    "_enduserportalpdfprint",
    "_is_new_version",
    "_isnewticket",
    "_start_transcription",
    "_transcription_is_new_action",
    "_transcription_started",
    "_ignore_mandatory",
    "dont_do_rules",
    "ignoredatedoneisstartdate",
];

/// Notification keys: a caller can't turn one on. The broker itself sends the appointment's inform flags as false.
const NOTIFY_KEYS: &[&str] = &[
    "inform_agents",
    "inform_user",
    "followup_inform_agents",
    "followup_inform_user",
    "smsto",
    "emailto",
];

fn forbidden_key(k: &str, v: &Value) -> bool {
    let l = k.to_ascii_lowercase();
    if NOTIFY_KEYS.contains(&l.as_str()) {
        return !matches!(v, Value::Bool(false) | Value::Null);
    }
    BYPASS_KEYS.iter().any(|b| b.eq_ignore_ascii_case(k))
        || l.starts_with('_')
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
                if forbidden_key(k, v) {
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
