//! Policy: what an org lets its callers do. The FIXED rules are code (guard.rs and broker.rs: the workflow check, mandatory fields, read-back,
//! the allow-list, the intent row, no retry). Everything here is DATA with a safe default for a new organization; an org's admin sets it.
//! DTC's profile is one instance of this data ([`Policy::dtc_profile`]), not a branch in the code.
use serde::{Deserialize, Serialize};

/// How time taken on an action is decided.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum TimeRule {
    /// The caller supplies it where the form asks (the default for a new org: the broker fills in no time).
    CallerSupplies,
    /// The broker fills it from its own clock: real time since the caller's previous action, 0 to `max_hours`. A caller can't set it.
    ClockFilled { max_hours: f64 },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Caps {
    /// Writes one run may make. Past it the broker refuses.
    pub max_writes_per_run: u32,
}

/// Which tickets a caller may touch. An empty list means no limit on that axis.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Scope {
    pub ticket_type_ids: Vec<i64>,
    pub team_names: Vec<String>,
    pub client_ids: Vec<i64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Policy {
    /// May a caller's action send email? Default off.
    pub allow_send: bool,
    /// May a caller's note be visible to the client? Default off: every write is forced hidden.
    pub allow_client_visible: bool,
    /// Billing fields (charge rate, billable flag, accounting, contract) are refused, and a billing choice on a form comes back as a
    /// question for a person. Default on. Field ids an org lets a caller set are listed in `billing_fields_allowed`.
    pub refuse_billing: bool,
    pub billing_fields_allowed: Vec<i64>,
    /// An action Halo puts a condition on (`conditions[]`) is one the engine can't evaluate. Default off: refused, not guessed.
    pub allow_conditional_actions: bool,
    /// An action with a default appointment type books a calendar entry on the ticket's agent as a side effect (seen on dtcdev,
    /// 2026-12-18: "Schedule Field Visit" made appointment 7 for the agent the ticket was assigned to, with nobody asked). Default off:
    /// such an action is refused, and `book_appointment` is how a caller books one on purpose.
    pub allow_appointment_actions: bool,
    /// Allow an action whose own defaults move the ticket to a named agent when the call doesn't name one.
    pub allow_default_reassign: bool,
    pub time: TimeRule,
    /// A signature line appended to the note, `{seat}` replaced by the caller's seat. None for a new org.
    pub signature: Option<String>,
    pub scope: Scope,
    pub caps: Caps,
}

impl Policy {
    /// What a new organization gets before its admin sets anything: sends off, client-visible off, billing refused, no time filled in,
    /// no signature, no scope limit, a modest cap.
    pub fn safe_default() -> Policy {
        Policy {
            allow_send: false,
            allow_client_visible: false,
            refuse_billing: true,
            billing_fields_allowed: vec![],
            allow_conditional_actions: false,
            allow_appointment_actions: false,
            allow_default_reassign: false,
            time: TimeRule::CallerSupplies,
            signature: None,
            scope: Scope::default(),
            caps: Caps {
                max_writes_per_run: 25,
            },
        }
    }

    /// DTC's profile of the same data: the clock fills time (0 to 8 hours), the `AI assisted (<seat>)` line, everything else as the default.
    pub fn dtc_profile() -> Policy {
        Policy {
            time: TimeRule::ClockFilled { max_hours: 8.0 },
            signature: Some("AI assisted ({seat})".to_string()),
            ..Policy::safe_default()
        }
    }
}
