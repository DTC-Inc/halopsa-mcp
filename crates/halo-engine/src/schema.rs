//! The describer's output: one versioned description of an organization's Halo configuration. Configuration only: ticket types,
//! workflows, steps, the actions each step offers, each action's form, statuses, teams, agents, budget types. No ticket or client
//! data (a test proves a ticket's text can't get in). Shapes follow what dtcdev Halo returned on 2026-12-18 (see docs/engine.md).
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Bumped when the shape of this file changes, so an old stored schema is re-described, not misread.
pub const SCHEMA_FORMAT: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Named {
    pub id: i64,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BudgetTypeDef {
    pub id: i64,
    pub name: String,
    pub default_rate: f64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketTypeDef {
    pub id: i64,
    pub name: String,
    /// The workflow tickets of this type follow, if any.
    pub workflow_id: Option<i64>,
}

/// What the form says about one field of one action (`/Outcome/{id}.fields[].techaction`, read on dtcdev 2026-12-18):
/// 1 shown and optional, 3 mandatory. Codes 2 and 4 occur (6 of 155 rows sampled) and their meaning is not yet proven; they fail closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Requirement {
    Hidden,
    Optional,
    Required,
    /// A code not yet understood. Treated as required, so a missing value is refused rather than guessed.
    Unproven(i64),
}

impl Requirement {
    pub fn from_code(code: i64) -> Requirement {
        match code {
            0 => Requirement::Hidden,
            1 => Requirement::Optional,
            3 => Requirement::Required,
            other => Requirement::Unproven(other),
        }
    }
    pub fn must_be_supplied(self) -> bool {
        matches!(self, Requirement::Required | Requirement::Unproven(_))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FieldKind {
    Text,
    /// Rich text (Halo `type` 10).
    Html,
    /// A date (Halo `type` 4); sent as `YYYY-MM-DDTHH:MM:SS`.
    Date,
    /// One of a pick list.
    Choice,
    Other,
}

/// Where a form field goes in the body of `POST /Actions`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FieldTarget {
    /// The action's note (`note_html`).
    Note,
    /// Time taken in hours (`timetaken`).
    TimeTaken,
    /// A named key of the action body, from `FieldInfo.actions_field_name` through the engine's allow-list of keys.
    Key(String),
    /// A custom field: `customfields: [{id, value}]`.
    Custom(i64),
    /// A field the engine has no safe way to write. Required ones refuse the whole action by label; none is ever guessed.
    Unsupported,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldOption {
    pub id: String,
    pub label: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormField {
    pub field_id: i64,
    pub label: String,
    pub kind: FieldKind,
    pub requirement: Requirement,
    pub target: FieldTarget,
    /// The valid values of a pick list: the label a caller writes and the id Halo stores (`/FieldInfo/{id}.values`).
    pub options: Vec<FieldOption>,
    /// A billing choice (charge rate, billable flag, accounting, contract): refused for a caller unless policy names it.
    pub billing: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ActionDef {
    pub outcome_id: i64,
    pub name: String,
    /// The status the action sets, when it sets one.
    pub new_status: Option<i64>,
    /// Halo's own default for emailing on this action (raw `sendemail`); the broker never relies on it, it forces the value.
    pub email_default: i64,
    pub hidden: bool,
    pub uses_timer: bool,
    pub min_attachments: i64,
    pub default_appointment_type: Option<i64>,
    /// A real agent the action moves the ticket to by its own defaults (`defaultagent` > 0; seen on dtcdev, where it reassigned a test ticket).
    pub default_agent: Option<i64>,
    /// The action carries a charge rate: refused for a caller.
    pub charge_rate_set: bool,
    pub fields: Vec<FormField>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowAction {
    pub outcome_id: i64,
    pub start_step: i64,
    pub end_step: i64,
    /// Halo restricts this action to some group, or puts a condition on it; the broker can't evaluate it and doesn't offer it.
    pub restricted: bool,
    pub has_conditions: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepDef {
    pub step_id: i64,
    pub name: String,
    pub is_start: bool,
    pub is_end: bool,
    pub actions: Vec<FlowAction>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowDef {
    pub id: i64,
    pub name: String,
    pub steps: Vec<StepDef>,
    /// Actions usable at any step (Private Note, Contact Everyone ...).
    pub always_allow: Vec<i64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OrgSchema {
    pub format: u32,
    pub ticket_types: Vec<TicketTypeDef>,
    pub workflows: Vec<WorkflowDef>,
    pub actions: Vec<ActionDef>,
    pub statuses: Vec<Named>,
    pub teams: Vec<Named>,
    pub agents: Vec<Named>,
    pub budget_types: Vec<BudgetTypeDef>,
    /// Appointment types by id and name, from Halo's lookup 63 (`/Lookup?lookupid=63`; there is no `/AppointmentType` read).
    pub appointment_types: Vec<Named>,
}

impl OrgSchema {
    /// The hash a write is pinned to: SHA-256 of the canonical JSON (every list sorted by the describer, struct fields in order).
    pub fn hash(&self) -> String {
        let bytes = serde_json::to_vec(self).expect("a schema serializes");
        hex::encode(Sha256::digest(bytes))
    }

    pub fn action(&self, outcome_id: i64) -> Option<&ActionDef> {
        self.actions.iter().find(|a| a.outcome_id == outcome_id)
    }
    pub fn workflow(&self, id: i64) -> Option<&WorkflowDef> {
        self.workflows.iter().find(|w| w.id == id)
    }
    pub fn status_name(&self, id: i64) -> Option<&str> {
        self.statuses
            .iter()
            .find(|s| s.id == id)
            .map(|s| s.name.as_str())
    }
}

/// A stored version of an org's schema.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VersionedSchema {
    pub version: i32,
    pub hash: String,
    pub schema: OrgSchema,
}
