//! The broker: the one typed write path both tool sets call. `advance` reads the ticket's current step itself and refuses what the step
//! doesn't offer; refuses a missing mandatory field by its label with the valid options; writes the intent row first; writes once (no
//! retry: a timeout is "unknown", followed by a read-back); reads the ticket back and returns the new step, status, agent and team.
//! Every request goes through [`crate::guard::check`] (no DELETE, no configuration writes, no bypass keys). A write built against an
//! older schema version is refused. The fixed rules are in this file and guard.rs; the org's rules are [`Policy`] data.
//!
//! The list the read-only tool calls "available actions" is NEVER used here: it fails open (it lists every action when a ticket has no
//! workflow step or an action has no start step). The broker reads the ticket's step and the schema's workflow itself and refuses when
//! the step is unknown.
use crate::guard;
use crate::policy::{Policy, TimeRule};
use crate::schema::*;
use crate::{
    AuditRecord, AuditSink, Caller, Clock, HaloRequest, HaloResponse, Method, Transport,
    TransportError,
};
use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

/// One run's write budget; a run is a code run or a plain tool call. Cheap to share.
#[derive(Default)]
pub struct Run {
    writes: AtomicU32,
}
impl Run {
    pub fn new() -> Run {
        Run::default()
    }
    pub fn writes(&self) -> u32 {
        self.writes.load(Ordering::SeqCst)
    }
}

/// Why the broker said no. Each is a fixed rule or a policy default, named so the caller can fix the call. None carries ticket text.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum Refusal {
    #[error("this call was built against schema {built}, the current one is {current}: describe again and rebuild the call")]
    StaleSchema { built: String, current: String },
    #[error("the ticket's workflow step is unknown, so no action can be checked against it: {0}")]
    StepUnknown(String),
    #[error("ticket {ticket} is outside this caller's scope: {why}")]
    OutOfScope { ticket: i64, why: String },
    #[error("\"{action}\" is not offered at step \"{step}\"; offered: {offered:?}")]
    NotOffered {
        action: String,
        step: String,
        offered: Vec<String>,
    },
    #[error("\"{0}\" matches more than one action at this step; use the exact name")]
    Ambiguous(String),
    #[error("\"{action}\" is conditional in Halo, and the engine can't evaluate the condition; an org admin may allow it in policy")]
    Conditional { action: String },
    #[error("\"{field}\" is mandatory for \"{action}\"{}", options_hint(.options))]
    MissingField {
        action: String,
        field: String,
        options: Vec<String>,
    },
    #[error("\"{field}\" is not a field of \"{action}\"; its fields are {valid:?}")]
    UnknownField {
        action: String,
        field: String,
        valid: Vec<String>,
    },
    #[error("\"{value}\" is not a valid value for \"{field}\"; valid: {options:?}")]
    BadOption {
        field: String,
        value: String,
        options: Vec<String>,
    },
    #[error("\"{field}\": {why}")]
    BadValue { field: String, why: String },
    #[error("\"{field}\" is a billing choice and is a person's to make, not a caller's{}", options_hint(.options))]
    BillingForAPerson { field: String, options: Vec<String> },
    #[error("\"{field}\" can't be set by the engine yet (no safe way to write it); the action \"{action}\" can't be taken here")]
    FieldUnsupported { action: String, field: String },
    #[error("time taken is filled by the broker's own clock for this org; a caller can't set it")]
    TimeIsFilled,
    #[error("time taken must be 0 to {max} hours, not {got}")]
    TimeOutOfRange { got: f64, max: f64 },
    #[error("sending email is off for this org")]
    SendOff,
    #[error("a note visible to the client is off for this org; every write is hidden")]
    ClientVisibleOff,
    #[error("this org signs every note with a seat name and none was given")]
    SeatRequired,
    #[error("\"{action}\" books a calendar entry on the ticket's agent as a side effect; book it on purpose with the appointment call, or an org admin may allow it in policy")]
    SchedulesAPerson { action: String },
    #[error("\"{action}\" moves the ticket to agent {agent} by its own defaults; say who the ticket goes to with the Re-assign field, or an org admin may allow it in policy")]
    ReassignsTicket { action: String, agent: i64 },
    #[error("\"{action}\" needs {need} attachment(s); attach them with the file path, which isn't proven yet")]
    NeedsAttachment { action: String, need: i64 },
    #[error("the run's write cap ({cap}) is reached")]
    CapReached { cap: u32 },
    #[error("the credential broker refused {rule} ({key}); never retried")]
    VaultDenied { rule: String, key: String },
    #[error("the engine's own request was refused: {0}")]
    Guard(#[from] guard::GuardRefusal),
    #[error("{0}")]
    Invalid(String),
}

fn options_hint(options: &[String]) -> String {
    if options.is_empty() {
        String::new()
    } else {
        format!("; valid: {options:?}")
    }
}

#[derive(Debug, thiserror::Error)]
pub enum BrokerError {
    #[error(transparent)]
    Refused(#[from] Refusal),
    /// Halo said no. `reason` is Halo's own text (configuration wording such as "Release Date is mandatory"), trimmed.
    #[error("Halo refused the write ({status}): {reason}")]
    Halo { status: u16, reason: String },
    #[error("sign in again: {0}")]
    NeedsSignIn(String),
    #[error("nothing was written: the audit record couldn't be written")]
    AuditFailed,
    #[error("Halo can't be reached: {0}")]
    Unavailable(String),
    #[error("a read failed: {0}")]
    Read(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct AdvanceRequest {
    pub ticket_id: i64,
    /// The action's name as the org calls it.
    pub action: String,
    /// Form values by field label.
    pub fields: BTreeMap<String, Value>,
    /// The schema version the call was built against.
    pub schema_hash: String,
    pub client_visible: bool,
    pub send_email: bool,
    /// The caller's seat (`AI assisted (<seat>)`), from the calling account.
    pub seat: Option<String>,
    /// When this caller last acted (the server's record), for the clock-filled time rule.
    pub previous_action_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TicketState {
    pub step: Option<String>,
    pub step_id: Option<i64>,
    pub status: Option<String>,
    pub status_id: Option<i64>,
    pub agent: Option<i64>,
    pub team: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AdvanceResult {
    pub ticket_id: i64,
    pub action: String,
    pub outcome_id: i64,
    pub schema_hash: String,
    pub state: TicketState,
    /// True when the write got no answer: Halo may or may not have it. The state above is what a read-back says.
    pub unknown: bool,
    /// For an unknown write: whether the read-back shows the step the action should have ended at.
    pub landed: Option<bool>,
    pub time_hours: Option<f64>,
    /// The appointment a scheduling action made (`action_appointment_id` in Halo's answer), when the org allows such actions.
    pub appointment_id: Option<i64>,
    pub result_recorded: bool,
}

pub struct Broker {
    pub transport: Arc<dyn Transport>,
    pub clock: Arc<dyn Clock>,
    pub audit: Arc<dyn AuditSink>,
}

fn i(v: &Value, k: &str) -> Option<i64> {
    v.get(k).and_then(Value::as_i64)
}
fn s(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(Value::as_str).map(str::to_string)
}

fn halo_reason(body: &Value) -> String {
    let t = body
        .get("message")
        .or_else(|| body.get("error"))
        .or_else(|| body.get("Message"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| "no reason given".to_string());
    t.chars().take(300).collect()
}

impl Broker {
    pub fn new(
        transport: Arc<dyn Transport>,
        clock: Arc<dyn Clock>,
        audit: Arc<dyn AuditSink>,
    ) -> Broker {
        Broker {
            transport,
            clock,
            audit,
        }
    }

    /// Every broker request passes the allow-list; a transport's own refusals surface as named errors.
    async fn send(&self, who: &Caller, req: HaloRequest) -> Result<HaloResponse, TransportError> {
        guard::check(&req).map_err(|g| TransportError::Refused(g.to_string()))?;
        self.transport.send(who, req).await
    }

    async fn read(&self, who: &Caller, path: &str) -> Result<Value, BrokerError> {
        match self.send(who, HaloRequest::get(path)).await {
            Ok(r) if r.status == 200 => Ok(r.body),
            Ok(r) => Err(BrokerError::Read(format!("{path} answered {}", r.status))),
            Err(TransportError::NeedsSignIn(m)) => Err(BrokerError::NeedsSignIn(m)),
            Err(e) => Err(BrokerError::Read(e.to_string())),
        }
    }

    fn state_of(schema: &OrgSchema, t: &Value) -> TicketState {
        let step_id = i(t, "workflow_step").filter(|v| *v > 0);
        let step = step_id.and_then(|sid| {
            let wf = schema.workflow(i(t, "workflow_id")?)?;
            wf.steps
                .iter()
                .find(|st| st.step_id == sid)
                .map(|st| st.name.clone())
        });
        let status_id = i(t, "status_id");
        TicketState {
            step,
            step_id,
            status: status_id
                .and_then(|id| schema.status_name(id))
                .map(str::to_string),
            status_id,
            agent: i(t, "agent_id"),
            team: s(t, "team"),
        }
    }

    fn check_scope(policy: &Policy, ticket: i64, t: &Value) -> Result<(), Refusal> {
        let sc = &policy.scope;
        let out = |why: &str| Refusal::OutOfScope {
            ticket,
            why: why.to_string(),
        };
        if !sc.ticket_type_ids.is_empty()
            && !i(t, "tickettype_id").is_some_and(|x| sc.ticket_type_ids.contains(&x))
        {
            return Err(out("ticket type"));
        }
        if !sc.client_ids.is_empty()
            && !i(t, "client_id").is_some_and(|x| sc.client_ids.contains(&x))
        {
            return Err(out("client"));
        }
        if !sc.team_names.is_empty() && !s(t, "team").is_some_and(|x| sc.team_names.contains(&x)) {
            return Err(out("team"));
        }
        Ok(())
    }

    fn check_pin(schema: &OrgSchema, built: &str) -> Result<(), Refusal> {
        let current = schema.hash();
        if built != current {
            return Err(Refusal::StaleSchema {
                built: built.to_string(),
                current,
            });
        }
        Ok(())
    }

    fn take_cap(policy: &Policy, run: &Run) -> Result<(), Refusal> {
        let cap = policy.caps.max_writes_per_run;
        // reserve first so two writes racing can't both pass a cap of one
        if run.writes.fetch_add(1, Ordering::SeqCst) >= cap {
            run.writes.fetch_sub(1, Ordering::SeqCst);
            return Err(Refusal::CapReached { cap });
        }
        Ok(())
    }

    async fn intent(
        &self,
        who: &Caller,
        action: &str,
        target: String,
        detail: Value,
    ) -> Result<(), BrokerError> {
        self.audit
            .record(AuditRecord {
                org: who.org,
                agent: who.agent,
                action: action.to_string(),
                target: Some(target),
                detail,
            })
            .await
            .map_err(|_| BrokerError::AuditFailed)
    }

    /// The one write path for an action on a ticket.
    pub async fn advance(
        &self,
        who: &Caller,
        schema: &OrgSchema,
        policy: &Policy,
        run: &Run,
        req: AdvanceRequest,
    ) -> Result<AdvanceResult, BrokerError> {
        Self::check_pin(schema, &req.schema_hash)?;

        // 1. The ticket's own step, read by the broker (never a tool's "available actions").
        let ticket = self
            .read(who, &format!("/Tickets/{}", req.ticket_id))
            .await?;
        Self::check_scope(policy, req.ticket_id, &ticket)?;
        let wf_id = i(&ticket, "workflow_id").filter(|v| *v > 0);
        let step_id = i(&ticket, "workflow_step").filter(|v| *v > 0);
        let (Some(wf_id), Some(step_id)) = (wf_id, step_id) else {
            return Err(
                Refusal::StepUnknown("the ticket has no workflow or no step".into()).into(),
            );
        };
        let Some(wf) = schema.workflow(wf_id) else {
            return Err(Refusal::StepUnknown(format!(
                "workflow {wf_id} is not in this schema version"
            ))
            .into());
        };
        let Some(step) = wf.steps.iter().find(|st| st.step_id == step_id) else {
            return Err(Refusal::StepUnknown(format!(
                "step {step_id} is not in workflow \"{}\"",
                wf.name
            ))
            .into());
        };

        // 2. The action must be offered at this step: the step's own actions (not restricted) and the workflow's always-allowed ones.
        let mut offered: Vec<(&ActionDef, Option<&FlowAction>)> = vec![];
        for fa in step
            .actions
            .iter()
            .filter(|a| a.start_step == step_id && !a.restricted)
        {
            if let Some(a) = schema.action(fa.outcome_id) {
                offered.push((a, Some(fa)));
            }
        }
        for oid in &wf.always_allow {
            if let Some(a) = schema.action(*oid) {
                offered.push((a, None));
            }
        }
        let want = req.action.trim().to_ascii_lowercase();
        let mut hits: Vec<_> = offered
            .iter()
            .filter(|(a, _)| a.name.to_ascii_lowercase() == want)
            .collect();
        hits.dedup_by_key(|(a, _)| a.outcome_id);
        let (action, flow) = match hits.len() {
            0 => {
                let mut names: Vec<String> = offered.iter().map(|(a, _)| a.name.clone()).collect();
                names.sort();
                names.dedup();
                return Err(Refusal::NotOffered {
                    action: req.action.clone(),
                    step: step.name.clone(),
                    offered: names,
                }
                .into());
            }
            1 => *hits[0],
            _ => return Err(Refusal::Ambiguous(req.action.clone()).into()),
        };
        if flow.is_some_and(|f| f.has_conditions) && !policy.allow_conditional_actions {
            return Err(Refusal::Conditional {
                action: action.name.clone(),
            }
            .into());
        }
        if action.charge_rate_set && policy.refuse_billing {
            return Err(Refusal::BillingForAPerson {
                field: format!("{} (charge rate)", action.name),
                options: vec![],
            }
            .into());
        }
        if action.default_appointment_type.is_some() && !policy.allow_appointment_actions {
            return Err(Refusal::SchedulesAPerson {
                action: action.name.clone(),
            }
            .into());
        }
        if action.min_attachments > 0 {
            return Err(Refusal::NeedsAttachment {
                action: action.name.clone(),
                need: action.min_attachments,
            }
            .into());
        }

        // 3. Flags a caller asks for versus what the org allows.
        if req.send_email && !policy.allow_send {
            return Err(Refusal::SendOff.into());
        }
        if req.client_visible && !policy.allow_client_visible {
            return Err(Refusal::ClientVisibleOff.into());
        }

        // 4. The form: only fields the action has, every mandatory one present, values checked, billing a person's.
        let by_label: BTreeMap<String, &FormField> = action
            .fields
            .iter()
            .filter(|f| f.requirement != Requirement::Hidden)
            .map(|f| (f.label.to_ascii_lowercase(), f))
            .collect();
        let valid_labels: Vec<String> = action.fields.iter().map(|f| f.label.clone()).collect();
        let mut supplied: BTreeMap<i64, Value> = BTreeMap::new();
        for (label, value) in &req.fields {
            let Some(f) = by_label.get(&label.to_ascii_lowercase()) else {
                return Err(Refusal::UnknownField {
                    action: action.name.clone(),
                    field: label.clone(),
                    valid: valid_labels,
                }
                .into());
            };
            supplied.insert(f.field_id, value.clone());
        }
        let billing_open = |f: &FormField| {
            f.billing
                && policy.refuse_billing
                && !policy.billing_fields_allowed.contains(&f.field_id)
        };
        for f in &action.fields {
            if f.requirement == Requirement::Hidden {
                continue;
            }
            let has = supplied.contains_key(&f.field_id);
            if billing_open(f) && (has || f.requirement.must_be_supplied()) {
                return Err(Refusal::BillingForAPerson {
                    field: f.label.clone(),
                    options: f.options.iter().map(|o| o.label.clone()).collect(),
                }
                .into());
            }
            let time_is_filled = f.target == FieldTarget::TimeTaken
                && matches!(policy.time, TimeRule::ClockFilled { .. });
            if time_is_filled {
                if has {
                    return Err(Refusal::TimeIsFilled.into());
                }
                continue;
            }
            if !has && f.requirement.must_be_supplied() {
                return Err(Refusal::MissingField {
                    action: action.name.clone(),
                    field: f.label.clone(),
                    options: f.options.iter().map(|o| o.label.clone()).collect(),
                }
                .into());
            }
            if has && f.target == FieldTarget::Unsupported {
                return Err(Refusal::FieldUnsupported {
                    action: action.name.clone(),
                    field: f.label.clone(),
                }
                .into());
            }
        }

        // An action's own defaults can move the ticket to another agent; refuse unless the call names the agent.
        if let Some(agent) = action.default_agent {
            let names_agent = action.fields.iter().any(|f| {
                f.target == FieldTarget::Key("new_agent".into())
                    && supplied.contains_key(&f.field_id)
            });
            if !names_agent && !policy.allow_default_reassign {
                return Err(Refusal::ReassignsTicket {
                    action: action.name.clone(),
                    agent,
                }
                .into());
            }
        }

        // 5. Build the body.
        let mut body = Map::new();
        body.insert("ticket_id".into(), json!(req.ticket_id));
        body.insert("outcome_id".into(), json!(action.outcome_id));
        let mut custom: Vec<Value> = vec![];
        let mut note: Option<String> = None;
        let mut time_hours: Option<f64> = None;
        for f in &action.fields {
            let Some(raw) = supplied.get(&f.field_id) else {
                continue;
            };
            let val = coerce(f, raw)?;
            match &f.target {
                FieldTarget::Note => note = Some(val.as_str().unwrap_or_default().to_string()),
                FieldTarget::TimeTaken => {
                    let h = val.as_f64().ok_or_else(|| Refusal::BadValue {
                        field: f.label.clone(),
                        why: "hours as a number".into(),
                    })?;
                    if !(0.0..=8.0).contains(&h) {
                        return Err(Refusal::TimeOutOfRange { got: h, max: 8.0 }.into());
                    }
                    time_hours = Some(h);
                }
                FieldTarget::Key(k) => {
                    body.insert(k.clone(), val);
                }
                FieldTarget::Custom(id) => custom.push(json!({"id": id, "value": val})),
                FieldTarget::Unsupported => unreachable!("refused above"),
            }
        }
        if let TimeRule::ClockFilled { max_hours } = policy.time {
            let h = match req.previous_action_at {
                Some(prev) => {
                    ((self.clock.now() - prev).num_seconds().max(0) as f64 / 3600.0).min(max_hours)
                }
                None => 0.0,
            };
            time_hours = Some((h * 100.0).round() / 100.0);
        }
        if let Some(h) = time_hours {
            body.insert("timetaken".into(), json!(h));
        }
        if let Some(sig) = &policy.signature {
            let seat = req
                .seat
                .as_deref()
                .filter(|x| !x.trim().is_empty())
                .ok_or(Refusal::SeatRequired)?;
            let line = sig.replace("{seat}", &escape_html(seat));
            note = Some(match note {
                Some(n) if !n.is_empty() => format!("{n}<p>{line}</p>"),
                _ => format!("<p>{line}</p>"),
            });
        }
        if let Some(n) = note {
            body.insert("note_html".into(), json!(n));
        }
        if !custom.is_empty() {
            body.insert("customfields".into(), Value::Array(custom));
        }
        if !self.transport.suppressors_forced() {
            // The person transport sets the suppressors from org policy; the Gateway's vault forces them and refuses them if sent.
            body.insert(
                "hiddenfromuser".into(),
                json!(!(policy.allow_client_visible && req.client_visible)),
            );
            body.insert(
                "sendemail".into(),
                json!(policy.allow_send && req.send_email),
            );
        }
        let write = HaloRequest {
            method: Method::Post,
            path: "/Actions".into(),
            query: vec![],
            body: Some(Value::Array(vec![Value::Object(body)])),
        };
        guard::check(&write).map_err(Refusal::from)?;

        // 6. Cap, intent row, one write.
        Self::take_cap(policy, run)?;
        let labels: Vec<&String> = req.fields.keys().collect();
        self.intent(
            who,
            "halo.advance.intent",
            format!("ticket:{}", req.ticket_id),
            json!({"outcome_id": action.outcome_id, "action": action.name, "from_step": step_id, "schema_hash": req.schema_hash,
                   "field_labels": labels, "time_hours": time_hours,
                   "hidden": !(policy.allow_client_visible && req.client_visible), "send": policy.allow_send && req.send_email}),
        )
        .await?;
        let sent = self.send(who, write).await;
        let mut appointment_id = None;
        let (unknown, halo_error) = match sent {
            Ok(r) if (200..300).contains(&r.status) => {
                appointment_id = r
                    .body
                    .get(0)
                    .and_then(|a| i(a, "action_appointment_id"))
                    .or_else(|| i(&r.body, "action_appointment_id"))
                    .filter(|n| *n > 0);
                (false, None)
            }
            Ok(r) => (false, Some((r.status, halo_reason(&r.body)))),
            Err(TransportError::NeedsSignIn(m)) => return Err(BrokerError::NeedsSignIn(m)),
            Err(TransportError::Denied { rule, key }) => {
                return Err(Refusal::VaultDenied { rule, key }.into())
            }
            Err(TransportError::Refused(m)) => return Err(Refusal::Invalid(m).into()),
            Err(TransportError::Unavailable(_)) | Err(TransportError::NoAnswer(_)) => (true, None),
        };
        if let Some((status, reason)) = halo_error {
            let _ = self
                .intent(
                    who,
                    "halo.advance.result",
                    format!("ticket:{}", req.ticket_id),
                    json!({"outcome_id": action.outcome_id, "status": status}),
                )
                .await;
            return Err(BrokerError::Halo { status, reason });
        }

        // 7. Read back. Never a retry of the write.
        let back = self
            .read(who, &format!("/Tickets/{}", req.ticket_id))
            .await?;
        let state = Self::state_of(schema, &back);
        let landed = unknown.then(|| {
            flow.is_some_and(|f| f.end_step != f.start_step)
                && state.step_id == flow.map(|f| f.end_step)
                && state.step_id != Some(step_id)
        });
        let recorded = self
            .intent(
                who,
                "halo.advance.result",
                format!("ticket:{}", req.ticket_id),
                json!({"outcome_id": action.outcome_id, "unknown": unknown, "landed": landed, "to_step": state.step_id, "status": state.status_id}),
            )
            .await
            .is_ok();
        Ok(AdvanceResult {
            ticket_id: req.ticket_id,
            action: action.name.clone(),
            outcome_id: action.outcome_id,
            schema_hash: req.schema_hash,
            state,
            unknown,
            landed,
            time_hours,
            appointment_id,
            result_recorded: recorded,
        })
    }
}

fn escape_html(t: &str) -> String {
    t.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Checks a value against its field and turns a pick-list label into the id Halo stores.
fn coerce(f: &FormField, v: &Value) -> Result<Value, Refusal> {
    let bad = |why: &str| Refusal::BadValue {
        field: f.label.clone(),
        why: why.to_string(),
    };
    match f.kind {
        FieldKind::Choice if !f.options.is_empty() => {
            let t = v.as_str().ok_or_else(|| bad("a text value"))?;
            let hit = f.options.iter().find(|o| o.label.eq_ignore_ascii_case(t));
            match hit {
                Some(o) => Ok(o
                    .id
                    .parse::<i64>()
                    .map_or_else(|_| json!(o.id), |n| json!(n))),
                None => Err(Refusal::BadOption {
                    field: f.label.clone(),
                    value: t.to_string(),
                    options: f.options.iter().map(|o| o.label.clone()).collect(),
                }),
            }
        }
        FieldKind::Date => {
            let t = v.as_str().ok_or_else(|| bad("a date as text"))?;
            let dt = NaiveDateTime::parse_from_str(t, "%Y-%m-%dT%H:%M:%S")
                .ok()
                .or_else(|| {
                    NaiveDate::parse_from_str(t, "%Y-%m-%d")
                        .ok()
                        .and_then(|d| d.and_hms_opt(0, 0, 0))
                })
                .ok_or_else(|| bad("a date as YYYY-MM-DD or YYYY-MM-DDTHH:MM:SS"))?;
            Ok(json!(dt.format("%Y-%m-%dT%H:%M:%S").to_string()))
        }
        FieldKind::Html | FieldKind::Text | FieldKind::Other | FieldKind::Choice => match v {
            Value::String(t) if t.trim().is_empty() => Err(bad("can't be empty")),
            Value::String(_) | Value::Number(_) | Value::Bool(_) => Ok(v.clone()),
            _ => Err(bad("a text, number or true/false value")),
        },
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------
// Appointment and file: the two other typed writes. Neither is proven against real Halo yet (docs/engine.md, "Unverified"); both take the
// same path as `advance`: pin, scope, guard, cap, intent row, one write, no retry, read-back.
// ---------------------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct AppointmentRequest {
    pub ticket_id: i64,
    pub schema_hash: String,
    /// The appointment type as the org names it.
    pub appointment_type: String,
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    /// The agent the visit is for; the caller by default.
    pub agent: Option<i64>,
    pub subject: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AppointmentResult {
    pub ticket_id: i64,
    pub appointment_id: Option<i64>,
    pub unknown: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AttachRequest {
    pub ticket_id: i64,
    /// The action (note) the file goes on.
    pub action_id: i64,
    pub schema_hash: String,
    pub filename: String,
    pub data_base64: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AttachResult {
    pub ticket_id: i64,
    pub action_id: i64,
    pub attachment_id: Option<i64>,
    pub unknown: bool,
}

const MAX_ATTACHMENT_BYTES: usize = 10 * 1024 * 1024;

impl Broker {
    async fn one_write(
        &self,
        who: &Caller,
        write: HaloRequest,
    ) -> Result<(bool, Value), BrokerError> {
        match self.send(who, write).await {
            Ok(r) if (200..300).contains(&r.status) => Ok((false, r.body)),
            Ok(r) => Err(BrokerError::Halo {
                status: r.status,
                reason: halo_reason(&r.body),
            }),
            Err(TransportError::NeedsSignIn(m)) => Err(BrokerError::NeedsSignIn(m)),
            Err(TransportError::Denied { rule, key }) => {
                Err(Refusal::VaultDenied { rule, key }.into())
            }
            Err(TransportError::Refused(m)) => Err(Refusal::Invalid(m).into()),
            Err(TransportError::Unavailable(_)) | Err(TransportError::NoAnswer(_)) => {
                Ok((true, Value::Null))
            }
        }
    }

    /// Books an appointment on a ticket.
    pub async fn book_appointment(
        &self,
        who: &Caller,
        schema: &OrgSchema,
        policy: &Policy,
        run: &Run,
        req: AppointmentRequest,
    ) -> Result<AppointmentResult, BrokerError> {
        Self::check_pin(schema, &req.schema_hash)?;
        let ticket = self
            .read(who, &format!("/Tickets/{}", req.ticket_id))
            .await?;
        Self::check_scope(policy, req.ticket_id, &ticket)?;
        let kinds: Vec<String> = schema
            .appointment_types
            .iter()
            .map(|t| t.name.clone())
            .collect();
        let Some(kind) = schema
            .appointment_types
            .iter()
            .find(|t| t.name.eq_ignore_ascii_case(req.appointment_type.trim()))
        else {
            return Err(Refusal::Invalid(if kinds.is_empty() {
                "this org's appointment types are not described yet, so none can be booked"
                    .to_string()
            } else {
                format!(
                    "\"{}\" is not an appointment type; valid: {kinds:?}",
                    req.appointment_type
                )
            })
            .into());
        };
        if req.end <= req.start || (req.end - req.start).num_hours() > 12 {
            return Err(Refusal::Invalid(
                "an appointment ends after it starts and lasts at most 12 hours".into(),
            )
            .into());
        }
        let agent = req.agent.unwrap_or(who.agent);
        if !schema.agents.iter().any(|a| a.id == agent) && agent != who.agent {
            return Err(
                Refusal::Invalid(format!("agent {agent} is not an agent of this org")).into(),
            );
        }
        let fmt = |d: DateTime<Utc>| d.format("%Y-%m-%dT%H:%M:%S").to_string();
        let mut body = Map::new();
        body.insert("ticket_id".into(), json!(req.ticket_id));
        body.insert("appointment_type_id".into(), json!(kind.id));
        body.insert("start_date".into(), json!(fmt(req.start)));
        body.insert("end_date".into(), json!(fmt(req.end)));
        body.insert("agent_id".into(), json!(agent));
        // Nobody is told by Halo about a booking a seat makes; an org's admin turns notifying on in policy when that exists.
        body.insert("inform_agents".into(), json!(false));
        body.insert("inform_user".into(), json!(false));
        if let Some(sub) = &req.subject {
            body.insert("subject".into(), json!(sub));
        }
        let write = HaloRequest {
            method: Method::Post,
            path: "/Appointment".into(),
            query: vec![],
            body: Some(Value::Array(vec![Value::Object(body)])),
        };
        guard::check(&write).map_err(Refusal::from)?;
        Self::take_cap(policy, run)?;
        self.intent(
            who,
            "halo.appointment.intent",
            format!("ticket:{}", req.ticket_id),
            json!({"type_id": kind.id, "agent": agent, "schema_hash": req.schema_hash}),
        )
        .await?;
        let (unknown, resp) = self.one_write(who, write).await?;
        let appointment_id = resp
            .get(0)
            .and_then(|a| i(a, "id"))
            .or_else(|| i(&resp, "id"));
        let _ = self
            .intent(
                who,
                "halo.appointment.result",
                format!("ticket:{}", req.ticket_id),
                json!({"unknown": unknown, "appointment_id": appointment_id}),
            )
            .await;
        Ok(AppointmentResult {
            ticket_id: req.ticket_id,
            appointment_id,
            unknown,
        })
    }

    /// Puts a file on a specific action (note) of a ticket.
    pub async fn attach_file(
        &self,
        who: &Caller,
        schema: &OrgSchema,
        policy: &Policy,
        run: &Run,
        req: AttachRequest,
    ) -> Result<AttachResult, BrokerError> {
        Self::check_pin(schema, &req.schema_hash)?;
        let name = req.filename.trim();
        if name.is_empty()
            || name.chars().count() > 120
            || name.contains(['/', '\\'])
            || name.contains("..")
            || name.chars().any(char::is_control)
        {
            return Err(Refusal::Invalid(
                "the file name is empty, too long, or has a path or control characters in it"
                    .into(),
            )
            .into());
        }
        let b64 = req.data_base64.as_str();
        if b64.is_empty()
            || !b64
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'='))
        {
            return Err(
                Refusal::Invalid("the file must be base64 with no line breaks".into()).into(),
            );
        }
        if b64.len() / 4 * 3 > MAX_ATTACHMENT_BYTES {
            return Err(Refusal::Invalid("the file is over 10 MB".into()).into());
        }
        let ticket = self
            .read(who, &format!("/Tickets/{}", req.ticket_id))
            .await?;
        Self::check_scope(policy, req.ticket_id, &ticket)?;
        // the action must be on this ticket: a file can't be hung on another ticket's note
        let action = self
            .read(who, &format!("/Actions/{}", req.action_id))
            .await?;
        if i(&action, "ticket_id") != Some(req.ticket_id) {
            return Err(Refusal::Invalid(format!(
                "action {} is not on ticket {}",
                req.action_id, req.ticket_id
            ))
            .into());
        }
        let body = json!({"ticket_id": req.ticket_id, "action_id": req.action_id, "filename": name, "data_base64": req.data_base64});
        let write = HaloRequest {
            method: Method::Post,
            path: "/Attachment".into(),
            query: vec![],
            body: Some(Value::Array(vec![body])),
        };
        guard::check(&write).map_err(Refusal::from)?;
        Self::take_cap(policy, run)?;
        // the record keeps the extension and size, never the name (a name can carry client text)
        let ext = name
            .rsplit_once('.')
            .map(|(_, e)| e.to_ascii_lowercase())
            .unwrap_or_default();
        self.intent(who, "halo.attachment.intent", format!("ticket:{}", req.ticket_id), json!({"action_id": req.action_id, "ext": ext, "bytes": b64.len() / 4 * 3, "schema_hash": req.schema_hash})).await?;
        let (unknown, resp) = self.one_write(who, write).await?;
        let attachment_id = resp
            .get(0)
            .and_then(|a| i(a, "id"))
            .or_else(|| i(&resp, "id"));
        let _ = self
            .intent(
                who,
                "halo.attachment.result",
                format!("ticket:{}", req.ticket_id),
                json!({"unknown": unknown, "attachment_id": attachment_id}),
            )
            .await;
        Ok(AttachResult {
            ticket_id: req.ticket_id,
            action_id: req.action_id,
            attachment_id,
            unknown,
        })
    }
}
