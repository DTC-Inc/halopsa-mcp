//! A fake Halo for the engine's tests. Its fixtures are SYNTHETIC: shaped like the reads dtcdev returned on 2026-12-18 (an outcome's
//! `fields[].techaction`, a workflow's `steps[].actions[]`, a field's `actions_field_name`, a pick-list field's `values`), with made-up
//! names and ids, because this repo may one day be public. The fake accepts any write the broker lets through (it is NOT a second
//! safety net: Halo itself would refuse some), so a test that expects a refusal proves the broker did it.
#![allow(dead_code)]
use async_trait::async_trait;
use chrono::{DateTime, TimeZone, Utc};
use halo_engine::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use uuid::Uuid;

pub const TICKET_TEXT: &str = "SECRET-TICKET-TEXT-must-never-reach-a-schema";

#[derive(Clone, Debug)]
pub enum PostMode {
    Ok,
    /// The connection ends with no answer; the write may or may not have landed.
    TimeoutAfterLanding,
    TimeoutNotLanded,
    HaloStatus(u16, &'static str),
    VaultDenied,
}

pub struct FakeHalo {
    pub log: Arc<Mutex<Vec<String>>>,
    pub requests: Mutex<Vec<HaloRequest>>,
    pub tickets: Mutex<BTreeMap<i64, Value>>,
    pub mode: Mutex<PostMode>,
    pub forced: AtomicBool,
    pub status_count: usize,
}

pub fn caller() -> Caller {
    Caller {
        org: Uuid::from_u128(1),
        org_slug: "acme".into(),
        agent: 13,
        name: "Test Agent".into(),
    }
}

fn field(id: i64, label: &str, custom: i64, ty: i64, akey: Option<&str>) -> Value {
    json!({"id": id, "label": label, "custom": custom, "type": ty, "inputtype": 0, "actions_field_name": akey})
}

fn outcome_field(id: i64, label: &str, techaction: i64, custom: i64, ty: i64) -> Value {
    json!({"fieldid": id, "techaction": techaction, "usage": 2, "fieldinfo": {"id": id, "label": label, "custom": custom, "type": ty}})
}

fn outcome(id: i64, name: &str, newstatus: i64, fields: Vec<Value>) -> Value {
    json!({"id": id, "outcome": name, "buttonname": name, "newstatus": newstatus, "sendemail": 2, "hidden": false, "usetimer": true,
           "minattachments": 0, "defaultappointmenttype": 0, "chargerate": -1, "fields": fields})
}

/// (flow row) a workflow action: outcome id, start step, end step.
fn fa(oid: i64, from: i64, to: i64) -> Value {
    json!({"id": oid * 10, "action_id": oid, "start_step": from, "end_step": to, "restricted": false, "conditions": [], "group_restrictions": []})
}

impl FakeHalo {
    pub fn new() -> FakeHalo {
        let mut t = BTreeMap::new();
        for (id, step) in [(5001, 2), (5002, 3), (5006, 1)] {
            t.insert(id, json!({"id": id, "tickettype_id": 10, "client_id": 1, "workflow_id": 1, "workflow_step": step,
                                 "status_id": 1, "agent_id": 13, "team": "Service Desk", "summary": TICKET_TEXT}));
        }
        t.insert(5003, json!({"id": 5003, "tickettype_id": 10, "client_id": 1, "workflow_id": 1, "status_id": 1, "agent_id": 13, "team": "Service Desk", "summary": TICKET_TEXT}));
        t.insert(5004, json!({"id": 5004, "tickettype_id": 10, "client_id": 1, "workflow_id": 1, "workflow_step": 99, "status_id": 1, "agent_id": 13, "team": "Service Desk"}));
        t.insert(5005, json!({"id": 5005, "tickettype_id": 10, "client_id": 1, "status_id": 1, "agent_id": 13, "team": "Service Desk"}));
        t.insert(5007, json!({"id": 5007, "tickettype_id": 11, "client_id": 2, "workflow_id": 1, "workflow_step": 2, "status_id": 1, "agent_id": 13, "team": "Other Team"}));
        FakeHalo {
            log: Arc::new(Mutex::new(vec![])),
            requests: Mutex::new(vec![]),
            tickets: Mutex::new(t),
            mode: Mutex::new(PostMode::Ok),
            forced: AtomicBool::new(false),
            status_count: 250,
        }
    }

    pub fn set_step(&self, ticket: i64, step: i64) {
        self.tickets.lock().unwrap().get_mut(&ticket).unwrap()["workflow_step"] = json!(step);
    }
    pub fn set_mode(&self, m: PostMode) {
        *self.mode.lock().unwrap() = m;
    }
    pub fn posts(&self) -> Vec<HaloRequest> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.method == Method::Post)
            .cloned()
            .collect()
    }
    pub fn gets(&self) -> Vec<HaloRequest> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.method == Method::Get)
            .cloned()
            .collect()
    }
    pub fn clear(&self) {
        self.requests.lock().unwrap().clear();
        self.log.lock().unwrap().clear();
    }

    fn workflow_detail() -> Value {
        let mut conditional = fa(152, 2, 3);
        conditional["conditions"] = json!([{"x": 1}]);
        let mut restricted = fa(153, 2, 3);
        restricted["restricted"] = json!(true);
        json!({"id": 1, "name": "Field Job Flow", "active": true,
        "always_allow_actions": [{"id": 7, "buttonname": "Private Note"}, {"id": 78, "buttonname": "Contact Everyone"}],
        "steps": [
          {"step_id": 1, "name": "Start", "isstart": true, "isend": false, "actions": [fa(100, 1, 2)]},
          {"step_id": 2, "name": "Triage", "isstart": false, "isend": false, "actions": [
              fa(107, 2, 3), fa(167, 2, 3), fa(150, 2, 3), fa(151, 2, 3), conditional, restricted, fa(154, 2, 3), fa(155, 2, 3), fa(156, 2, 3), fa(159, 2, 3)]},
          {"step_id": 3, "name": "Scheduling", "isstart": false, "isend": false, "actions": [fa(141, 3, 4), fa(283, 3, 4), fa(157, 3, 4), fa(158, 3, 4)]},
          {"step_id": 4, "name": "Complete", "isstart": false, "isend": true, "actions": []}
        ]})
    }

    fn outcomes() -> BTreeMap<i64, Value> {
        let mut m = BTreeMap::new();
        let note = |t| outcome_field(90, "Note", t, 0, -1);
        let time = |t| outcome_field(66, "Time Taken", t, 0, -1);
        m.insert(7, outcome(7, "Private Note", 0, vec![note(1), time(1)]));
        m.insert(
            78,
            outcome(78, "Contact Everyone", 0, vec![note(1), time(1)]),
        );
        m.insert(100, outcome(100, "Begin Triage", 0, vec![]));
        m.insert(
            107,
            outcome(
                107,
                "Triage",
                0,
                vec![
                    outcome_field(86, "Billing Override", 3, 0, 2),
                    outcome_field(87, "Categories", 1, 0, 2),
                    note(1),
                ],
            ),
        );
        m.insert(167, outcome(167, "Send EA", 17, vec![note(4)]));
        let mut att = outcome(150, "Needs Attachment", 0, vec![]);
        att["minattachments"] = json!(1);
        m.insert(150, att);
        let mut charge = outcome(151, "Needs Charge", 0, vec![]);
        charge["chargerate"] = json!(100);
        m.insert(151, charge);
        m.insert(152, outcome(152, "Conditional Step", 0, vec![]));
        m.insert(153, outcome(153, "Restricted Step", 0, vec![]));
        m.insert(
            154,
            outcome(
                154,
                "Odd Required",
                0,
                vec![outcome_field(77, "Re-assign", 2, 0, -1)],
            ),
        );
        m.insert(
            155,
            outcome(
                155,
                "Unsupported Required",
                0,
                vec![outcome_field(-63, "Related Services", 3, 0, 0)],
            ),
        );
        m.insert(
            156,
            outcome(
                156,
                "Reassign",
                0,
                vec![outcome_field(77, "Re-assign", 1, 0, -1), note(1)],
            ),
        );
        m.insert(141, outcome(141, "Complete", 8, vec![note(3), time(3)]));
        let mut moves = outcome(
            159,
            "Need Staging",
            0,
            vec![outcome_field(77, "Re-assign", 1, 0, -1)],
        );
        moves["defaultagent"] = json!(28);
        m.insert(159, moves);
        let mut sched = outcome(158, "Schedule Visit", 23, vec![]);
        sched["defaultappointmenttype"] = json!(3);
        m.insert(158, sched);
        m.insert(
            157,
            outcome(
                157,
                "Sneaky",
                0,
                vec![note(1), outcome_field(-63, "Related Services", 1, 0, 0)],
            ),
        );
        m.insert(
            283,
            outcome(
                283,
                "Testing Ready",
                53,
                vec![
                    note(1),
                    outcome_field(346, "Actual Changes", 3, 1, 10),
                    outcome_field(380, "Release Date", 3, 1, 4),
                ],
            ),
        );
        m
    }

    fn field_infos() -> Vec<Value> {
        vec![
            field(90, "Note", 0, -1, Some("notehtml")),
            field(66, "Time Taken", 0, -1, Some("timetaken")),
            field(86, "Billing Override", 0, 2, Some("new_category2")),
            field(87, "Categories", 0, 2, Some("new_category3")),
            field(77, "Re-assign", 0, -1, Some("new_agent")),
            field(-63, "Related Services", 0, 0, Some("new_services")),
            field(346, "Actual Changes", 1, 10, None),
            field(380, "Release Date", 1, 4, None),
        ]
    }

    fn field_detail(id: i64) -> Value {
        match id {
            86 => {
                json!({"id": 86, "label": "Billing Override", "values": [{"id": "1", "name": "Billable"}, {"id": "2", "name": "Non-Billable"}]})
            }
            87 => {
                json!({"id": 87, "label": "Categories", "values": [{"id": "10", "name": "Hardware"}, {"id": "11", "name": "Software"}]})
            }
            _ => json!({"id": id, "values": []}),
        }
    }

    fn paged(items: Vec<Value>, q: &[(String, String)]) -> Value {
        let get = |k: &str| q.iter().find(|(a, _)| a == k).map(|(_, v)| v.clone());
        if get("pageinate").as_deref() == Some("true") {
            let size: usize = get("page_size").and_then(|v| v.parse().ok()).unwrap_or(50);
            let no: usize = get("page_no").and_then(|v| v.parse().ok()).unwrap_or(1);
            Value::Array(items.into_iter().skip((no - 1) * size).take(size).collect())
        } else {
            Value::Array(items)
        }
    }

    fn route_get(&self, r: &HaloRequest) -> HaloResponse {
        let ok = |b: Value| HaloResponse {
            status: 200,
            body: b,
        };
        let seg: Vec<&str> = r.path.trim_start_matches('/').split('/').collect();
        match (seg[0], seg.get(1).and_then(|x| x.parse::<i64>().ok())) {
            ("TicketType", None) => ok(Self::paged(
                vec![
                    json!({"id": 10, "name": "Field Job", "workflow_id": 1}),
                    json!({"id": 11, "name": "Other", "workflow_id": 0}),
                ],
                &r.query,
            )),
            ("Workflow", None) => ok(Self::paged(
                vec![json!({"id": 1, "name": "Field Job Flow", "active": true})],
                &r.query,
            )),
            ("Workflow", Some(1)) => ok(Self::workflow_detail()),
            ("Outcome", Some(id)) => match Self::outcomes().remove(&id) {
                Some(o) => ok(o),
                None => HaloResponse {
                    status: 404,
                    body: json!({}),
                },
            },
            ("FieldInfo", None) => ok(Self::paged(Self::field_infos(), &r.query)),
            ("FieldInfo", Some(id)) => ok(Self::field_detail(id)),
            ("Lookup", None) => ok(Self::paged(
                vec![
                    json!({"id": 0, "name": "Reminder", "lookupid": 63}),
                    json!({"id": 3, "name": "Field Visit", "lookupid": 63}),
                ],
                &r.query,
            )),
            ("Status", None) => ok(Self::paged(
                (1..=self.status_count as i64)
                    .map(|i| json!({"id": i, "name": format!("Status {i}")}))
                    .collect(),
                &r.query,
            )),
            ("Team", None) => ok(Self::paged(
                vec![json!({"id": 1, "name": "Service Desk"})],
                &r.query,
            )),
            ("Agent", None) => ok(Self::paged(
                vec![json!({"id": 13, "name": "Test Agent"})],
                &r.query,
            )),
            ("BudgetType", None) => ok(Self::paged(
                vec![json!({"id": 1, "name": "Remote Service", "defaultrate": 135})],
                &r.query,
            )),
            ("Actions", Some(id)) => {
                ok(json!({"id": id, "ticket_id": if id == 9001 { 5002 } else { 5001 }}))
            }
            ("Tickets", Some(id)) => match self.tickets.lock().unwrap().get(&id) {
                Some(t) => ok(t.clone()),
                None => HaloResponse {
                    status: 404,
                    body: json!({}),
                },
            },
            _ => HaloResponse {
                status: 404,
                body: json!({"message": "no such route in the fake"}),
            },
        }
    }

    fn apply_post(&self, body: &Value) {
        let b = &body[0];
        let oid = b["outcome_id"].as_i64().unwrap();
        let tid = b["ticket_id"].as_i64().unwrap();
        let wf = Self::workflow_detail();
        let mut tickets = self.tickets.lock().unwrap();
        let t = tickets.get_mut(&tid).unwrap();
        let cur = t["workflow_step"].as_i64().unwrap_or(0);
        for st in wf["steps"].as_array().unwrap() {
            for a in st["actions"].as_array().unwrap() {
                if a["action_id"] == oid && a["start_step"] == cur {
                    t["workflow_step"] = a["end_step"].clone();
                }
            }
        }
        if let Some(ns) = Self::outcomes()
            .get(&oid)
            .and_then(|o| o["newstatus"].as_i64())
            .filter(|n| *n > 0)
        {
            t["status_id"] = json!(ns);
        }
    }
}

#[async_trait]
impl Transport for FakeHalo {
    async fn send(&self, _who: &Caller, req: HaloRequest) -> Result<HaloResponse, TransportError> {
        self.requests.lock().unwrap().push(req.clone());
        if req.method == Method::Get {
            return Ok(self.route_get(&req));
        }
        self.log
            .lock()
            .unwrap()
            .push(format!("{:?} {}", req.method, req.path));
        let mode = self.mode.lock().unwrap().clone();
        match mode {
            PostMode::Ok if req.path != "/Actions" => Ok(HaloResponse {
                status: 201,
                body: json!([{"id": 777}]),
            }),
            PostMode::Ok => {
                self.apply_post(req.body.as_ref().unwrap());
                let oid = req.body.as_ref().unwrap()[0]["outcome_id"]
                    .as_i64()
                    .unwrap();
                Ok(HaloResponse {
                    status: 201,
                    body: json!({"id": 1, "action_appointment_id": if oid == 158 { 7 } else { 0 }}),
                })
            }
            PostMode::TimeoutAfterLanding => {
                self.apply_post(req.body.as_ref().unwrap());
                Err(TransportError::NoAnswer("timed out".into()))
            }
            PostMode::TimeoutNotLanded => Err(TransportError::NoAnswer("timed out".into())),
            PostMode::HaloStatus(s, m) => Ok(HaloResponse {
                status: s,
                body: json!({"message": m}),
            }),
            PostMode::VaultDenied => Err(TransportError::Denied {
                rule: "forced-key".into(),
                key: "sendemail".into(),
            }),
        }
    }
    fn suppressors_forced(&self) -> bool {
        self.forced.load(Ordering::SeqCst)
    }
}

pub struct MemAudit {
    pub records: Mutex<Vec<AuditRecord>>,
    pub log: Arc<Mutex<Vec<String>>>,
    pub fail: AtomicBool,
}
#[async_trait]
impl AuditSink for MemAudit {
    async fn record(&self, rec: AuditRecord) -> Result<(), AuditError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(AuditError);
        }
        self.log
            .lock()
            .unwrap()
            .push(format!("audit {}", rec.action));
        self.records.lock().unwrap().push(rec);
        Ok(())
    }
}

pub struct FixedClock(pub DateTime<Utc>);
impl Clock for FixedClock {
    fn now(&self) -> DateTime<Utc> {
        self.0
    }
}

pub fn noon() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 18, 17, 0, 0).unwrap()
}

use halo_engine::broker::{AdvanceRequest, Broker, Run};
use halo_engine::describe::describe;
use halo_engine::policy::Policy;
use halo_engine::schema::OrgSchema;

/// A broker over the fake, with the schema described through the fake. Construction runs a canary write under the SAFE DEFAULT policy
/// and fails if it didn't land, so a refusal test can't pass because the harness is broken and nothing ran.
pub struct Ctx {
    pub fake: Arc<FakeHalo>,
    pub audit: Arc<MemAudit>,
    pub broker: Broker,
    pub schema: OrgSchema,
    pub policy: Policy,
    pub run: Run,
}

impl Ctx {
    pub async fn new(policy: Policy) -> Ctx {
        let fake = Arc::new(FakeHalo::new());
        let audit = Arc::new(MemAudit {
            records: Mutex::new(vec![]),
            log: fake.log.clone(),
            fail: AtomicBool::new(false),
        });
        let schema = describe(fake.as_ref(), &caller())
            .await
            .expect("describe against the fake");
        let broker = Broker::new(fake.clone(), Arc::new(FixedClock(noon())), audit.clone());
        let ctx = Ctx {
            fake,
            audit,
            broker,
            schema,
            policy,
            run: Run::new(),
        };
        // canary
        let canary = Run::new();
        let mut r = ctx.req(5006, "Private Note");
        r.fields.insert("Note".into(), json!("canary"));
        ctx.broker
            .advance(&caller(), &ctx.schema, &Policy::safe_default(), &canary, r)
            .await
            .expect("the canary write must land");
        assert_eq!(
            ctx.fake.posts().len(),
            1,
            "the canary must have reached the fake"
        );
        ctx.fake.clear();
        ctx.audit.records.lock().unwrap().clear();
        ctx
    }

    pub fn req(&self, ticket: i64, action: &str) -> AdvanceRequest {
        AdvanceRequest {
            ticket_id: ticket,
            action: action.to_string(),
            fields: BTreeMap::new(),
            schema_hash: self.schema.hash(),
            client_visible: false,
            send_email: false,
            seat: Some("Glossa".into()),
            previous_action_at: Some(noon() - chrono::Duration::minutes(90)),
        }
    }

    pub async fn advance(
        &self,
        r: AdvanceRequest,
    ) -> Result<halo_engine::broker::AdvanceResult, halo_engine::broker::BrokerError> {
        self.broker
            .advance(&caller(), &self.schema, &self.policy, &self.run, r)
            .await
    }

    /// The body of the one write the fake saw.
    pub fn the_write(&self) -> Value {
        let p = self.fake.posts();
        assert_eq!(p.len(), 1, "expected exactly one write, saw {}", p.len());
        p[0].body.as_ref().unwrap()[0].clone()
    }
}
