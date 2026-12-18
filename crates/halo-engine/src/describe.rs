//! The describer: reads an organization's Halo configuration through [`Transport`] into a versioned [`OrgSchema`]. Configuration only.
//! List reads page with `pageinate=true` (Halo's spelling) and `page_size`/`page_no`, which Halo applies only when `pageinate` is sent.
//! Only an org admin's token writes a new stored version ([`publish`] takes an [`OrgAdmin`]); [`describe`] with any other caller's token
//! gives that caller a view that is never stored, so a narrower Halo role can't shrink the interface for the whole org.
use crate::guard;
use crate::schema::*;
use crate::{Caller, HaloRequest, Transport, TransportError};
use async_trait::async_trait;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

const PAGE: usize = 100;
const MAX_PAGES: usize = 200;

#[derive(Debug, thiserror::Error)]
pub enum DescribeError {
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error("Halo answered {status} for {path}")]
    Status { path: String, status: u16 },
    #[error("an answer for {0} was not the shape the describer reads")]
    Shape(String),
    #[error("the engine's own request was refused: {0}")]
    Guard(#[from] guard::GuardRefusal),
    #[error("only an organization admin's token publishes a schema version")]
    NotAdmin,
    #[error("the schema store failed: {0}")]
    Store(String),
}

/// A caller Halo says is an administrator of its organization. The server makes one only after reading the agent record
/// (`Some` iff Halo says admin); the engine takes it as the only proof that may publish.
#[derive(Clone, Debug)]
pub struct OrgAdmin(Caller);

impl OrgAdmin {
    pub fn verified(caller: Caller, halo_says_admin: bool) -> Option<OrgAdmin> {
        halo_says_admin.then_some(OrgAdmin(caller))
    }
    pub fn caller(&self) -> &Caller {
        &self.0
    }
}

#[async_trait]
pub trait SchemaStore: Send + Sync {
    async fn latest(&self, org: Uuid) -> Result<Option<VersionedSchema>, DescribeError>;
    /// Stores a new version. Called only from [`publish`], which holds an [`OrgAdmin`].
    async fn put(
        &self,
        org: Uuid,
        v: VersionedSchema,
        written_by_agent: i64,
    ) -> Result<(), DescribeError>;
}

async fn get(
    t: &dyn Transport,
    who: &Caller,
    path: &str,
    query: &[(&str, &str)],
) -> Result<Value, DescribeError> {
    let mut req = HaloRequest::get(path);
    for (k, v) in query {
        req = req.with_query(*k, *v);
    }
    guard::check(&req)?;
    let r = t.send(who, req).await?;
    if r.status != 200 {
        return Err(DescribeError::Status {
            path: path.to_string(),
            status: r.status,
        });
    }
    Ok(r.body)
}

/// One list read, paged. Accepts a bare array or an object holding the array under its first array-valued key.
async fn list(
    t: &dyn Transport,
    who: &Caller,
    path: &str,
    extra: &[(&str, &str)],
) -> Result<Vec<Value>, DescribeError> {
    let mut out = vec![];
    for page in 1..=MAX_PAGES {
        let (size, no) = (PAGE.to_string(), page.to_string());
        let mut q: Vec<(&str, &str)> = vec![
            ("pageinate", "true"),
            ("page_size", &size),
            ("page_no", &no),
        ];
        q.extend_from_slice(extra);
        let body = get(t, who, path, &q).await?;
        let items: Vec<Value> = match body {
            Value::Array(a) => a,
            Value::Object(m) => m
                .into_iter()
                .find_map(|(_, v)| {
                    if let Value::Array(a) = v {
                        Some(a)
                    } else {
                        None
                    }
                })
                .ok_or_else(|| DescribeError::Shape(path.to_string()))?,
            _ => return Err(DescribeError::Shape(path.to_string())),
        };
        let n = items.len();
        out.extend(items);
        if n < PAGE {
            return Ok(out);
        }
    }
    Err(DescribeError::Shape(format!(
        "{path}: more than {MAX_PAGES} pages"
    )))
}

fn i(v: &Value, k: &str) -> Option<i64> {
    v.get(k).and_then(|x| x.as_i64())
}
fn s(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(|x| x.as_str()).map(str::to_string)
}
fn b(v: &Value, k: &str) -> bool {
    v.get(k).and_then(|x| x.as_bool()).unwrap_or(false)
}

fn named(items: &[Value]) -> Vec<Named> {
    let mut v: Vec<Named> = items
        .iter()
        .filter_map(|x| {
            Some(Named {
                id: i(x, "id")?,
                name: s(x, "name")?,
            })
        })
        .collect();
    v.sort_by_key(|n| n.id);
    v
}

/// Halo's `actions_field_name` for a core field, and the key `POST /Actions` takes for it. Only keys the v2 spec lists on Actions are
/// here; anything else is `Unsupported` and a required one refuses the action by label.
fn core_key(actions_field_name: &str) -> Option<&'static str> {
    Some(match actions_field_name {
        "actionstatusafter" => "new_status",
        "new_priority" => "new_priority",
        "who" => "who_agentid",
        "new_agent" => "new_agent",
        "new_category1" => "new_category1",
        "new_category2" => "new_category2",
        "new_category3" => "new_category3",
        "assets" => "assets",
        "new_supplier_id" => "new_supplier_id",
        "private_note" => "private_note",
        _ => return None,
    })
}

fn looks_like_billing(label: &str) -> bool {
    let l = label.to_ascii_lowercase();
    [
        "billing",
        "billable",
        "accounting",
        "charge",
        "contract",
        "invoice",
        "rate",
    ]
    .iter()
    .any(|w| l.contains(w))
}

fn kind_of(ty: i64) -> FieldKind {
    match ty {
        -1..=1 => FieldKind::Text,
        2 | 3 => FieldKind::Choice,
        4 => FieldKind::Date,
        10 => FieldKind::Html,
        _ => FieldKind::Other,
    }
}

/// Reads the configuration the caller's token can see. Never stores anything.
pub async fn describe(t: &dyn Transport, who: &Caller) -> Result<OrgSchema, DescribeError> {
    let ticket_types_raw = list(t, who, "/TicketType", &[]).await?;
    let mut ticket_types: Vec<TicketTypeDef> = ticket_types_raw
        .iter()
        .filter_map(|x| {
            Some(TicketTypeDef {
                id: i(x, "id")?,
                name: s(x, "name")?,
                workflow_id: i(x, "workflow_id").filter(|w| *w > 0),
            })
        })
        .collect();
    ticket_types.sort_by_key(|t| t.id);

    // Workflows: the list names them, one detailed read per workflow gives steps and the actions each step offers.
    let wf_list = list(t, who, "/Workflow", &[]).await?;
    let mut workflows = vec![];
    let mut outcome_ids: BTreeSet<i64> = BTreeSet::new();
    for w in wf_list
        .iter()
        .filter(|w| b(w, "active") || w.get("active").is_none())
    {
        let Some(id) = i(w, "id") else { continue };
        let d = get(
            t,
            who,
            &format!("/Workflow/{id}"),
            &[("includedetails", "true")],
        )
        .await?;
        let mut steps: Vec<StepDef> = vec![];
        for st in d
            .get("steps")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let mut acts: Vec<FlowAction> = vec![];
            for a in st
                .get("actions")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let (Some(oid), Some(from), Some(to)) =
                    (i(a, "action_id"), i(a, "start_step"), i(a, "end_step"))
                else {
                    continue;
                };
                if oid <= 0 {
                    continue; // Halo's negative ids are its own built-ins, not outcomes
                }
                outcome_ids.insert(oid);
                acts.push(FlowAction {
                    outcome_id: oid,
                    start_step: from,
                    end_step: to,
                    restricted: b(a, "restricted")
                        || a.get("group_restrictions")
                            .and_then(Value::as_array)
                            .is_some_and(|g| !g.is_empty()),
                    has_conditions: a
                        .get("conditions")
                        .and_then(Value::as_array)
                        .is_some_and(|c| !c.is_empty()),
                });
            }
            acts.sort_by_key(|a| (a.outcome_id, a.start_step, a.end_step));
            steps.push(StepDef {
                step_id: i(st, "step_id")
                    .ok_or_else(|| DescribeError::Shape(format!("/Workflow/{id} step")))?,
                name: s(st, "name").unwrap_or_default(),
                is_start: b(st, "isstart"),
                is_end: b(st, "isend"),
                actions: acts,
            });
        }
        steps.sort_by_key(|s| s.step_id);
        let mut always: Vec<i64> = d
            .get("always_allow_actions")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|a| i(a, "id"))
            .collect();
        always.sort_unstable();
        outcome_ids.extend(always.iter().copied());
        workflows.push(WorkflowDef {
            id,
            name: s(w, "name").unwrap_or_default(),
            steps,
            always_allow: always,
        });
    }
    workflows.sort_by_key(|w| w.id);

    // Field metadata: one list read for labels and keys; a single read per pick-list field for its options.
    let fi_list = list(t, who, "/FieldInfo", &[]).await?;
    let field_info: BTreeMap<i64, &Value> = fi_list
        .iter()
        .filter_map(|f| Some((i(f, "id")?, f)))
        .collect();
    let mut options_cache: BTreeMap<i64, Vec<FieldOption>> = BTreeMap::new();

    let mut actions = vec![];
    for oid in outcome_ids {
        let o = get(t, who, &format!("/Outcome/{oid}"), &[]).await?;
        let mut fields = vec![];
        for f in o
            .get("fields")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(fid) = i(f, "fieldid") else { continue };
            let nested = f.get("fieldinfo").unwrap_or(&Value::Null);
            let list_row = field_info.get(&fid).copied().unwrap_or(&Value::Null);
            let label = s(nested, "label")
                .or_else(|| s(list_row, "label"))
                .unwrap_or_else(|| format!("field {fid}"));
            let ty = i(nested, "type")
                .or_else(|| i(list_row, "type"))
                .unwrap_or(0);
            let custom = i(nested, "custom")
                .or_else(|| i(list_row, "custom"))
                .unwrap_or(0)
                == 1;
            let akey = s(list_row, "actions_field_name").unwrap_or_default();
            let target = if fid == 90 {
                FieldTarget::Note
            } else if fid == 66 {
                FieldTarget::TimeTaken
            } else if custom {
                FieldTarget::Custom(fid)
            } else {
                core_key(&akey).map_or(FieldTarget::Unsupported, |k| {
                    FieldTarget::Key(k.to_string())
                })
            };
            let kind = kind_of(ty);
            let options = if kind == FieldKind::Choice {
                if let Some(cached) = options_cache.get(&fid) {
                    cached.clone()
                } else {
                    let d = get(t, who, &format!("/FieldInfo/{fid}"), &[]).await?;
                    let mut opts: Vec<FieldOption> = d
                        .get("values")
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                        .filter_map(|v| {
                            let id = v.get("id").map(|x| {
                                x.as_str()
                                    .map(str::to_string)
                                    .unwrap_or_else(|| x.to_string())
                            })?;
                            Some(FieldOption {
                                id,
                                label: s(v, "name")?,
                            })
                        })
                        .collect();
                    opts.sort_by(|a, b| a.id.cmp(&b.id));
                    options_cache.insert(fid, opts.clone());
                    opts
                }
            } else {
                vec![]
            };
            fields.push(FormField {
                field_id: fid,
                billing: looks_like_billing(&label),
                label,
                kind,
                requirement: Requirement::from_code(i(f, "techaction").unwrap_or(1)),
                target,
                options,
            });
        }
        fields.sort_by_key(|f| f.field_id);
        actions.push(ActionDef {
            outcome_id: oid,
            name: s(&o, "outcome")
                .or_else(|| s(&o, "buttonname"))
                .unwrap_or_default(),
            new_status: i(&o, "newstatus").filter(|v| *v > 0),
            email_default: i(&o, "sendemail").unwrap_or(0),
            hidden: b(&o, "hidden"),
            uses_timer: b(&o, "usetimer"),
            min_attachments: i(&o, "minattachments").unwrap_or(0),
            default_appointment_type: i(&o, "defaultappointmenttype").filter(|v| *v > 0),
            default_agent: i(&o, "defaultagent").filter(|v| *v > 0),
            charge_rate_set: i(&o, "chargerate").is_some_and(|v| v >= 0),
            fields,
        });
    }

    let statuses = named(&list(t, who, "/Status", &[]).await?);
    let teams = named(&list(t, who, "/Team", &[]).await?);
    let agents = named(&list(t, who, "/Agent", &[]).await?);
    let mut budget_types: Vec<BudgetTypeDef> = list(t, who, "/BudgetType", &[])
        .await?
        .iter()
        .filter_map(|x| {
            Some(BudgetTypeDef {
                id: i(x, "id")?,
                name: s(x, "name")?,
                default_rate: x.get("defaultrate").and_then(Value::as_f64).unwrap_or(0.0),
            })
        })
        .collect();
    budget_types.sort_by_key(|x| x.id);

    // Appointment types: Halo's lookup 63 ("Appointment Type"), found on dtcdev 2026-12-18 (there is no /AppointmentType read).
    let appointment_types = named(&list(t, who, "/Lookup", &[("lookupid", "63")]).await?);

    Ok(OrgSchema {
        format: SCHEMA_FORMAT,
        ticket_types,
        workflows,
        actions,
        statuses,
        teams,
        agents,
        budget_types,
        appointment_types,
    })
}

/// Describes with the admin's token and stores a new version when the hash changed. Returns the version now current.
pub async fn publish(
    t: &dyn Transport,
    store: &dyn SchemaStore,
    admin: &OrgAdmin,
) -> Result<VersionedSchema, DescribeError> {
    let who = admin.caller();
    let schema = describe(t, who).await?;
    let hash = schema.hash();
    let latest = store.latest(who.org).await?;
    if let Some(l) = &latest {
        if l.hash == hash {
            return Ok(l.clone());
        }
    }
    let v = VersionedSchema {
        version: latest.map_or(1, |l| l.version + 1),
        hash,
        schema,
    };
    store.put(who.org, v.clone(), who.agent).await?;
    Ok(v)
}
