//! The read-only tools: who am I, search tickets, get a ticket with the actions its current workflow step offers. Each runs as the
//! person (their leased Halo access token, at their organization's Halo) and stores nothing but a run row of ids and outcome: no
//! arguments, no result, no ticket text.
use crate::halo::{agent_me, HaloError};
use crate::rpc::{Ctx, Stop};
use hmcp_platform::scope::{self, Scope};
use hmcp_store::{LeaseError, Subject};
use serde_json::{json, Value};

pub fn definitions() -> Value {
    json!([
        {"name": "whoami", "description": "Who you are signed in as in HaloPSA: your agent id, name and email, and the organization.",
         "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}, "annotations": {"readOnlyHint": true}},
        {"name": "search_tickets", "description": "Search HaloPSA tickets you can see. Returns a short list; open one with get_ticket.",
         "inputSchema": {"type": "object", "properties": {
            "query": {"type": "string", "description": "Words to search for in tickets."},
            "open_only": {"type": "boolean", "description": "Only tickets that are still open. Default true."},
            "page_size": {"type": "integer", "minimum": 1, "maximum": 25, "description": "How many to return. Default 10."}},
          "required": ["query"], "additionalProperties": false}, "annotations": {"readOnlyHint": true}},
        {"name": "get_ticket", "description": "One ticket, with the workflow actions its current step offers to agents. Read-only: this tool never runs an action.",
         "inputSchema": {"type": "object", "properties": {"ticket_id": {"type": "integer", "minimum": 1}}, "required": ["ticket_id"], "additionalProperties": false}, "annotations": {"readOnlyHint": true}},
    ])
}

enum Fail {
    User(String),
    Stop(Stop),
}
impl From<Stop> for Fail {
    fn from(s: Stop) -> Fail {
        Fail::Stop(s)
    }
}
impl Fail {
    fn user(m: impl Into<String>) -> Fail {
        Fail::User(m.into())
    }
}

fn text_result(v: &Value) -> Value {
    json!({"content": [{"type": "text", "text": serde_json::to_string(v).unwrap_or_default()}], "isError": false})
}
fn error_result(m: &str) -> Value {
    json!({"content": [{"type": "text", "text": m}], "isError": true})
}

/// None for a tool that doesn't exist.
pub async fn call(ctx: &Ctx<'_>, name: &str, args: Value) -> Result<Option<Value>, Stop> {
    if !["whoami", "search_tickets", "get_ticket"].contains(&name) {
        return Ok(None);
    }
    let r = match name {
        "whoami" => whoami(ctx).await,
        "search_tickets" => search_tickets(ctx, &args).await,
        _ => get_ticket(ctx, &args).await,
    };
    let (outcome, out) = match r {
        Ok(v) => ("success", text_result(&v)),
        Err(Fail::User(m)) => ("failure", error_result(&m)),
        Err(Fail::Stop(s)) => {
            record_run(ctx, name, "failure").await;
            return Err(s);
        }
    };
    record_run(ctx, name, outcome).await;
    Ok(Some(out))
}

/// One row of ids and outcome. The arguments and the result are not kept.
async fn record_run(ctx: &Ctx<'_>, tool: &str, outcome: &str) {
    let r: Result<(), sqlx::Error> = async {
        let mut tx = scope::begin(&ctx.app.p.db, Scope::Org(ctx.org.id)).await?;
        sqlx::query("insert into hmcp.run (org_id, agent_id, kind, status, calls, finished_at) values ($1, $2, 'tool', $3, $4, now())")
            .bind(ctx.org.id).bind(ctx.who.agent).bind(outcome).bind(json!([{"tool": tool, "outcome": outcome}])).execute(&mut *tx).await?;
        tx.commit().await
    }.await;
    if let Err(e) = r {
        tracing::warn!(error = %e, "recording a run failed");
    }
}

/// The person's Halo access token for this call. A person Halo no longer accepts ends the request with a 401, and every MCP
/// token of theirs with it.
async fn token_for(ctx: &Ctx<'_>) -> Result<zeroize::Zeroizing<String>, Fail> {
    let s = Subject::new(ctx.who.org, ctx.who.agent);
    match ctx.app.leaser.lease(&s, hmcp_store::HALO).await {
        Ok(l) => Ok(l.access_token),
        Err(LeaseError::NeedsSignIn { reason }) => {
            crate::rpc::end_sign_in(
                ctx.app,
                ctx.who,
                &format!(
                    "needs sign-in: {}",
                    reason.chars().take(100).collect::<String>()
                ),
            )
            .await;
            Err(Stop::SignInAgain.into())
        }
        Err(LeaseError::NotConnected) => {
            crate::rpc::end_sign_in(ctx.app, ctx.who, "no connection").await;
            Err(Stop::SignInAgain.into())
        }
        Err(LeaseError::Unavailable(m)) => {
            Err(Fail::user(format!("Halo can't be reached right now: {m}")))
        }
    }
}

fn halo_fail(e: HaloError) -> Fail {
    match e {
        HaloError::Refused => {
            Fail::user("Halo refused this request. Your Halo role may not allow it.")
        }
        HaloError::Status(404) => Fail::user("Halo has no such record, or you can't see it."),
        HaloError::Status(s) => Fail::user(format!("Halo answered HTTP {s}.")),
        HaloError::Unavailable(m) => Fail::user(format!("Halo can't be reached right now: {m}")),
    }
}

async fn whoami(ctx: &Ctx<'_>) -> Result<Value, Fail> {
    let t = token_for(ctx).await?;
    let a = agent_me(&*ctx.app.halo, ctx.org, &t)
        .await
        .map_err(halo_fail)?;
    Ok(
        json!({"agent_id": a.id, "name": a.name, "email": a.email, "organization": ctx.org.name, "halo_instance": ctx.org.halo_base_url}),
    )
}

/// The fields of a Halo ticket worth showing: ids and names, never custom-field dumps.
fn brief(t: &Value) -> Value {
    let pick = |keys: &[&str]| {
        keys.iter()
            .find_map(|k| t.get(*k).filter(|v| !v.is_null()))
            .cloned()
            .unwrap_or(Value::Null)
    };
    json!({
        "id": pick(&["id"]), "summary": pick(&["summary"]), "status": pick(&["status_name", "status"]), "client": pick(&["client_name"]),
        "agent": pick(&["agent_name"]), "team": pick(&["team"]), "tickettype_id": pick(&["tickettype_id"]), "date_opened": pick(&["dateoccured", "dateoccurred"]),
    })
}

async fn search_tickets(ctx: &Ctx<'_>, args: &Value) -> Result<Value, Fail> {
    let q = args
        .get("query")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|q| !q.is_empty() && q.len() <= 200)
        .ok_or_else(|| Fail::user("query is required (up to 200 characters)"))?;
    let size = args
        .get("page_size")
        .and_then(Value::as_i64)
        .unwrap_or(10)
        .clamp(1, 25);
    let open = args
        .get("open_only")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let t = token_for(ctx).await?;
    let q = [
        ("search", q.to_string()),
        // page_no and page_size apply only when pageinate is true; without it Halo returns every match.
        ("pageinate", "true".into()),
        ("page_no", "1".into()),
        ("page_size", size.to_string()),
        ("open_only", open.to_string()),
    ];
    let v = ctx
        .app
        .halo
        .get_json(ctx.org, &t, "/api/Tickets", &q)
        .await
        .map_err(halo_fail)?;
    let records: Vec<Value> = v
        .get("tickets")
        .or_else(|| v.get("records"))
        .and_then(Value::as_array)
        .map(|a| a.iter().take(size as usize).map(brief).collect())
        .unwrap_or_default();
    Ok(
        json!({"record_count": v.get("record_count").cloned().unwrap_or(Value::Null), "tickets": records}),
    )
}

async fn get_ticket(ctx: &Ctx<'_>, args: &Value) -> Result<Value, Fail> {
    let id = args
        .get("ticket_id")
        .and_then(Value::as_i64)
        .filter(|i| *i > 0)
        .ok_or_else(|| Fail::user("ticket_id is required"))?;
    let t = token_for(ctx).await?;
    let ticket = ctx
        .app
        .halo
        .get_json(
            ctx.org,
            &t,
            &format!("/api/Tickets/{id}"),
            &[("includedetails", "true".into())],
        )
        .await
        .map_err(halo_fail)?;
    // The workflow's step is best-effort: a person who can read the ticket but not its workflow still gets the ticket.
    let actions = available_actions(ctx, &t, &ticket).await;
    let mut out = brief(&ticket);
    if let Some(o) = out.as_object_mut() {
        o.insert(
            "details".into(),
            ticket.get("details").cloned().unwrap_or(Value::Null),
        );
        o.insert(
            "workflow_step".into(),
            ticket.get("workflow_step").cloned().unwrap_or(Value::Null),
        );
        match actions {
            Ok(a) => {
                o.insert("available_actions".into(), a);
            }
            Err(m) => {
                o.insert("available_actions_error".into(), json!(m));
            }
        }
    }
    Ok(out)
}

/// The workflow actions agents may take at the ticket's current step: the ticket type's workflow, filtered to this step.
async fn available_actions(ctx: &Ctx<'_>, token: &str, ticket: &Value) -> Result<Value, String> {
    let type_id = ticket
        .get("tickettype_id")
        .and_then(Value::as_i64)
        .ok_or("the ticket has no type")?;
    let step = ticket
        .get("workflow_step")
        .and_then(Value::as_i64)
        .ok_or("the ticket has no workflow step, so which actions apply to it is unknown")?;
    let tt = ctx
        .app
        .halo
        .get_json(ctx.org, token, &format!("/api/TicketType/{type_id}"), &[])
        .await
        .map_err(|_| "the ticket type couldn't be read".to_string())?;
    let Some(wf) = tt.get("workflow_id").and_then(Value::as_i64) else {
        return Ok(json!([]));
    };
    let w = ctx
        .app
        .halo
        .get_json(
            ctx.org,
            token,
            &format!("/api/Workflow/{wf}"),
            &[("includedetails", "true".into())],
        )
        .await
        .map_err(|_| "the workflow couldn't be read".to_string())?;
    let mut out = Vec::new();
    let mut unplaced = 0;
    for s in w
        .get("steps")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        for a in s
            .get("actions")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if a.get("agentaction")
                .and_then(Value::as_i64)
                .is_some_and(|x| x < 1)
            {
                continue;
            }
            // An action that doesn't say which step it starts at is not listed: saying it applies would be a guess.
            let Some(start) = a.get("start_step").and_then(Value::as_i64) else {
                unplaced += 1;
                continue;
            };
            if start != step {
                continue;
            }
            out.push(json!({"id": a.get("id"), "name": a.get("action_name"), "outcome": a.get("action_outcome"), "next_step": a.get("end_step")}));
        }
    }
    if unplaced > 0 {
        return Ok(
            json!({"actions": out, "not_listed": format!("{unplaced} action(s) don't say which step they start at, so they aren't listed")}),
        );
    }
    Ok(json!(out))
}
