//! Refusal tests for the broker, against a fake Halo. Every test builds its context through `Ctx::new`, which writes a canary through
//! the same fake first and fails if it didn't land, so a "no write happened" assertion can't pass on a harness that does nothing.
mod common;
use chrono::Duration;
use common::*;
use halo_engine::broker::*;
use halo_engine::guard::{check, GuardRefusal};
use halo_engine::policy::*;
use halo_engine::*;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;

fn refusal(e: BrokerError) -> Refusal {
    match e {
        BrokerError::Refused(r) => r,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn dtc() -> Policy {
    let mut p = Policy::dtc_profile();
    p.billing_fields_allowed = vec![];
    p
}

/// A ticket at the Triage step with the mandatory billing choice allowed by policy, so one request is a clean baseline.
fn triage_ok(ctx: &Ctx) -> AdvanceRequest {
    let mut r = ctx.req(5001, "Triage");
    r.fields
        .insert("Billing Override".into(), json!("Non-Billable"));
    r
}
fn open_billing() -> Policy {
    Policy {
        billing_fields_allowed: vec![86],
        ..Policy::safe_default()
    }
}

// ---------- the positive controls ----------

#[tokio::test]
async fn a_correct_call_writes_once_forced_hidden_and_unsent_and_reads_back() {
    let ctx = Ctx::new(open_billing()).await;
    let res = ctx.advance(triage_ok(&ctx)).await.unwrap();
    let w = ctx.the_write();
    assert_eq!(w["outcome_id"], 107);
    assert_eq!(
        w["new_category2"], 2,
        "a pick-list label is sent as the id Halo stores"
    );
    assert_eq!(w["hiddenfromuser"], true, "hidden by default");
    assert_eq!(w["sendemail"], false, "unsent by default");
    assert_eq!(
        res.state.step.as_deref(),
        Some("Scheduling"),
        "the result is the read-back, not an echo"
    );
    assert_eq!(res.state.agent, Some(13));
    assert!(!res.unknown && res.result_recorded);
    let last_get = ctx.fake.requests.lock().unwrap().last().unwrap().clone();
    assert_eq!(
        last_get.path, "/Tickets/5001",
        "the ticket is read after the write"
    );
}

#[tokio::test]
async fn the_body_never_carries_a_bypass_flag_or_money() {
    let ctx = Ctx::new(open_billing()).await;
    ctx.advance(triage_ok(&ctx)).await.unwrap();
    let w = ctx.the_write();
    for k in w.as_object().unwrap().keys() {
        assert!(
            !k.starts_with('_')
                && !k.contains("charge")
                && !k.contains("billable")
                && !k.contains("invoice"),
            "{k}"
        );
    }
}

// ---------- fixed rules ----------

#[tokio::test]
async fn a_write_built_against_an_old_schema_is_refused() {
    let ctx = Ctx::new(open_billing()).await;
    let mut r = triage_ok(&ctx);
    r.schema_hash = "0".repeat(64);
    assert!(matches!(
        refusal(ctx.advance(r).await.unwrap_err()),
        Refusal::StaleSchema { .. }
    ));
    assert!(ctx.fake.posts().is_empty());
    assert!(
        ctx.fake.gets().is_empty(),
        "pinning is checked before anything is read"
    );
}

#[tokio::test]
async fn an_action_the_current_step_does_not_offer_is_refused_and_the_offered_ones_are_named() {
    let ctx = Ctx::new(open_billing()).await;
    // Complete is offered at Scheduling, not at Triage
    let r = ctx.req(5001, "Complete");
    match refusal(ctx.advance(r).await.unwrap_err()) {
        Refusal::NotOffered { step, offered, .. } => {
            assert_eq!(step, "Triage");
            assert!(
                offered.contains(&"Triage".to_string())
                    && offered.contains(&"Private Note".to_string())
            );
            assert!(!offered.contains(&"Complete".to_string()));
        }
        o => panic!("{o:?}"),
    }
    assert!(ctx.fake.posts().is_empty());
}

#[tokio::test]
async fn a_ticket_with_no_known_step_is_refused_even_for_actions_allowed_at_any_step() {
    // The read-only tool's "available actions" list fails open here (it lists everything). The broker must not.
    let ctx = Ctx::new(open_billing()).await;
    for id in [5003, 5004, 5005] {
        let mut r = ctx.req(id, "Private Note");
        r.fields.insert("Note".into(), json!("hello"));
        assert!(
            matches!(
                refusal(ctx.advance(r).await.unwrap_err()),
                Refusal::StepUnknown(_)
            ),
            "ticket {id}"
        );
    }
    assert!(ctx.fake.posts().is_empty());
}

#[tokio::test]
async fn a_missing_mandatory_field_is_named_by_label_with_its_valid_options() {
    let ctx = Ctx::new(open_billing()).await;
    let r = ctx.req(5001, "Triage"); // Billing Override is mandatory
    match refusal(ctx.advance(r).await.unwrap_err()) {
        Refusal::MissingField { field, options, .. } => {
            assert_eq!(field, "Billing Override");
            assert_eq!(options, ["Billable", "Non-Billable"]);
        }
        o => panic!("{o:?}"),
    }
    assert!(ctx.fake.posts().is_empty());
}

#[tokio::test]
async fn a_form_code_not_yet_proven_is_treated_as_required() {
    let ctx = Ctx::new(open_billing()).await;
    let r = ctx.req(5001, "Send EA"); // its Note has techaction 4
    assert!(
        matches!(refusal(ctx.advance(r).await.unwrap_err()), Refusal::MissingField { field, .. } if field == "Note")
    );
    let r = ctx.req(5001, "Odd Required"); // techaction 2
    assert!(
        matches!(refusal(ctx.advance(r).await.unwrap_err()), Refusal::MissingField { field, .. } if field == "Re-assign")
    );
    assert!(ctx.fake.posts().is_empty());
}

#[tokio::test]
async fn a_field_that_is_not_on_the_form_is_refused() {
    let ctx = Ctx::new(open_billing()).await;
    let mut r = triage_ok(&ctx);
    r.fields.insert("Charge Rate".into(), json!(500));
    match refusal(ctx.advance(r).await.unwrap_err()) {
        Refusal::UnknownField { field, valid, .. } => {
            assert_eq!(field, "Charge Rate");
            assert!(valid.contains(&"Billing Override".to_string()));
        }
        o => panic!("{o:?}"),
    }
    assert!(ctx.fake.posts().is_empty());
}

#[tokio::test]
async fn a_value_outside_the_pick_list_is_refused_with_the_valid_ones() {
    let ctx = Ctx::new(open_billing()).await;
    let mut r = triage_ok(&ctx);
    r.fields.insert("Billing Override".into(), json!("Free"));
    match refusal(ctx.advance(r).await.unwrap_err()) {
        Refusal::BadOption { options, .. } => assert_eq!(options, ["Billable", "Non-Billable"]),
        o => panic!("{o:?}"),
    }
    assert!(ctx.fake.posts().is_empty());
}

#[tokio::test]
async fn custom_fields_and_dates_are_checked_and_sent_as_halo_wants_them() {
    let ctx = Ctx::new(open_billing()).await;
    let mut bad = ctx.req(5002, "Testing Ready");
    bad.fields
        .insert("Actual Changes".into(), json!("<p>done</p>"));
    bad.fields.insert("Release Date".into(), json!("next week"));
    assert!(
        matches!(refusal(ctx.advance(bad).await.unwrap_err()), Refusal::BadValue { field, .. } if field == "Release Date")
    );
    assert!(ctx.fake.posts().is_empty());
    let mut ok = ctx.req(5002, "Testing Ready");
    ok.fields
        .insert("Actual Changes".into(), json!("<p>done</p>"));
    ok.fields.insert("Release Date".into(), json!("2026-12-20"));
    ctx.advance(ok).await.unwrap();
    let w = ctx.the_write();
    let cf = w["customfields"].as_array().unwrap();
    assert!(cf.contains(&json!({"id": 380, "value": "2026-12-20T00:00:00"})));
    assert!(cf.contains(&json!({"id": 346, "value": "<p>done</p>"})));
}

#[tokio::test]
async fn a_field_with_no_safe_way_to_write_refuses_the_action_by_label() {
    let ctx = Ctx::new(open_billing()).await;
    // required and unsupported: can never be satisfied
    let mut r = ctx.req(5001, "Unsupported Required");
    r.fields.insert("Related Services".into(), json!("x"));
    assert!(
        matches!(refusal(ctx.advance(r).await.unwrap_err()), Refusal::FieldUnsupported { field, .. } if field == "Related Services")
    );
    // optional and unsupported, supplied anyway
    let mut r = ctx.req(5002, "Sneaky");
    r.fields.insert("Related Services".into(), json!("x"));
    assert!(matches!(
        refusal(ctx.advance(r).await.unwrap_err()),
        Refusal::FieldUnsupported { .. }
    ));
    assert!(ctx.fake.posts().is_empty());
}

#[tokio::test]
async fn a_restricted_action_is_not_offered_and_a_conditional_one_is_refused_by_default() {
    let ctx = Ctx::new(open_billing()).await;
    assert!(matches!(
        refusal(
            ctx.advance(ctx.req(5001, "Restricted Step"))
                .await
                .unwrap_err()
        ),
        Refusal::NotOffered { .. }
    ));
    assert!(matches!(
        refusal(
            ctx.advance(ctx.req(5001, "Conditional Step"))
                .await
                .unwrap_err()
        ),
        Refusal::Conditional { .. }
    ));
    assert!(ctx.fake.posts().is_empty());
    let allowed = Ctx::new(Policy {
        allow_conditional_actions: true,
        ..open_billing()
    })
    .await;
    allowed
        .advance(allowed.req(5001, "Conditional Step"))
        .await
        .unwrap();
    assert_eq!(allowed.fake.posts().len(), 1);
}

#[tokio::test]
async fn an_action_that_needs_an_attachment_or_carries_a_charge_is_refused() {
    let ctx = Ctx::new(open_billing()).await;
    assert!(matches!(
        refusal(
            ctx.advance(ctx.req(5001, "Needs Attachment"))
                .await
                .unwrap_err()
        ),
        Refusal::NeedsAttachment { .. }
    ));
    assert!(matches!(
        refusal(
            ctx.advance(ctx.req(5001, "Needs Charge"))
                .await
                .unwrap_err()
        ),
        Refusal::BillingForAPerson { .. }
    ));
    assert!(ctx.fake.posts().is_empty());
}

#[tokio::test]
async fn the_write_cap_stops_the_second_write_of_a_run() {
    let ctx = Ctx::new(Policy {
        caps: Caps {
            max_writes_per_run: 1,
        },
        ..open_billing()
    })
    .await;
    let mut a = ctx.req(5002, "Private Note");
    a.fields.insert("Note".into(), json!("one"));
    ctx.advance(a.clone()).await.unwrap();
    assert!(matches!(
        refusal(ctx.advance(a).await.unwrap_err()),
        Refusal::CapReached { cap: 1 }
    ));
    assert_eq!(ctx.fake.posts().len(), 1);
}

#[tokio::test]
async fn scope_limits_which_tickets_a_caller_can_touch() {
    let mut p = open_billing();
    p.scope.ticket_type_ids = vec![10];
    let ctx = Ctx::new(p).await;
    let mut other = ctx.req(5007, "Triage"); // type 11, another client and team
    other
        .fields
        .insert("Billing Override".into(), json!("Billable"));
    assert!(matches!(
        refusal(ctx.advance(other).await.unwrap_err()),
        Refusal::OutOfScope { .. }
    ));
    assert!(ctx.fake.posts().is_empty());
    let mut p = open_billing();
    p.scope.team_names = vec!["Not This Team".into()];
    let ctx = Ctx::new(p).await;
    assert!(matches!(
        refusal(ctx.advance(triage_ok(&ctx)).await.unwrap_err()),
        Refusal::OutOfScope { .. }
    ));
    let mut p = open_billing();
    p.scope.client_ids = vec![99];
    let ctx = Ctx::new(p).await;
    assert!(matches!(
        refusal(ctx.advance(triage_ok(&ctx)).await.unwrap_err()),
        Refusal::OutOfScope { .. }
    ));
    assert!(ctx.fake.posts().is_empty());
}

// ---------- per-org rules, with their safe defaults ----------

#[tokio::test]
async fn a_billing_choice_is_a_persons_by_default_whether_supplied_or_missing() {
    let ctx = Ctx::new(Policy::safe_default()).await;
    // supplied
    match refusal(ctx.advance(triage_ok(&ctx)).await.unwrap_err()) {
        Refusal::BillingForAPerson { field, options } => {
            assert_eq!(field, "Billing Override");
            assert_eq!(
                options,
                ["Billable", "Non-Billable"],
                "returned as a question with the valid answers"
            );
        }
        o => panic!("{o:?}"),
    }
    // omitted: the form can't be completed without a person
    assert!(matches!(
        refusal(ctx.advance(ctx.req(5001, "Triage")).await.unwrap_err()),
        Refusal::BillingForAPerson { .. }
    ));
    assert!(ctx.fake.posts().is_empty());
}

#[tokio::test]
async fn sends_and_client_visible_notes_are_off_by_default() {
    let ctx = Ctx::new(Policy::safe_default()).await;
    let mut r = ctx.req(5002, "Contact Everyone");
    r.fields.insert("Note".into(), json!("hello"));
    r.send_email = true;
    assert!(matches!(
        refusal(ctx.advance(r.clone()).await.unwrap_err()),
        Refusal::SendOff
    ));
    r.send_email = false;
    r.client_visible = true;
    assert!(matches!(
        refusal(ctx.advance(r.clone()).await.unwrap_err()),
        Refusal::ClientVisibleOff
    ));
    assert!(ctx.fake.posts().is_empty());
    // and when the org turns them on, they go through and are in the body
    let on = Ctx::new(Policy {
        allow_send: true,
        allow_client_visible: true,
        ..Policy::safe_default()
    })
    .await;
    r.send_email = true;
    on.advance(r).await.unwrap();
    let w = on.the_write();
    assert_eq!(
        (w["hiddenfromuser"].clone(), w["sendemail"].clone()),
        (json!(false), json!(true))
    );
}

#[tokio::test]
async fn a_new_org_gets_no_filled_time_and_no_signature() {
    let ctx = Ctx::new(open_billing()).await;
    let mut r = ctx.req(5002, "Private Note");
    r.fields.insert("Note".into(), json!("plain"));
    ctx.advance(r).await.unwrap();
    let w = ctx.the_write();
    assert!(
        w.get("timetaken").is_none(),
        "the broker fills in no time for a new org"
    );
    assert_eq!(w["note_html"], "plain", "and adds no signature");
}

#[tokio::test]
async fn dtcs_profile_fills_time_from_the_clock_caps_it_and_signs() {
    let ctx = Ctx::new(dtc()).await;
    let mut r = ctx.req(5002, "Complete");
    r.fields.insert("Note".into(), json!("<p>done</p>"));
    ctx.advance(r).await.unwrap();
    let w = ctx.the_write();
    assert_eq!(
        w["timetaken"], 1.5,
        "90 minutes since the caller's previous action"
    );
    assert_eq!(w["note_html"], "<p>done</p><p>AI assisted (Glossa)</p>");
    // a long gap is capped at 8 hours
    ctx.fake.clear();
    let mut r = ctx.req(5002, "Private Note");
    r.fields.insert("Note".into(), json!("late"));
    r.previous_action_at = Some(noon() - Duration::hours(30));
    ctx.advance(r).await.unwrap();
    assert_eq!(ctx.the_write()["timetaken"], 8.0);
}

#[tokio::test]
async fn under_the_clock_rule_a_caller_cannot_set_time_and_a_seat_is_required_to_sign() {
    let ctx = Ctx::new(dtc()).await;
    let mut r = ctx.req(5002, "Complete");
    r.fields.insert("Note".into(), json!("x"));
    r.fields.insert("Time Taken".into(), json!(0.1));
    assert!(matches!(
        refusal(ctx.advance(r).await.unwrap_err()),
        Refusal::TimeIsFilled
    ));
    let mut r = ctx.req(5002, "Complete");
    r.fields.insert("Note".into(), json!("x"));
    r.seat = None;
    assert!(matches!(
        refusal(ctx.advance(r).await.unwrap_err()),
        Refusal::SeatRequired
    ));
    assert!(ctx.fake.posts().is_empty());
}

#[tokio::test]
async fn a_caller_supplied_time_must_be_zero_to_eight_hours() {
    let ctx = Ctx::new(open_billing()).await;
    for bad in [-1.0, 8.5, 40.0] {
        let mut r = ctx.req(5002, "Complete");
        r.fields.insert("Note".into(), json!("x"));
        r.fields.insert("Time Taken".into(), json!(bad));
        assert!(
            matches!(
                refusal(ctx.advance(r).await.unwrap_err()),
                Refusal::TimeOutOfRange { .. }
            ),
            "{bad}"
        );
    }
    let mut r = ctx.req(5002, "Complete");
    r.fields.insert("Note".into(), json!("x"));
    assert!(
        matches!(refusal(ctx.advance(r.clone()).await.unwrap_err()), Refusal::MissingField { field, .. } if field == "Time Taken")
    );
    r.fields.insert("Time Taken".into(), json!(0.75));
    ctx.advance(r).await.unwrap();
    assert_eq!(ctx.the_write()["timetaken"], 0.75);
}

// ---------- the record and the single write ----------

#[tokio::test]
async fn the_intent_row_is_written_before_the_write_and_a_failed_record_stops_it() {
    let ctx = Ctx::new(open_billing()).await;
    ctx.advance(triage_ok(&ctx)).await.unwrap();
    let log = ctx.fake.log.lock().unwrap().clone();
    assert_eq!(
        log,
        [
            "audit halo.advance.intent",
            "Post /Actions",
            "audit halo.advance.result"
        ]
    );
    let rec = ctx.audit.records.lock().unwrap()[0].clone();
    let s = serde_json::to_string(&rec).unwrap();
    assert!(s.contains("Billing Override"), "labels are recorded");
    assert!(
        !s.contains("Non-Billable") && !s.contains(TICKET_TEXT),
        "values and ticket text are not"
    );
    // a record that can't be written means no write
    ctx.fake.clear();
    ctx.fake.set_step(5001, 2);
    ctx.audit.fail.store(true, Ordering::SeqCst);
    assert!(matches!(
        ctx.advance(triage_ok(&ctx)).await.unwrap_err(),
        BrokerError::AuditFailed
    ));
    assert!(ctx.fake.posts().is_empty());
}

#[tokio::test]
async fn a_timeout_is_unknown_followed_by_a_read_back_and_is_never_retried() {
    let ctx = Ctx::new(open_billing()).await;
    ctx.fake.set_mode(PostMode::TimeoutAfterLanding);
    let res = ctx.advance(triage_ok(&ctx)).await.unwrap();
    assert!(res.unknown);
    assert_eq!(
        res.landed,
        Some(true),
        "the read-back shows the step the action should end at"
    );
    assert_eq!(ctx.fake.posts().len(), 1, "exactly one attempt");
    ctx.fake.clear();
    ctx.fake.set_step(5001, 2);
    ctx.fake.set_mode(PostMode::TimeoutNotLanded);
    let res = ctx.advance(triage_ok(&ctx)).await.unwrap();
    assert!(res.unknown);
    assert_eq!(res.landed, Some(false));
    assert_eq!(ctx.fake.posts().len(), 1, "still one attempt");
}

#[tokio::test]
async fn halos_own_refusal_is_returned_with_its_reason_and_not_retried() {
    let ctx = Ctx::new(open_billing()).await;
    ctx.fake
        .set_mode(PostMode::HaloStatus(400, "Release Date is mandatory"));
    match ctx.advance(triage_ok(&ctx)).await.unwrap_err() {
        BrokerError::Halo { status, reason } => assert_eq!(
            (status, reason.as_str()),
            (400, "Release Date is mandatory")
        ),
        o => panic!("{o:?}"),
    }
    assert_eq!(ctx.fake.posts().len(), 1);
}

// ---------- the Gateway transport's side of the contract ----------

#[tokio::test]
async fn a_vault_denial_becomes_a_named_refusal_and_is_never_retried() {
    let ctx = Ctx::new(open_billing()).await;
    ctx.fake.forced.store(true, Ordering::SeqCst);
    ctx.fake.set_mode(PostMode::VaultDenied);
    match refusal(ctx.advance(triage_ok(&ctx)).await.unwrap_err()) {
        Refusal::VaultDenied { rule, key } => {
            assert_eq!((rule.as_str(), key.as_str()), ("forced-key", "sendemail"))
        }
        o => panic!("{o:?}"),
    }
    assert_eq!(ctx.fake.posts().len(), 1);
}

#[tokio::test]
async fn with_a_transport_that_forces_the_suppressors_the_body_never_names_them() {
    let ctx = Ctx::new(open_billing()).await;
    ctx.fake.forced.store(true, Ordering::SeqCst);
    ctx.advance(triage_ok(&ctx)).await.unwrap();
    let w = ctx.the_write();
    for k in ["sendemail", "hiddenfromuser"] {
        assert!(w.get(k).is_none(), "{k} is the vault's to force");
    }
    assert!(w.is_object() && ctx.the_write()["outcome_id"] == 107);
    // and the person transport does send them (checked in the first positive-control test)
}

// ---------- the allow-list itself ----------

#[test]
fn the_allow_list_has_no_delete_no_put_no_configuration_write_and_no_bypass_keys() {
    let body = |v: Value| Some(Value::Array(vec![v]));
    let post = |path: &str, b: Option<Value>| HaloRequest {
        method: Method::Post,
        path: path.into(),
        query: vec![],
        body: b,
    };
    for m in [Method::Delete, Method::Put] {
        assert!(matches!(
            check(&HaloRequest {
                method: m,
                path: "/Tickets/1".into(),
                query: vec![],
                body: None
            }),
            Err(GuardRefusal::Method(_))
        ));
    }
    for path in [
        "/Workflow",
        "/Outcome",
        "/FieldInfo",
        "/TicketType",
        "/Tickets",
        "/Invoice",
        "/Client",
        "/Users",
        "/Report",
        "/Actions/1",
    ] {
        assert!(
            matches!(
                check(&post(path, body(json!({"a": 1})))),
                Err(GuardRefusal::WritePath(_))
            ),
            "{path}"
        );
    }
    for key in [
        "_novalidate",
        "_appointment_force",
        "_dont_fire_automations",
        "chargerate",
        "isbillable",
        "invoice_id",
        "contract_id",
    ] {
        assert!(
            matches!(
                check(&post("/Actions", body(json!({"ticket_id": 1, key: true})))),
                Err(GuardRefusal::BodyKey(_))
            ),
            "{key}"
        );
    }
    assert!(
        matches!(
            check(&post("/Actions", body(json!({"n": {"_force": true}})))),
            Err(GuardRefusal::BodyKey(_))
        ),
        "nested keys are scanned"
    );
    assert!(
        matches!(
            check(&post("/Actions", Some(json!({"ticket_id": 1})))),
            Err(GuardRefusal::BodyShape)
        ),
        "a body is an array"
    );
    assert!(matches!(
        check(&HaloRequest::get("/Users")),
        Err(GuardRefusal::ReadPath(_))
    ));
    assert!(matches!(
        check(&HaloRequest::get("/Tickets/../Users")),
        Err(GuardRefusal::Malformed(_))
    ));
    // and the permitted ones pass, so the checks above are not failing for another reason
    assert!(check(&post(
        "/Actions",
        body(json!({"ticket_id": 1, "outcome_id": 7}))
    ))
    .is_ok());
    assert!(check(&HaloRequest::get("/Tickets/5001")).is_ok());
}

#[test]
fn every_named_bypass_flag_is_refused_on_every_write_path_for_every_org() {
    use halo_engine::guard::BYPASS_KEYS;
    let post = |path: &str, k: &str, v: Value| HaloRequest {
        method: Method::Post,
        path: path.into(),
        query: vec![],
        body: Some(json!([{ "ticket_id": 1, k: v }])),
    };
    assert!(BYPASS_KEYS.len() > 60, "the list is the spec's whole set");
    for path in ["/Actions", "/Appointment", "/Attachment"] {
        assert!(
            check(&post(path, "ticket_id_ok", json!(1))).is_ok(),
            "a harmless key passes, so the refusals below are about the key"
        );
        for k in BYPASS_KEYS {
            for v in [json!(true), json!(false)] {
                assert!(
                    matches!(check(&post(path, k, v)), Err(GuardRefusal::BodyKey(_))),
                    "{k} on {path}"
                );
            }
        }
        for k in [
            "inform_agents",
            "inform_user",
            "followup_inform_agents",
            "followup_inform_user",
            "smsto",
            "emailto",
        ] {
            assert!(
                matches!(
                    check(&post(path, k, json!(true))),
                    Err(GuardRefusal::BodyKey(_))
                ),
                "{k}=true on {path}"
            );
        }
    }
    assert!(
        check(&post("/Appointment", "inform_user", json!(false))).is_ok(),
        "off is what the broker itself sends"
    );
}

#[tokio::test]
async fn an_action_that_books_a_calendar_entry_as_a_side_effect_is_refused_unless_the_org_allows_it(
) {
    // seen on dtcdev: "Schedule Field Visit" created an appointment on the ticket's agent with no appointment asked for
    let ctx = Ctx::new(open_billing()).await;
    assert!(matches!(
        refusal(
            ctx.advance(ctx.req(5002, "Schedule Visit"))
                .await
                .unwrap_err()
        ),
        Refusal::SchedulesAPerson { .. }
    ));
    assert!(ctx.fake.posts().is_empty());
    let on = Ctx::new(Policy {
        allow_appointment_actions: true,
        ..open_billing()
    })
    .await;
    let res = on.advance(on.req(5002, "Schedule Visit")).await.unwrap();
    assert_eq!(
        res.appointment_id,
        Some(7),
        "the appointment Halo made is returned, not hidden"
    );
}

#[tokio::test]
async fn an_action_whose_defaults_move_the_ticket_to_an_agent_is_refused_unless_the_call_names_the_agent(
) {
    // seen on dtcdev: "Need Staging" reassigned a test ticket to agent 28 through the action's own default agent
    let ctx = Ctx::new(open_billing()).await;
    assert!(matches!(
        refusal(
            ctx.advance(ctx.req(5001, "Need Staging"))
                .await
                .unwrap_err()
        ),
        Refusal::ReassignsTicket { agent: 28, .. }
    ));
    assert!(ctx.fake.posts().is_empty());
    let mut named = ctx.req(5001, "Need Staging");
    named.fields.insert("Re-assign".into(), json!("3"));
    ctx.advance(named).await.unwrap();
    let on = Ctx::new(Policy {
        allow_default_reassign: true,
        ..open_billing()
    })
    .await;
    on.advance(on.req(5001, "Need Staging")).await.unwrap();
}
