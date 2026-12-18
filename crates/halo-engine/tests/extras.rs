//! The interface generator, the appointment write and the file write.
mod common;
use chrono::Duration;
use common::*;
use halo_engine::broker::*;
use halo_engine::interface::*;
use halo_engine::policy::*;
use serde_json::json;

fn refused(e: BrokerError) -> Refusal {
    match e {
        BrokerError::Refused(r) => r,
        o => panic!("{o:?}"),
    }
}

#[tokio::test]
async fn the_interface_is_named_for_what_the_org_calls_things_and_has_no_ids() {
    let ctx = Ctx::new(Policy::safe_default()).await;
    let d = declarations(&ctx.schema);
    assert!(
        d.contains(&ctx.schema.hash()),
        "it carries the hash a call is pinned to"
    );
    assert!(
        d.contains(r#"function advance(ticket: number, action: "Triage", fields: {"#),
        "{d}"
    );
    assert!(
        d.contains(r#""Billing Override": "Billable" | "Non-Billable""#),
        "a pick list is a union of its labels"
    );
    assert!(d.contains(r#""Release Date": string /* YYYY-MM-DD"#));
    assert!(
        d.contains("Field Job Flow: Triage"),
        "where an action is offered is stated"
    );
    assert!(
        d.contains("a billing choice: a person's"),
        "billing is flagged in the declaration"
    );
    // no outcome id (107, 283 ...) and no field id (86, 380 ...) is written into a call signature
    for line in d.lines().filter(|l| l.contains("function advance")) {
        for id in ["107", "283", "141", "380", "346"] {
            assert!(!line.contains(id), "{id} in {line}");
        }
    }
    assert!(
        d.len() > 800,
        "the output is real, so the checks above mean something"
    );
}

#[tokio::test]
async fn the_vaults_allow_set_comes_from_the_same_schema_and_never_names_a_suppressor() {
    let ctx = Ctx::new(Policy::safe_default()).await;
    let keys = allow_set(&ctx.schema);
    for k in [
        "ticket_id",
        "outcome_id",
        "note_html",
        "timetaken",
        "new_category2",
        "customfields",
    ] {
        assert!(keys.contains(&k.to_string()), "{k}: {keys:?}");
    }
    for k in ["sendemail", "hiddenfromuser"] {
        assert!(
            !keys.contains(&k.to_string()),
            "{k} is forced by the vault, never allowed"
        );
    }
}

fn appt(ctx: &Ctx, kind: &str) -> AppointmentRequest {
    AppointmentRequest {
        ticket_id: 5002,
        schema_hash: ctx.schema.hash(),
        appointment_type: kind.into(),
        start: noon(),
        end: noon() + Duration::hours(2),
        agent: None,
        subject: Some("Visit".into()),
    }
}

#[tokio::test]
async fn an_appointment_is_one_checked_write_with_an_intent_row() {
    let mut ctx = Ctx::new(Policy::safe_default()).await;
    // the describer reads the types from Halo's lookup 63
    assert_eq!(
        ctx.schema
            .appointment_types
            .iter()
            .map(|t| t.name.as_str())
            .collect::<Vec<_>>(),
        ["Reminder", "Field Visit"]
    );
    // an org whose types weren't described can't book
    let described = std::mem::take(&mut ctx.schema.appointment_types);
    assert!(
        matches!(refused(ctx.broker.book_appointment(&caller(), &ctx.schema, &ctx.policy, &ctx.run, appt(&ctx, "Field Visit")).await.unwrap_err()), Refusal::Invalid(m) if m.contains("not described"))
    );
    assert!(ctx.fake.posts().is_empty());
    ctx.schema.appointment_types = described;
    let r = ctx
        .broker
        .book_appointment(
            &caller(),
            &ctx.schema,
            &ctx.policy,
            &ctx.run,
            appt(&ctx, "field visit"),
        )
        .await
        .unwrap();
    assert_eq!(r.appointment_id, Some(777));
    let w = ctx.the_write();
    assert_eq!(w["appointment_type_id"], 3);
    assert_eq!(w["start_date"], "2026-12-18T17:00:00");
    assert_eq!(
        (w["inform_agents"].clone(), w["inform_user"].clone()),
        (json!(false), json!(false)),
        "nobody is notified"
    );
    assert_eq!(
        ctx.fake.log.lock().unwrap().first().unwrap(),
        "audit halo.appointment.intent"
    );
    // bad calls
    ctx.fake.clear();
    for bad in [
        AppointmentRequest {
            appointment_type: "Nope".into(),
            ..appt(&ctx, "x")
        },
        AppointmentRequest {
            end: noon() - Duration::hours(1),
            ..appt(&ctx, "Field Visit")
        },
        AppointmentRequest {
            end: noon() + Duration::hours(30),
            ..appt(&ctx, "Field Visit")
        },
        AppointmentRequest {
            agent: Some(4242),
            ..appt(&ctx, "Field Visit")
        },
        AppointmentRequest {
            schema_hash: "0".repeat(64),
            ..appt(&ctx, "Field Visit")
        },
    ] {
        assert!(ctx
            .broker
            .book_appointment(&caller(), &ctx.schema, &ctx.policy, &ctx.run, bad)
            .await
            .is_err());
    }
    assert!(ctx.fake.posts().is_empty());
}

fn attach(ctx: &Ctx) -> AttachRequest {
    AttachRequest {
        ticket_id: 5002,
        action_id: 9001,
        schema_hash: ctx.schema.hash(),
        filename: "photo.jpg".into(),
        data_base64: "aGVsbG8=".into(),
    }
}

#[tokio::test]
async fn a_file_goes_on_a_specific_action_of_the_same_ticket_and_the_record_keeps_no_file_name() {
    let ctx = Ctx::new(Policy::safe_default()).await;
    let r = ctx
        .broker
        .attach_file(&caller(), &ctx.schema, &ctx.policy, &ctx.run, attach(&ctx))
        .await
        .unwrap();
    assert_eq!(r.attachment_id, Some(777));
    let w = ctx.the_write();
    assert_eq!(
        (w["ticket_id"].clone(), w["action_id"].clone()),
        (json!(5002), json!(9001))
    );
    let rec = serde_json::to_string(&ctx.audit.records.lock().unwrap()[0]).unwrap();
    assert!(rec.contains("\"ext\":\"jpg\"") && !rec.contains("photo"));
    ctx.fake.clear();
    let bad = [
        AttachRequest {
            action_id: 9002,
            ..attach(&ctx)
        }, // that action is on another ticket
        AttachRequest {
            filename: "../etc/passwd".into(),
            ..attach(&ctx)
        },
        AttachRequest {
            filename: "a/b.txt".into(),
            ..attach(&ctx)
        },
        AttachRequest {
            data_base64: "not base64!".into(),
            ..attach(&ctx)
        },
        AttachRequest {
            data_base64: "A".repeat(20 * 1024 * 1024),
            ..attach(&ctx)
        },
        AttachRequest {
            schema_hash: "0".repeat(64),
            ..attach(&ctx)
        },
    ];
    for b in bad {
        assert!(ctx
            .broker
            .attach_file(&caller(), &ctx.schema, &ctx.policy, &ctx.run, b)
            .await
            .is_err());
    }
    assert!(ctx.fake.posts().is_empty());
}
