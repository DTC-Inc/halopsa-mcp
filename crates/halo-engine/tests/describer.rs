mod common;
use common::*;
use halo_engine::describe::*;
use halo_engine::schema::*;

use std::sync::Mutex;
use uuid::Uuid;

#[tokio::test]
async fn it_describes_the_forms_and_what_each_step_offers() {
    let fake = FakeHalo::new();
    let s = describe(&fake, &caller()).await.unwrap();
    let triage = s
        .actions
        .iter()
        .find(|a| a.name == "Triage")
        .expect("the Triage action was described");
    let billing = triage
        .fields
        .iter()
        .find(|f| f.label == "Billing Override")
        .unwrap();
    assert_eq!(
        billing.requirement,
        Requirement::Required,
        "techaction 3 is mandatory"
    );
    assert!(
        billing.billing,
        "an accounting choice is flagged as billing"
    );
    assert_eq!(
        billing.target,
        FieldTarget::Key("new_category2".into()),
        "a core field goes to the key Halo names for it"
    );
    let labels: Vec<_> = billing.options.iter().map(|o| o.label.as_str()).collect();
    assert_eq!(
        labels,
        ["Billable", "Non-Billable"],
        "pick-list options come from /FieldInfo/{{id}}"
    );
    let ready = s
        .actions
        .iter()
        .find(|a| a.name == "Testing Ready")
        .unwrap();
    assert!(ready.fields.iter().any(|f| f.label == "Release Date"
        && f.kind == FieldKind::Date
        && f.target == FieldTarget::Custom(380)));
    let odd = s.actions.iter().find(|a| a.name == "Send EA").unwrap();
    assert_eq!(
        odd.fields[0].requirement,
        Requirement::Unproven(4),
        "an unproven code is kept as unproven, and must be supplied"
    );
    let wf = &s.workflows[0];
    let step2 = wf.steps.iter().find(|st| st.step_id == 2).unwrap();
    assert!(step2
        .actions
        .iter()
        .any(|a| a.outcome_id == 107 && a.end_step == 3));
    assert_eq!(wf.always_allow, [7, 78]);
}

#[tokio::test]
async fn every_list_read_pages_with_halos_own_spelling_and_the_whole_list_arrives() {
    let fake = FakeHalo::new(); // 250 statuses; the fake slices only when pageinate=true, as Halo does
    let s = describe(&fake, &caller()).await.unwrap();
    assert_eq!(s.statuses.len(), 250, "all three pages were read");
    let lists = [
        "/TicketType",
        "/Workflow",
        "/FieldInfo",
        "/Status",
        "/Team",
        "/Agent",
        "/BudgetType",
    ];
    let gets = fake.gets();
    for p in lists {
        let reqs: Vec<_> = gets.iter().filter(|r| r.path == p).collect();
        assert!(!reqs.is_empty(), "{p} was read");
        for r in reqs {
            let q = |k: &str| {
                r.query
                    .iter()
                    .find(|(a, _)| a == k)
                    .map(|(_, v)| v.as_str())
            };
            assert_eq!(q("pageinate"), Some("true"), "{p} must send pageinate=true");
            assert!(
                q("page_size").is_some() && q("page_no").is_some(),
                "{p} sends page_size and page_no"
            );
        }
    }
    assert_eq!(
        gets.iter().filter(|r| r.path == "/Status").count(),
        3,
        "250 statuses at 100 a page is three reads"
    );
}

#[tokio::test]
async fn a_schema_holds_no_ticket_or_client_text() {
    let fake = FakeHalo::new();
    let s = describe(&fake, &caller()).await.unwrap();
    let json = serde_json::to_string(&s).unwrap();
    assert!(!json.contains(TICKET_TEXT));
    assert!(
        fake.gets().iter().all(|r| !r.path.starts_with("/Tickets")),
        "the describer never reads a ticket"
    );
    assert!(
        json.len() > 500,
        "the schema is not empty, so the check above means something"
    );
}

#[tokio::test]
async fn the_hash_is_stable_and_changes_with_the_configuration() {
    let fake = FakeHalo::new();
    let a = describe(&fake, &caller()).await.unwrap();
    let b = describe(&fake, &caller()).await.unwrap();
    assert_eq!(a.hash(), b.hash());
    let mut c = a.clone();
    c.actions[0].name.push('x');
    assert_ne!(a.hash(), c.hash());
}

struct MemStore(Mutex<Vec<(Uuid, VersionedSchema, i64)>>);
#[async_trait::async_trait]
impl SchemaStore for MemStore {
    async fn latest(&self, org: Uuid) -> Result<Option<VersionedSchema>, DescribeError> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|(o, _, _)| *o == org)
            .map(|(_, v, _)| v.clone()))
    }
    async fn put(&self, org: Uuid, v: VersionedSchema, by: i64) -> Result<(), DescribeError> {
        self.0.lock().unwrap().push((org, v, by));
        Ok(())
    }
}

#[tokio::test]
async fn only_an_admin_publishes_and_a_version_is_added_only_when_the_hash_changes() {
    assert!(
        OrgAdmin::verified(caller(), false).is_none(),
        "a caller Halo doesn't call admin can't publish: there is no value to pass"
    );
    let admin = OrgAdmin::verified(caller(), true).expect("an admin");
    let fake = FakeHalo::new();
    let store = MemStore(Mutex::new(vec![]));
    let v1 = publish(&fake, &store, &admin).await.unwrap();
    assert_eq!(v1.version, 1);
    let again = publish(&fake, &store, &admin).await.unwrap();
    assert_eq!(again.version, 1, "no change, no new version");
    assert_eq!(store.0.lock().unwrap().len(), 1);
    fake.tickets.lock().unwrap().clear(); // not config: still nothing new
    assert_eq!(publish(&fake, &store, &admin).await.unwrap().version, 1);
    assert_eq!(
        store.0.lock().unwrap()[0].2,
        13,
        "the version records which admin wrote it"
    );
}

#[tokio::test]
async fn a_callers_view_is_never_stored() {
    // `describe` returns a value and has no store parameter: a caller's token can read the configuration, and nothing in its signature can write it.
    let fake = FakeHalo::new();
    let store = MemStore(Mutex::new(vec![]));
    let _view = describe(&fake, &caller()).await.unwrap();
    assert!(store.latest(caller().org).await.unwrap().is_none());
}
