//! The generated interface: TypeScript declarations for one schema version, named for what the org calls things. A caller writes
//! `halo.advance(123, "Install Triage", { "Billing Override": "Non-Billable" })`; there is no numeric outcome or field id in what it
//! writes. The declarations carry the schema hash, which the call is pinned to. The same schema generates the vault's per-area allow-set
//! later (see [`allow_set`]), so the two stay in step.
use crate::schema::*;
use std::collections::BTreeMap;
use std::fmt::Write;

fn lit(s: &str) -> String {
    serde_json::to_string(s).expect("a string serializes")
}

fn ts_type(f: &FormField) -> String {
    match f.kind {
        FieldKind::Choice if !f.options.is_empty() => f
            .options
            .iter()
            .map(|o| lit(&o.label))
            .collect::<Vec<_>>()
            .join(" | "),
        FieldKind::Date => "string /* YYYY-MM-DD or YYYY-MM-DDTHH:MM:SS */".to_string(),
        FieldKind::Html => "string /* HTML */".to_string(),
        _ => "string | number".to_string(),
    }
}

/// Where each action name is offered, with its fields merged across the outcomes that share the name.
struct Merged<'a> {
    steps: Vec<String>,
    fields: BTreeMap<String, (&'a FormField, bool)>, // label -> (field, required in every outcome)
    count: usize,
}

fn merge(schema: &OrgSchema) -> BTreeMap<String, Merged<'_>> {
    let mut out: BTreeMap<String, Merged> = BTreeMap::new();
    for wf in &schema.workflows {
        let mut place = |oid: i64, step: String| {
            if let Some(a) = schema.action(oid) {
                let m = out.entry(a.name.clone()).or_insert_with(|| Merged {
                    steps: vec![],
                    fields: BTreeMap::new(),
                    count: 0,
                });
                let label = format!("{}: {}", wf.name, step);
                if !m.steps.contains(&label) {
                    m.steps.push(label);
                }
            }
        };
        for st in &wf.steps {
            for fa in &st.actions {
                place(fa.outcome_id, st.name.clone());
            }
        }
        for oid in &wf.always_allow {
            place(*oid, "any step".to_string());
        }
    }
    for a in &schema.actions {
        if let Some(m) = out.get_mut(&a.name) {
            m.count += 1;
            for f in a
                .fields
                .iter()
                .filter(|f| f.requirement != Requirement::Hidden)
            {
                let must = f.requirement.must_be_supplied();
                m.fields
                    .entry(f.label.clone())
                    .and_modify(|e| e.1 &= must)
                    .or_insert((f, must));
            }
        }
    }
    out
}

/// The declarations a caller (or a code-mode script) is given.
pub fn declarations(schema: &OrgSchema) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "// Halo interface, schema {}. Calls are pinned to this hash; if the org's Halo changes, describe again.", schema.hash());
    o.push_str("declare namespace halo {\n");
    let _ = writeln!(o, "  const schemaHash: {};", lit(&schema.hash()));
    o.push_str("  interface TicketState { step: string | null; status: string | null; agent: number | null; team: string | null }\n");
    o.push_str("  interface AdvanceResult { ticket: number; action: string; state: TicketState; unknown: boolean; landed: boolean | null }\n");
    for (name, m) in merge(schema) {
        let _ = writeln!(o, "  /** Offered at: {}. */", m.steps.join("; "));
        let mut props = vec![];
        for (label, (f, required_everywhere)) in &m.fields {
            let q = if *required_everywhere { "" } else { "?" };
            let note = if f.billing {
                " /* a billing choice: a person's, refused for a caller by default */"
            } else {
                ""
            };
            props.push(format!("{}{q}: {}{note}", lit(label), ts_type(f)));
        }
        let _ = writeln!(
            o,
            "  function advance(ticket: number, action: {}, fields: {{ {} }}): Promise<AdvanceResult>;",
            lit(&name),
            props.join("; ")
        );
    }
    o.push_str("}\n");
    o
}

/// What the vault's allow-set for an area needs to carry, generated from the same schema version so the two can't drift: the action
/// body keys the schema's forms can set (never the suppressors, which the vault forces).
pub fn allow_set(schema: &OrgSchema) -> Vec<String> {
    let mut keys: Vec<String> = vec![
        "ticket_id".into(),
        "outcome_id".into(),
        "note_html".into(),
        "timetaken".into(),
    ];
    for a in &schema.actions {
        for f in &a.fields {
            match &f.target {
                FieldTarget::Key(k) => keys.push(k.clone()),
                FieldTarget::Custom(_) => keys.push("customfields".into()),
                _ => {}
            }
        }
    }
    keys.sort();
    keys.dedup();
    keys
}
