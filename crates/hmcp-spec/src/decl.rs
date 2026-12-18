//! TypeScript declarations for `describe`, and the rule for how a call's `args` map onto the request.
use crate::parse::REF_MARK;
use crate::{Operation, ParamIn};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

const MAX_DEPTH: usize = 6;
const MAX_ENUM_UNION: usize = 50;

/// Where the request body sits inside a call's `args`. The declarations and the connector runtime share this rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BodyPlacement {
    /// No JSON request body.
    None,
    /// The body is an object whose fields appear directly in `args` (these names), none colliding with a parameter.
    Merged(Vec<String>),
    /// The whole body is `args.body`: it is not a plain object, or a field name collides with a parameter.
    Nested,
}

pub fn body_placement(op: &Operation) -> BodyPlacement {
    let Some(body) = &op.body else {
        return BodyPlacement::None;
    };
    let Some((props, _)) = flatten_object(body) else {
        return BodyPlacement::Nested;
    };
    let taken: BTreeSet<&str> = op
        .params
        .iter()
        .filter(|p| p.location != ParamIn::Header)
        .map(|p| p.name.as_str())
        .collect();
    if props
        .keys()
        .any(|k| taken.contains(k.as_str()) || k == "body")
    {
        return BodyPlacement::Nested;
    }
    BodyPlacement::Merged(props.keys().cloned().collect())
}

/// The fields of an object schema (through `allOf`), or None when it is not a plain object (oneOf/anyOf, array, scalar, index-only).
fn flatten_object(s: &Value) -> Option<(BTreeMap<String, &Value>, BTreeSet<String>)> {
    let m = s.as_object()?;
    if m.contains_key("oneOf") || m.contains_key("anyOf") || m.contains_key(REF_MARK) {
        return None;
    }
    if let Some(t) = m.get("type") {
        let objecty = match t {
            Value::String(t) => t == "object",
            Value::Array(a) => a.iter().any(|x| x.as_str() == Some("object")),
            _ => false,
        };
        if !objecty {
            return None;
        }
    }
    let mut props: BTreeMap<String, &Value> = BTreeMap::new();
    let mut req: BTreeSet<String> = BTreeSet::new();
    if let Some(p) = m.get("properties").and_then(Value::as_object) {
        for (k, v) in p {
            props.insert(k.clone(), v);
        }
    }
    if let Some(r) = m.get("required").and_then(Value::as_array) {
        req.extend(r.iter().filter_map(Value::as_str).map(str::to_string));
    }
    if let Some(all) = m.get("allOf").and_then(Value::as_array) {
        for member in all {
            let (p, r) = flatten_object(member)?;
            props.extend(p);
            req.extend(r);
        }
    }
    if props.is_empty() {
        return None;
    }
    Some((props, req))
}

fn is_ident(s: &str) -> bool {
    let mut ch = s.chars();
    matches!(ch.next(), Some(c) if c.is_ascii_alphabetic() || c == '_' || c == '$')
        && ch.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

fn prop_name(s: &str) -> String {
    if is_ident(s) {
        s.to_string()
    } else {
        serde_json::to_string(s).unwrap_or_else(|_| "\"?\"".into())
    }
}

fn doc_text(s: &str, max: usize) -> String {
    let one: String = s
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .replace("*/", "* /");
    if one.chars().count() > max {
        let cut: String = one.chars().take(max).collect();
        format!("{}...", cut.trim_end())
    } else {
        one
    }
}

/// A type and whether it is a top-level union (so it needs parentheses inside an intersection).
type Ty = (String, bool);

fn paren(t: Ty) -> String {
    if t.1 {
        format!("({})", t.0)
    } else {
        t.0
    }
}

fn union(members: Vec<Ty>) -> Ty {
    let mut flat: Vec<String> = Vec::new();
    for (s, is_union) in members {
        if is_union {
            for part in split_top_union(&s) {
                if !flat.contains(&part) {
                    flat.push(part);
                }
            }
        } else if !flat.contains(&s) {
            flat.push(s);
        }
    }
    match flat.len() {
        0 => ("never".into(), false),
        1 => (flat.remove(0), false),
        _ => (flat.join(" | "), true),
    }
}

/// Splits a union we built ourselves back into members (depth- and string-aware).
fn split_top_union(s: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    let mut start = 0;
    let b = s.as_bytes();
    for (i, &c) in b.iter().enumerate() {
        if in_str {
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b'"' {
                in_str = false;
            }
            continue;
        }
        match c {
            b'"' => in_str = true,
            b'(' | b'[' | b'{' | b'<' => depth += 1,
            b')' | b']' | b'}' | b'>' => depth -= 1,
            b'|' if depth == 0 => {
                parts.push(s[start..i].trim().to_string());
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(s[start..].trim().to_string());
    parts
}

fn literal(v: &Value) -> Option<String> {
    match v {
        Value::String(_) | Value::Number(_) | Value::Bool(_) | Value::Null => Some(v.to_string()),
        _ => None,
    }
}

fn ts(v: &Value, depth: usize) -> Ty {
    if depth > MAX_DEPTH {
        return ("unknown".into(), false);
    }
    let Some(m) = v.as_object() else {
        return ("unknown".into(), false);
    };
    if let Some(name) = m.get(REF_MARK).and_then(Value::as_str) {
        return (format!("unknown /* {} */", doc_text(name, 60)), false);
    }
    if m.contains_key("not") && m.len() == 1 {
        return ("never".into(), false);
    }
    let mut nullable = m.get("nullable").and_then(Value::as_bool) == Some(true);

    let base: Ty = if let Some(e) = m
        .get("enum")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty() && a.len() <= MAX_ENUM_UNION)
    {
        let lits: Vec<Ty> = e.iter().filter_map(literal).map(|l| (l, false)).collect();
        union(lits)
    } else if let Some(c) = m.get("const").and_then(literal) {
        (c, false)
    } else if let Some(all) = m
        .get("allOf")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
    {
        let mut parts: Vec<String> = all.iter().map(|x| paren(ts(x, depth + 1))).collect();
        if m.contains_key("properties") {
            let mut own = m.clone();
            own.remove("allOf");
            parts.push(object_type(&own, depth));
        }
        parts.dedup();
        (parts.join(" & "), false)
    } else if let Some(alts) = m
        .get("oneOf")
        .or_else(|| m.get("anyOf"))
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
    {
        union(alts.iter().map(|x| ts(x, depth + 1)).collect())
    } else {
        by_type(m, &mut nullable, depth)
    };
    if nullable && !split_top_union(&base.0).iter().any(|p| p == "null") {
        return union(vec![base, ("null".into(), false)]);
    }
    base
}

fn by_type(m: &Map<String, Value>, nullable: &mut bool, depth: usize) -> Ty {
    let types: Vec<&str> = match m.get("type") {
        Some(Value::String(t)) => vec![t.as_str()],
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    if types.is_empty() {
        if m.contains_key("properties") || m.contains_key("additionalProperties") {
            return (object_type(m, depth), false);
        }
        if m.contains_key("items") {
            return (array_type(m, depth), false);
        }
        return ("unknown".into(), false);
    }
    let mut members: Vec<Ty> = Vec::new();
    for t in types {
        match t {
            "null" => *nullable = true,
            "string" => members.push(("string".into(), false)),
            "integer" | "number" => members.push(("number".into(), false)),
            "boolean" => members.push(("boolean".into(), false)),
            "array" => members.push((array_type(m, depth), false)),
            "object" => members.push((object_type(m, depth), false)),
            _ => members.push(("unknown".into(), false)),
        }
    }
    if members.is_empty() {
        return ("null".into(), false);
    }
    union(members)
}

fn array_type(m: &Map<String, Value>, depth: usize) -> String {
    if let Some(p) = m.get("prefixItems").and_then(Value::as_array) {
        let items: Vec<String> = p.iter().map(|x| ts(x, depth + 1).0).collect();
        return format!("[{}]", items.join(", "));
    }
    match m.get("items") {
        Some(i) => format!("Array<{}>", ts(i, depth + 1).0),
        None => "Array<unknown>".into(),
    }
}

fn object_type(m: &Map<String, Value>, depth: usize) -> String {
    let props = m.get("properties").and_then(Value::as_object);
    let required: BTreeSet<&str> = m
        .get("required")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let mut fields: Vec<String> = Vec::new();
    if let Some(p) = props {
        for (k, v) in p {
            let opt = if required.contains(k.as_str()) {
                ""
            } else {
                "?"
            };
            fields.push(format!("{}{}: {}", prop_name(k), opt, ts(v, depth + 1).0));
        }
    }
    match m.get("additionalProperties") {
        Some(Value::Bool(false)) => {}
        Some(v @ Value::Object(o)) if !o.is_empty() && props.is_none_or(|p| p.is_empty()) => {
            fields.push(format!("[key: string]: {}", ts(v, depth + 1).0))
        }
        Some(Value::Bool(true)) | Some(Value::Object(_)) => {
            fields.push("[key: string]: unknown".into())
        }
        _ => {}
    }
    if fields.is_empty() {
        return "Record<string, unknown>".into();
    }
    format!("{{ {} }}", fields.join("; "))
}

struct Arg {
    name: String,
    optional: bool,
    ty: String,
    doc: Option<String>,
}

fn args_for(op: &Operation) -> Vec<Arg> {
    let mut args: Vec<Arg> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut params: Vec<&crate::Param> = op
        .params
        .iter()
        .filter(|p| p.location != ParamIn::Header)
        .collect();
    params.sort_by(|a, b| {
        (a.location == ParamIn::Query, &a.name).cmp(&(b.location == ParamIn::Query, &b.name))
    });
    for p in params {
        if !seen.insert(p.name.clone()) {
            continue;
        }
        args.push(Arg {
            name: p.name.clone(),
            optional: !p.required,
            ty: ts(&p.schema, 1).0,
            doc: p
                .schema
                .get("description")
                .and_then(Value::as_str)
                .map(|d| doc_text(d, 160)),
        });
    }
    match body_placement(op) {
        BodyPlacement::None => {}
        BodyPlacement::Merged(_) => {
            if let Some((props, req)) = op.body.as_ref().and_then(flatten_object) {
                for (k, v) in props {
                    args.push(Arg {
                        optional: !(op.body_required && req.contains(&k)),
                        ty: ts(v, 1).0,
                        doc: v
                            .get("description")
                            .and_then(Value::as_str)
                            .map(|d| doc_text(d, 160)),
                        name: k,
                    });
                }
            }
        }
        BodyPlacement::Nested => {
            if let Some(b) = &op.body {
                args.push(Arg {
                    name: "body".into(),
                    optional: !op.body_required,
                    ty: ts(b, 1).0,
                    doc: b
                        .get("description")
                        .and_then(Value::as_str)
                        .map(|d| doc_text(d, 160)),
                });
            }
        }
    }
    args
}

/// TypeScript for `describe`: `declare const dtc: { <api>: { <operationId>(args: {...}): Promise<...> } }`.
/// Deterministic: operations sorted by id, parameters path-then-query by name, body fields by name.
pub fn declarations(api: &str, ops: &[&Operation]) -> String {
    let mut sorted: Vec<&Operation> = ops.to_vec();
    sorted.sort_by(|a, b| {
        (&a.operation_id, &a.path, &a.method).cmp(&(&b.operation_id, &b.path, &b.method))
    });
    let mut s = String::new();
    s.push_str("declare const dtc: {\n");
    let _ = writeln!(s, "  {}: {{", prop_name(api));
    for op in sorted {
        let mut doc = doc_text(
            if op.summary.is_empty() {
                &op.description
            } else {
                &op.summary
            },
            200,
        );
        if !op.read_only {
            if !doc.is_empty() {
                doc.push(' ');
            }
            doc.push_str("@write");
        }
        if !doc.is_empty() {
            let _ = writeln!(s, "    /** {doc} */");
        }
        let args = args_for(op);
        let ret = op
            .response
            .as_ref()
            .map(|r| ts(r, 1).0)
            .unwrap_or_else(|| "unknown".into());
        if args.is_empty() {
            let _ = writeln!(
                s,
                "    {}(): Promise<{}>;",
                prop_name(&op.operation_id),
                ret
            );
            continue;
        }
        let all_optional = args.iter().all(|a| a.optional);
        let _ = writeln!(
            s,
            "    {}(args{}: {{",
            prop_name(&op.operation_id),
            if all_optional { "?" } else { "" }
        );
        for a in &args {
            if let Some(d) = a.doc.as_deref().filter(|d| !d.is_empty()) {
                let _ = writeln!(s, "      /** {d} */");
            }
            let _ = writeln!(
                s,
                "      {}{}: {};",
                prop_name(&a.name),
                if a.optional { "?" } else { "" },
                a.ty
            );
        }
        let _ = writeln!(s, "    }}): Promise<{}>;", ret);
    }
    s.push_str("  };\n};\n");
    s
}
