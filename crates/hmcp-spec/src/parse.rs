//! OpenAPI 3.0/3.1 and Swagger 2.0 into the normalized shape.
//!
//! The document is read once into a `serde_json::Value` and every `$ref` is resolved while building each
//! operation's schemas, never by rewriting the document. A schema is copied once into the operation that uses it,
//! under a node budget, so a spec whose entities reference each other thousands of times (Microsoft Graph's) cannot
//! grow without bound: past the budget a reference becomes a named placeholder.
use crate::auth;
use crate::{Operation, Param, ParamIn, ParsedSpec};
use anyhow::{anyhow, bail, Result};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};

const METHODS: [&str; 8] = [
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];
const BODY_BUDGET: usize = 40;
const RESPONSE_BUDGET: usize = 40;
const PARAM_BUDGET: usize = 15;
const MAX_REF_DEPTH: usize = 24;
const MAX_ENUM: usize = 200;
/// The deepest a document may nest (maps and lists inside maps and lists). Real specs stay under about 40; the JSON and YAML
/// readers' own recursion limits are 128, and past this the document is refused before either runs.
pub const MAX_DEPTH: usize = 100;

/// What a document may cost to read. The input is already capped in bytes by the fetch (40 MB); these bound what it expands to.
#[derive(Clone, Debug)]
pub struct ParseLimits {
    /// Nesting, as for `MAX_DEPTH`.
    pub max_depth: usize,
    /// A YAML document may not expand (through aliases) to more nodes than this, and a JSON document may not hold more values.
    /// Memory is roughly 170 bytes a node, so the default keeps a worst-case document under a gigabyte (a 20 MB list of one-letter
    /// scalars used 845 MB at 5 million nodes; the 40 MB cap alone allowed 1.7 GB).
    pub max_nodes: u64,
    /// A YAML document may use no more aliases than this. Real specs use a handful; a document of thousands is a bomb (security review 2, N2).
    pub max_aliases: u64,
    /// What the aliases of a YAML document may add up to once followed, in bytes of scalar text (a collection counts what it holds).
    /// An alias to a scalar is one node, so the node count never saw a one-megabyte string repeated three hundred times, which the
    /// reader built as three hundred megabytes (313 MB for a document of one megabyte).
    pub max_alias_bytes: u64,
    /// The document itself, JSON or YAML: the fetch's own cap, enforced here so `parse` doesn't depend on its caller having applied it.
    pub max_input_bytes: usize,
}

impl Default for ParseLimits {
    fn default() -> ParseLimits {
        ParseLimits {
            max_depth: MAX_DEPTH,
            max_nodes: 5_000_000,
            max_aliases: 100,
            max_alias_bytes: 4 * 1024 * 1024,
            max_input_bytes: 40 * 1024 * 1024,
        }
    }
}

/// Marker key on a placeholder schema: the named component that was cut (recursive, over budget, or unresolvable).
pub(crate) const REF_MARK: &str = "x-dtc-ref";

pub fn parse(raw: &[u8]) -> Result<ParsedSpec> {
    parse_with_limits(raw, &ParseLimits::default())
}

pub fn parse_with_limits(raw: &[u8], limits: &ParseLimits) -> Result<ParsedSpec> {
    let doc = load(raw, limits)?;
    let v2 = match (doc.get("openapi"), doc.get("swagger")) {
        (Some(Value::String(v)), _) if v.starts_with("3.") => false,
        (_, Some(v)) if v.as_str() == Some("2.0") || v.as_f64() == Some(2.0) => true,
        _ => {
            bail!("not an OpenAPI 3.x or Swagger 2.0 document (no `openapi` or `swagger` version)")
        }
    };
    let cx = Cx { doc: &doc, v2 };
    let info = doc.get("info");
    let title = info
        .and_then(|i| i.get("title"))
        .map(scalar_text)
        .unwrap_or_default();
    let version = info
        .and_then(|i| i.get("version"))
        .map(scalar_text)
        .unwrap_or_default();
    let servers = cx.servers();
    let security = auth::collect(&cx)?;
    let operations = cx.operations()?;
    Ok(ParsedSpec {
        title: short(&title, 200),
        version: short(&version, 100),
        servers,
        operations,
        security,
    })
}

fn load(raw: &[u8], limits: &ParseLimits) -> Result<Value> {
    if raw.len() > limits.max_input_bytes {
        bail!(
            "the spec is {} bytes, over the {} byte limit; refused",
            raw.len(),
            limits.max_input_bytes
        );
    }
    let raw = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw);
    let first = raw.iter().find(|b| !b.is_ascii_whitespace());
    if first == Some(&b'{') {
        guard_json(raw, limits)?;
        serde_json::from_slice(raw).map_err(|e| {
            use serde_json::error::Category;
            let kind = match e.classify() {
                Category::Io => "unreadable",
                Category::Syntax => "syntax error",
                Category::Data => "unexpected data",
                Category::Eof => "unexpected end",
            };
            anyhow!(
                "the spec is not valid JSON ({kind} at line {}, column {})",
                e.line(),
                e.column()
            )
        })
    } else {
        let text = std::str::from_utf8(raw).map_err(|_| anyhow!("the spec is not valid UTF-8"))?;
        guard_yaml(text, limits)?;
        serde_yaml_ng::from_str(text).map_err(|e| match e.location() {
            Some(l) => anyhow!(
                "the spec is not valid YAML or JSON (syntax error at line {}, column {})",
                l.line(),
                l.column()
            ),
            None => anyhow!("the spec is not valid YAML or JSON"),
        })
    }
}

/// Bounds a JSON document's nesting and size in values before it is deserialized. A byte scan is exact for JSON (strings are the
/// only place a bracket can hide, and their escapes are simple), so unlike code it can be trusted.
fn guard_json(raw: &[u8], limits: &ParseLimits) -> Result<()> {
    let (mut depth, mut nodes, mut i) = (0usize, 1u64, 0usize);
    while i < raw.len() {
        match raw[i] {
            b'"' => {
                i += 1;
                while i < raw.len() && raw[i] != b'"' {
                    if raw[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
            }
            b'[' | b'{' => {
                depth += 1;
                nodes += 1;
                if depth > limits.max_depth {
                    bail!(
                        "the spec is nested more than {} levels deep; refused",
                        limits.max_depth
                    );
                }
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            b',' => nodes += 1,
            _ => {}
        }
        if nodes > limits.max_nodes {
            bail!(
                "the spec holds more than {} nodes; refused",
                limits.max_nodes
            );
        }
        i += 1;
    }
    Ok(())
}

/// Reads a YAML document's events (no tree) and refuses it when it nests too deeply, uses too many aliases, or expands, once
/// aliases are followed, to too many nodes or too many bytes, before it is deserialized: so an alias bomb ("billion laughs"), one
/// big scalar repeated by aliases, or a pile of tiny nodes is refused instead of eating memory, and a hostile nesting is refused as
/// soon as it passes the limit rather than after the whole document is scanned.
fn guard_yaml(text: &str, limits: &ParseLimits) -> Result<()> {
    use yaml_rust2::parser::{Event, Parser};
    let mut parser = Parser::new_from_str(text);
    /// What a node weighs once aliases are followed: how many nodes, and how many bytes of scalar text (collections a token 16).
    #[derive(Clone, Copy, Default)]
    struct W {
        nodes: u64,
        bytes: u64,
    }
    impl W {
        fn plus(self, o: W) -> W {
            W {
                nodes: self.nodes.saturating_add(o.nodes),
                bytes: self.bytes.saturating_add(o.bytes),
            }
        }
    }
    // (what is in this collection so far, its anchor id)
    let mut frames: Vec<(W, usize)> = Vec::new();
    let mut anchors: HashMap<usize, W> = HashMap::new();
    let mut total = W::default();
    let (mut aliases, mut alias_bytes) = (0u64, 0u64);
    let add = |frames: &mut Vec<(W, usize)>, total: &mut W, w: W| match frames.last_mut() {
        Some(f) => f.0 = f.0.plus(w),
        None => *total = total.plus(w),
    };
    // A document this reader can't scan is refused here, as the deserializer would refuse it (its message says the kind and the place,
    // never the text): letting it through would hand the hostile cases (a key a hundred thousand brackets long) to a slower reader.
    loop {
        let ev = match parser.next_token() {
            Ok((ev, _)) => ev,
            Err(e) => {
                let m = e.marker();
                bail!(
                    "the spec is not valid YAML or JSON (syntax error at line {}, column {})",
                    m.line(),
                    m.col() + 1
                )
            }
        };
        match ev {
            Event::StreamEnd => break,
            Event::DocumentStart => anchors.clear(),
            Event::Scalar(text, _, anchor, _) => {
                let w = W {
                    nodes: 1,
                    bytes: text.len() as u64,
                };
                if anchor > 0 {
                    anchors.insert(anchor, w);
                }
                add(&mut frames, &mut total, w);
            }
            Event::SequenceStart(anchor, _) | Event::MappingStart(anchor, _) => {
                frames.push((
                    W {
                        nodes: 1,
                        bytes: 16,
                    },
                    anchor,
                ));
                if frames.len() > limits.max_depth {
                    bail!(
                        "the YAML is nested more than {} levels deep; refused",
                        limits.max_depth
                    );
                }
            }
            Event::SequenceEnd | Event::MappingEnd => {
                if let Some((w, anchor)) = frames.pop() {
                    if anchor > 0 {
                        anchors.insert(anchor, w);
                    }
                    add(&mut frames, &mut total, w);
                }
            }
            Event::Alias(id) => {
                let w = anchors
                    .get(&id)
                    .copied()
                    .unwrap_or(W { nodes: 1, bytes: 0 });
                aliases += 1;
                alias_bytes = alias_bytes.saturating_add(w.bytes);
                if aliases > limits.max_aliases {
                    bail!(
                        "the YAML uses more than {} aliases; refused",
                        limits.max_aliases
                    );
                }
                if alias_bytes > limits.max_alias_bytes {
                    bail!(
                        "the YAML's aliases expand to more than {} bytes; refused",
                        limits.max_alias_bytes
                    );
                }
                add(&mut frames, &mut total, w);
            }
            _ => {}
        }
        // The running total of what is already closed, plus what the open collections hold.
        let open: u64 = frames.iter().fold(0, |a, f| a.saturating_add(f.0.nodes));
        if total.nodes.saturating_add(open) > limits.max_nodes {
            bail!(
                "the YAML expands to more than {} nodes (aliases included); refused",
                limits.max_nodes
            );
        }
    }
    Ok(())
}

fn scalar_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// Collapses whitespace and cuts to `max` characters.
pub(crate) fn short(s: &str, max: usize) -> String {
    let mut out = String::new();
    let mut count = 0;
    let mut last_space = true;
    for ch in s.chars() {
        let ch = if ch.is_whitespace() { ' ' } else { ch };
        if ch == ' ' {
            if last_space {
                continue;
            }
            last_space = true;
        } else {
            last_space = false;
        }
        if count >= max {
            out = out.trim_end().to_string();
            out.push_str("...");
            return out;
        }
        out.push(ch);
        count += 1;
    }
    out.trim_end().to_string()
}

pub(crate) struct Cx<'a> {
    pub doc: &'a Value,
    pub v2: bool,
}

impl<'a> Cx<'a> {
    /// Follows a local `#/...` reference. Remote references are refused, a missing local one is `Ok(None)`.
    pub fn target(&self, r: &str) -> Result<Option<&'a Value>> {
        let Some(ptr) = r.strip_prefix('#') else {
            bail!("a remote $ref is refused (only local #/... references are followed)");
        };
        if ptr.is_empty() {
            return Ok(Some(self.doc));
        }
        if !ptr.starts_with('/') {
            bail!("a $ref that is not a JSON pointer is refused");
        }
        Ok(self.doc.pointer(&percent_decode(ptr)))
    }

    /// Resolves a (possibly `$ref`) object such as a parameter, request body or response, a few hops at most.
    pub fn deref(&self, v: &'a Value) -> Result<Option<&'a Value>> {
        let mut cur = v;
        for _ in 0..8 {
            match cur.get("$ref").and_then(Value::as_str) {
                Some(r) => match self.target(r)? {
                    Some(t) => cur = t,
                    None => return Ok(None),
                },
                None => return Ok(Some(cur)),
            }
        }
        Ok(None)
    }

    fn servers(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut push = |s: String| {
            if !s.is_empty() && !out.contains(&s) {
                out.push(s);
            }
        };
        if self.v2 {
            let host = self.doc.get("host").and_then(Value::as_str).unwrap_or("");
            let base = self
                .doc
                .get("basePath")
                .and_then(Value::as_str)
                .unwrap_or("");
            let base = if base == "/" { "" } else { base };
            if host.is_empty() {
                push(base.to_string());
            } else {
                let schemes: Vec<&str> = self
                    .doc
                    .get("schemes")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_str).collect())
                    .filter(|v: &Vec<&str>| !v.is_empty())
                    .unwrap_or_else(|| vec!["https"]);
                for s in schemes {
                    push(format!("{s}://{host}{base}"));
                }
            }
        } else if let Some(arr) = self.doc.get("servers").and_then(Value::as_array) {
            for s in arr {
                let Some(mut url) = s.get("url").and_then(Value::as_str).map(str::to_string) else {
                    continue;
                };
                if let Some(vars) = s.get("variables").and_then(Value::as_object) {
                    for (name, def) in vars {
                        if let Some(d) = def.get("default").map(scalar_text) {
                            url = url.replace(&format!("{{{name}}}"), &d);
                        }
                    }
                }
                push(url);
            }
        }
        out
    }

    fn operations(&self) -> Result<Vec<Operation>> {
        let Some(paths) = self.doc.get("paths").and_then(Value::as_object) else {
            return Ok(Vec::new());
        };
        let mut ops: Vec<Operation> = Vec::new();
        for (path, item) in paths {
            if path.starts_with("x-") {
                continue;
            }
            let Some(item) = self.deref(item)?.and_then(Value::as_object) else {
                continue;
            };
            for method in METHODS {
                let Some(op) = item.get(method).and_then(Value::as_object) else {
                    continue;
                };
                ops.push(self.operation(path, method, item, op)?);
            }
        }
        assign_ids(&mut ops);
        Ok(ops)
    }

    fn operation(
        &self,
        path: &str,
        method: &str,
        item: &Map<String, Value>,
        op: &Map<String, Value>,
    ) -> Result<Operation> {
        let m = method.to_ascii_uppercase();
        let description = op.get("description").map(scalar_text).unwrap_or_default();
        let mut summary = op.get("summary").map(scalar_text).unwrap_or_default();
        if summary.trim().is_empty() {
            summary = description
                .lines()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("")
                .to_string();
        }
        let tags = op
            .get("tags")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();

        // Parameters: path-item first, then the operation's, which replace a path-item parameter with the same name and place.
        let mut params: Vec<Param> = Vec::new();
        let mut body_param: Option<(&Value, bool)> = None;
        for list in [item.get("parameters"), op.get("parameters")] {
            let Some(arr) = list.and_then(Value::as_array) else {
                continue;
            };
            for raw in arr {
                let Some(p) = self.deref(raw)? else { continue };
                let name = p.get("name").and_then(Value::as_str).unwrap_or("");
                let place = match p.get("in").and_then(Value::as_str).unwrap_or("") {
                    "path" => ParamIn::Path,
                    "query" => ParamIn::Query,
                    "header" => ParamIn::Header,
                    "body" if self.v2 => {
                        body_param = Some((
                            p,
                            p.get("required").and_then(Value::as_bool).unwrap_or(false),
                        ));
                        continue;
                    }
                    _ => continue, // cookie, formData: not representable as a JSON call
                };
                if name.is_empty() {
                    continue;
                }
                let required = place == ParamIn::Path
                    || p.get("required").and_then(Value::as_bool).unwrap_or(false);
                let schema = self.param_schema(p)?;
                params.retain(|x| !(x.name == name && x.location == place));
                params.push(Param {
                    name: name.to_string(),
                    location: place,
                    required,
                    schema,
                });
            }
        }
        params.sort_by(|a, b| {
            (place_rank(a.location), &a.name).cmp(&(place_rank(b.location), &b.name))
        });

        let (body, body_required) = self.request_body(op, body_param)?;
        let response = self.response(op)?;

        Ok(Operation {
            operation_id: op
                .get("operationId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(), // made unique by assign_ids
            method: m.clone(),
            path: path.to_string(),
            summary: short(&summary, 200),
            description: short(&description, 400),
            tags,
            read_only: matches!(m.as_str(), "GET" | "HEAD" | "OPTIONS"),
            params,
            body,
            body_required,
            response,
        })
    }

    fn param_schema(&self, p: &Value) -> Result<Value> {
        let mut r = Resolver::new(self, PARAM_BUDGET);
        let mut schema = if self.v2 {
            let mut m = Map::new();
            for k in ["type", "format", "enum", "items", "default"] {
                if let Some(v) = p.get(k) {
                    m.insert(k.to_string(), v.clone());
                }
            }
            r.schema(&Value::Object(m))
        } else {
            match p.get("schema") {
                Some(s) => r.schema(s),
                None => Value::Object(Map::new()),
            }
        };
        r.finish()?;
        if let (Some(d), Value::Object(m)) =
            (p.get("description").and_then(Value::as_str), &mut schema)
        {
            if !m.contains_key("description") && !d.trim().is_empty() {
                m.insert("description".into(), Value::String(short(d, 160)));
            }
        }
        Ok(schema)
    }

    fn request_body(
        &self,
        op: &Map<String, Value>,
        body_param: Option<(&Value, bool)>,
    ) -> Result<(Option<Value>, bool)> {
        let mut r = Resolver::new(self, BODY_BUDGET);
        let out = if self.v2 {
            body_param.and_then(|(p, req)| p.get("schema").map(|s| (r.schema(s), req)))
        } else {
            match op.get("requestBody") {
                Some(rb) => match self.deref(rb)? {
                    Some(rb) => json_media_schema(rb.get("content")).map(|s| {
                        (
                            r.schema(s),
                            rb.get("required").and_then(Value::as_bool).unwrap_or(false),
                        )
                    }),
                    None => None,
                },
                None => None,
            }
        };
        r.finish()?;
        Ok(match out {
            Some((s, req)) => (Some(s), req),
            None => (None, false),
        })
    }

    fn response(&self, op: &Map<String, Value>) -> Result<Option<Value>> {
        let Some(responses) = op.get("responses").and_then(Value::as_object) else {
            return Ok(None);
        };
        // The lowest 2xx that carries a JSON body ("2XX" counts as 200).
        let mut codes: Vec<(u32, &String)> = responses
            .keys()
            .filter_map(|k| match k.as_str() {
                c if c.len() == 3
                    && c.starts_with('2')
                    && c.bytes().all(|b| b.is_ascii_digit()) =>
                {
                    Some((c.parse().ok()?, k))
                }
                c if c.eq_ignore_ascii_case("2xx") => Some((200, k)),
                _ => None,
            })
            .collect();
        codes.sort();
        for (_, key) in codes {
            let Some(resp) = self.deref(&responses[key])? else {
                continue;
            };
            let schema = if self.v2 {
                resp.get("schema")
            } else {
                json_media_schema(resp.get("content"))
            };
            if let Some(s) = schema {
                let mut r = Resolver::new(self, RESPONSE_BUDGET).without_descriptions();
                let out = r.schema(s);
                r.finish()?;
                return Ok(Some(out));
            }
        }
        Ok(None)
    }
}

fn place_rank(p: ParamIn) -> u8 {
    match p {
        ParamIn::Path => 0,
        ParamIn::Query => 1,
        ParamIn::Header => 2,
    }
}

/// The schema of the JSON media type in an OpenAPI 3 `content` map: `application/json`, else any `*json*` type.
fn json_media_schema(content: Option<&Value>) -> Option<&Value> {
    let c = content?.as_object()?;
    let pick = c.get("application/json").or_else(|| {
        c.iter()
            .find(|(k, _)| k.to_ascii_lowercase().contains("json"))
            .map(|(_, v)| v)
    })?;
    pick.get("schema")
}

fn percent_decode(s: &str) -> String {
    fn hex(b: u8) -> Option<u8> {
        (b as char).to_digit(16).map(|d| d as u8)
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Copies one schema out of the document with `$ref` resolved.
pub(crate) struct Resolver<'a, 'b> {
    cx: &'b Cx<'a>,
    stack: Vec<String>,
    budget: usize,
    /// How many schema objects enclose the one being copied (0 for the top one).
    depth: usize,
    /// Prose is only kept where `declarations` shows it (parameters and request bodies), never in responses.
    keep_desc: bool,
    err: Option<anyhow::Error>,
}

impl<'a, 'b> Resolver<'a, 'b> {
    pub fn new(cx: &'b Cx<'a>, budget: usize) -> Self {
        Self {
            cx,
            stack: Vec::new(),
            budget,
            depth: 0,
            keep_desc: true,
            err: None,
        }
    }

    pub fn without_descriptions(mut self) -> Self {
        self.keep_desc = false;
        self
    }

    /// The first hard error (a remote `$ref`), if any happened.
    pub fn finish(self) -> Result<()> {
        match self.err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// A schema standing in for a component that was cut: recursive, not expanded (over budget or too deep), unresolvable or refused.
    fn placeholder(name: &str) -> Value {
        let mut m = Map::new();
        m.insert(REF_MARK.into(), Value::String(name.to_string()));
        Value::Object(m)
    }

    pub fn schema(&mut self, v: &Value) -> Value {
        match v {
            Value::Bool(true) => Value::Object(Map::new()),
            Value::Bool(false) => {
                let mut m = Map::new();
                m.insert("not".into(), Value::Object(Map::new()));
                Value::Object(m)
            }
            Value::Object(m) => {
                if let Some(Value::String(r)) = m.get("$ref") {
                    return self.follow(r);
                }
                self.object(m)
            }
            _ => Value::Object(Map::new()),
        }
    }

    fn follow(&mut self, r: &str) -> Value {
        let name = r.rsplit('/').next().map(percent_decode).unwrap_or_default();
        if self.stack.iter().any(|x| x == r) {
            return Self::placeholder(&name);
        }
        if self.budget == 0 || self.stack.len() >= MAX_REF_DEPTH {
            return Self::placeholder(&name);
        }
        match self.cx.target(r) {
            Err(e) => {
                self.err.get_or_insert(e);
                Self::placeholder(&name)
            }
            Ok(None) => Self::placeholder(&name),
            Ok(Some(t)) => {
                self.stack.push(r.to_string());
                let out = self.schema(t);
                self.stack.pop();
                out
            }
        }
    }

    fn object(&mut self, m: &Map<String, Value>) -> Value {
        self.budget = self.budget.saturating_sub(1);
        let depth = self.depth;
        self.depth += 1;
        let mut out = Map::new();
        for (k, val) in m {
            match k.as_str() {
                "type" | "format" | "const" | "default" => {
                    out.insert(k.clone(), val.clone());
                }
                "nullable" | "x-nullable" => {
                    if val.as_bool() == Some(true) {
                        out.insert("nullable".into(), Value::Bool(true));
                    }
                }
                "description" => {
                    // Prose is kept for the top object and its direct properties; deeper it is only weight.
                    if let (Some(s), true) = (val.as_str(), self.keep_desc && depth <= 1) {
                        out.insert(k.clone(), Value::String(short(s, 160)));
                    }
                }
                "enum" => {
                    if let Some(a) = val.as_array() {
                        out.insert(
                            k.clone(),
                            Value::Array(a.iter().take(MAX_ENUM).cloned().collect()),
                        );
                    }
                }
                "required" => {
                    if val.is_array() {
                        out.insert(k.clone(), val.clone());
                    }
                }
                "properties" => {
                    if let Some(props) = val.as_object() {
                        let mut o = Map::new();
                        for (pk, pv) in props {
                            o.insert(pk.clone(), self.schema(pv));
                        }
                        out.insert(k.clone(), Value::Object(o));
                    }
                }
                "items" => {
                    out.insert(k.clone(), self.schema(val));
                }
                "additionalProperties" => {
                    out.insert(
                        k.clone(),
                        if val.is_boolean() {
                            val.clone()
                        } else {
                            self.schema(val)
                        },
                    );
                }
                "allOf" | "anyOf" | "oneOf" | "prefixItems" => {
                    if let Some(a) = val.as_array() {
                        let items: Vec<Value> = a.iter().map(|x| self.schema(x)).collect();
                        out.insert(k.clone(), Value::Array(items));
                    }
                }
                _ => {} // examples, xml, discriminator, validation keywords and x- extensions are dropped
            }
        }
        self.depth = depth;
        Value::Object(out)
    }
}

// ----- operation ids -----

fn is_ident(s: &str) -> bool {
    let mut ch = s.chars();
    matches!(ch.next(), Some(c) if c.is_ascii_alphabetic() || c == '_' || c == '$')
        && ch.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_ascii_uppercase().to_string() + c.as_str(),
        None => String::new(),
    }
}

/// `users.list` or `get-users` become `usersList` and `getUsers`; a clean identifier is left alone.
fn clean_id(raw: &str) -> String {
    if is_ident(raw) {
        return raw.to_string();
    }
    let parts: Vec<&str> = raw
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|p| !p.is_empty())
        .collect();
    let mut s = String::new();
    for (i, p) in parts.iter().enumerate() {
        s.push_str(&if i == 0 { p.to_string() } else { capitalize(p) });
    }
    if s.is_empty() {
        return String::new();
    }
    if s.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        s.insert_str(0, "op");
    }
    s
}

/// `GET /tickets/{id}/notes` becomes `getTicketsByIdNotes`.
fn derive_id(method: &str, path: &str) -> String {
    let mut s = method.to_ascii_lowercase();
    let mut any = false;
    for seg in path.split('/').filter(|p| !p.is_empty()) {
        any = true;
        let (by, inner) = match seg.strip_prefix('{').and_then(|x| x.strip_suffix('}')) {
            Some(i) => ("By", i),
            None => ("", seg),
        };
        s.push_str(by);
        for part in inner
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|p| !p.is_empty())
        {
            s.push_str(&capitalize(part));
        }
    }
    if !any {
        s.push_str("Root");
    }
    s
}

fn assign_ids(ops: &mut [Operation]) {
    let bases: Vec<String> = ops
        .iter()
        .map(|o| {
            let c = clean_id(&o.operation_id);
            if c.is_empty() {
                derive_id(&o.method, &o.path)
            } else {
                c
            }
        })
        .collect();
    let reserved: HashSet<&str> = bases.iter().map(String::as_str).collect();
    let mut used: HashSet<String> = HashSet::with_capacity(bases.len());
    let mut finals: Vec<String> = Vec::with_capacity(bases.len());
    for b in &bases {
        let mut id = b.clone();
        if used.contains(&id) {
            let mut n = 2;
            loop {
                id = format!("{b}{n}");
                if !used.contains(&id) && !reserved.contains(id.as_str()) {
                    break;
                }
                n += 1;
            }
        }
        used.insert(id.clone());
        finals.push(id);
    }
    for (o, id) in ops.iter_mut().zip(finals) {
        o.operation_id = id;
    }
}
