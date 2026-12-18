use crate::parse::Cx;
use crate::{AuthDetection, ParamIn, ParsedSpec, SecurityScheme};
use anyhow::Result;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

fn loc(l: ParamIn) -> &'static str {
    match l {
        ParamIn::Path => "path",
        ParamIn::Query => "query",
        ParamIn::Header => "header",
    }
}

fn describe(s: &SecurityScheme) -> String {
    match s {
        SecurityScheme::Oauth2AuthCode { .. } => "OAuth2 authorization code".into(),
        SecurityScheme::Oauth2ClientCredentials { token_url, .. } => {
            format!("OAuth2 client credentials (token endpoint {token_url})")
        }
        SecurityScheme::ApiKey { location, name } => {
            format!("API key in the {} {}", name, loc(*location))
        }
        SecurityScheme::Bearer => "HTTP bearer token".into(),
        SecurityScheme::Basic => "HTTP basic credentials".into(),
        SecurityScheme::Other { kind } => format!("{kind} (not set up automatically)"),
    }
}

pub fn detect(p: &ParsedSpec) -> AuthDetection {
    // Per person wins when the spec offers it, even beside a key.
    if let Some(SecurityScheme::Oauth2AuthCode {
        authorize_url,
        token_url,
        scopes,
    }) = p
        .security
        .iter()
        .find(|s| matches!(s, SecurityScheme::Oauth2AuthCode { .. }))
    {
        let others: Vec<String> = p
            .security
            .iter()
            .filter(|s| !matches!(s, SecurityScheme::Oauth2AuthCode { .. }))
            .map(describe)
            .collect();
        let mut summary = "OAuth2 authorization code: each person signs in".to_string();
        if !others.is_empty() {
            summary.push_str(&format!(
                "; the spec also offers {}, preferring the authorization-code flow",
                others.join(", ")
            ));
        }
        return AuthDetection::Oauth2AuthCode {
            authorize_url: authorize_url.clone(),
            token_url: token_url.clone(),
            scopes: scopes.clone(),
            summary,
        };
    }
    if p.security.is_empty() {
        return AuthDetection::None {
            summary: "the spec declares no authentication".into(),
        };
    }
    let parts: Vec<String> = p.security.iter().map(describe).collect();
    AuthDetection::ServiceCredential {
        summary: format!(
            "shared credential, needs admin approval: {}",
            parts.join("; ")
        ),
    }
}

fn text(v: &Value, key: &str) -> String {
    v.get(key).and_then(Value::as_str).unwrap_or("").to_string()
}

fn flow_scopes(v: &Value) -> Vec<String> {
    v.get("scopes")
        .and_then(Value::as_object)
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default()
}

/// What to ask for: the scopes the spec's requirements name (those this flow declares, when it declares any), else
/// every scope the flow declares.
fn pick_scopes(declared: Vec<String>, required: Option<&BTreeSet<String>>) -> Vec<String> {
    match required {
        Some(r) if !r.is_empty() => {
            let wanted: Vec<String> = r
                .iter()
                .filter(|s| declared.is_empty() || declared.contains(s))
                .cloned()
                .collect();
            if wanted.is_empty() {
                r.iter().cloned().collect()
            } else {
                wanted
            }
        }
        _ => declared,
    }
}

/// The security schemes a spec uses: those named by a `security` requirement (global or on any operation), or every
/// declared scheme when the spec states no requirement at all. An explicit empty `security: []` everywhere means none.
pub(crate) fn collect(cx: &Cx) -> Result<Vec<SecurityScheme>> {
    let defs = if cx.v2 {
        cx.doc.get("securityDefinitions")
    } else {
        cx.doc.pointer("/components/securitySchemes")
    };
    let Some(defs) = defs.and_then(Value::as_object) else {
        return Ok(Vec::new());
    };

    let mut stated = false;
    let mut used: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut gather = |v: Option<&Value>| {
        if let Some(arr) = v.and_then(Value::as_array) {
            stated = true;
            for req in arr.iter().filter_map(Value::as_object) {
                for (name, scopes) in req {
                    let e = used.entry(name.clone()).or_default();
                    if let Some(sc) = scopes.as_array() {
                        e.extend(sc.iter().filter_map(Value::as_str).map(str::to_string));
                    }
                }
            }
        }
    };
    gather(cx.doc.get("security"));
    if let Some(paths) = cx.doc.get("paths").and_then(Value::as_object) {
        for item in paths.values().filter_map(Value::as_object) {
            for op in item.values().filter_map(Value::as_object) {
                gather(op.get("security"));
            }
        }
    }

    let mut out: Vec<SecurityScheme> = Vec::new();
    for (name, def) in defs {
        if stated && !used.contains_key(name) {
            continue;
        }
        let Some(def) = cx.deref(def)? else { continue };
        let required = used.get(name);
        let kind = def.get("type").and_then(Value::as_str).unwrap_or("");
        let mut add = |s: SecurityScheme| {
            if !out.contains(&s) {
                out.push(s);
            }
        };
        match kind {
            "apiKey" => match def.get("in").and_then(Value::as_str) {
                Some("header") => add(SecurityScheme::ApiKey {
                    location: ParamIn::Header,
                    name: text(def, "name"),
                }),
                Some("query") => add(SecurityScheme::ApiKey {
                    location: ParamIn::Query,
                    name: text(def, "name"),
                }),
                _ => add(SecurityScheme::Other {
                    kind: "API key in a cookie".into(),
                }),
            },
            "basic" => add(SecurityScheme::Basic), // Swagger 2.0
            "http" => match text(def, "scheme").to_ascii_lowercase().as_str() {
                "bearer" => add(SecurityScheme::Bearer),
                "basic" => add(SecurityScheme::Basic),
                other => add(SecurityScheme::Other {
                    kind: format!("HTTP {other} authentication"),
                }),
            },
            "oauth2" if cx.v2 => {
                let scopes = pick_scopes(flow_scopes(def), required);
                match text(def, "flow").as_str() {
                    "accessCode" => add(SecurityScheme::Oauth2AuthCode {
                        authorize_url: text(def, "authorizationUrl"),
                        token_url: text(def, "tokenUrl"),
                        scopes,
                    }),
                    "application" => add(SecurityScheme::Oauth2ClientCredentials {
                        token_url: text(def, "tokenUrl"),
                        scopes,
                    }),
                    other => add(SecurityScheme::Other {
                        kind: format!("OAuth2 {other} flow"),
                    }),
                }
            }
            "oauth2" => {
                if let Some(flows) = def.get("flows").and_then(Value::as_object) {
                    for (flow, f) in flows {
                        let scopes = pick_scopes(flow_scopes(f), required);
                        match flow.as_str() {
                            "authorizationCode" => add(SecurityScheme::Oauth2AuthCode {
                                authorize_url: text(f, "authorizationUrl"),
                                token_url: text(f, "tokenUrl"),
                                scopes,
                            }),
                            "clientCredentials" => add(SecurityScheme::Oauth2ClientCredentials {
                                token_url: text(f, "tokenUrl"),
                                scopes,
                            }),
                            other => add(SecurityScheme::Other {
                                kind: format!("OAuth2 {other} flow"),
                            }),
                        }
                    }
                }
            }
            "openIdConnect" => add(SecurityScheme::Other {
                kind: "OpenID Connect".into(),
            }),
            "mutualTLS" => add(SecurityScheme::Other {
                kind: "mutual TLS".into(),
            }),
            other => add(SecurityScheme::Other {
                kind: format!("{other} authentication"),
            }),
        }
    }
    Ok(out)
}
