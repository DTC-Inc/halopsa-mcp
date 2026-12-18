use hmcp_spec::*;
use serde_json::{json, Value};

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn op<'a>(p: &'a ParsedSpec, id: &str) -> &'a Operation {
    p.operations
        .iter()
        .find(|o| o.operation_id == id)
        .unwrap_or_else(|| {
            panic!(
                "no operation {id}: {:?}",
                p.operations
                    .iter()
                    .map(|o| &o.operation_id)
                    .collect::<Vec<_>>()
            )
        })
}

fn decl_all(p: &ParsedSpec) -> String {
    let refs: Vec<&Operation> = p.operations.iter().collect();
    declarations("api", &refs)
}

// ---------- parse: OpenAPI 3.0 ----------

#[test]
fn ticketing_30_parses_to_exact_operations() {
    let p = parse(&fixture("ticketing_30.json")).unwrap();
    assert_eq!(
        (p.title.as_str(), p.version.as_str()),
        ("Ticketing", "1.4.0")
    );
    // Server variables take their defaults.
    assert_eq!(p.servers, vec!["https://acme.example.test/api/v2"]);
    let ids: Vec<(&str, &str, &str)> = p
        .operations
        .iter()
        .map(|o| (o.operation_id.as_str(), o.method.as_str(), o.path.as_str()))
        .collect();
    assert_eq!(
        ids,
        vec![
            ("searchTickets", "POST", "/search"), // "search.tickets" made an identifier
            ("listTickets", "GET", "/tickets"),
            ("createTicket", "POST", "/tickets"),
            ("getTicket", "GET", "/tickets/{id}"),
            ("getTicket2", "DELETE", "/tickets/{id}"), // the duplicate id got a suffix
            ("getTicketsByIdNotes", "GET", "/tickets/{id}/notes"), // derived: no operationId
            ("postTicketsByIdNotes", "POST", "/tickets/{id}/notes"),
        ]
    );
    let unique: std::collections::HashSet<_> = ids.iter().map(|i| i.0).collect();
    assert_eq!(unique.len(), ids.len());
}

#[test]
fn read_only_follows_the_method_alone() {
    let p = parse(&fixture("ticketing_30.json")).unwrap();
    assert!(op(&p, "listTickets").read_only);
    assert!(op(&p, "getTicket").read_only);
    assert!(!op(&p, "createTicket").read_only);
    assert!(!op(&p, "getTicket2").read_only); // DELETE
                                              // A POST named "search" is still a write.
    assert!(!op(&p, "searchTickets").read_only);
}

#[test]
fn parameters_merge_override_and_drop_what_cannot_be_called() {
    let p = parse(&fixture("ticketing_30.json")).unwrap();
    let list = op(&p, "listTickets");
    let seen: Vec<(&str, ParamIn, bool)> = list
        .params
        .iter()
        .map(|x| (x.name.as_str(), x.location, x.required))
        .collect();
    // Cookie parameter dropped; query sorted by name; header kept (declarations leave it out).
    assert_eq!(
        seen,
        vec![
            ("limit", ParamIn::Query, true),
            ("status", ParamIn::Query, false),
            ("X-Trace", ParamIn::Header, false)
        ]
    );
    assert_eq!(
        list.params[1].schema,
        json!({"type": "string", "enum": ["open", "closed", "on hold"], "description": "Filter by status"})
    );

    // Path-item parameters (a $ref to components/parameters, and `expand`) reach each operation; the operation's own `expand` replaces the path-level one.
    let get = op(&p, "getTicket");
    let seen: Vec<(&str, ParamIn, bool)> = get
        .params
        .iter()
        .map(|x| (x.name.as_str(), x.location, x.required))
        .collect();
    assert_eq!(
        seen,
        vec![
            ("id", ParamIn::Path, true),
            ("expand", ParamIn::Query, true)
        ]
    );
    assert_eq!(get.params[1].schema["type"], "boolean");
    let del = op(&p, "getTicket2");
    assert_eq!(del.params[1].schema["type"], "string");
    assert!(!del.params[1].required);
}

#[test]
fn request_body_and_response_schemas() {
    let p = parse(&fixture("ticketing_30.json")).unwrap();
    let create = op(&p, "createTicket");
    assert!(create.body_required);
    let body = create.body.as_ref().unwrap();
    assert_eq!(body["allOf"].as_array().unwrap().len(), 2);
    assert_eq!(
        body["allOf"][1]["properties"]["priority"]["enum"],
        json!([1, 2, 3])
    );
    assert!(!op(&p, "postTicketsByIdNotes").body_required);

    // The lowest 2xx with a JSON body wins (200 over 201); a 204 gives no schema; the example is gone.
    let list = op(&p, "listTickets");
    assert_eq!(list.response.as_ref().unwrap()["type"], "array");
    assert!(!serde_json::to_string(&list.response)
        .unwrap()
        .contains("example"));
    assert!(op(&p, "getTicket2").response.is_none());
    assert_eq!(
        op(&p, "createTicket").response.as_ref().unwrap()["required"],
        json!(["id", "status"])
    );
}

#[test]
fn ref_cycles_are_cut_with_a_named_placeholder() {
    let p = parse(&fixture("ticketing_30.json")).unwrap();
    let t = op(&p, "getTicket").response.as_ref().unwrap();
    // Ticket -> parent -> Ticket is cut at the second Ticket, by name.
    assert_eq!(t["properties"]["parent"], json!({"x-dtc-ref": "Ticket"}));
    // Ticket -> notes -> Note -> ticket -> Ticket is cut too, while the first Note and Ticket expand.
    assert_eq!(
        t["properties"]["notes"]["items"]["properties"]["ticket"]["x-dtc-ref"],
        "Ticket"
    );
    assert_eq!(
        t["properties"]["notes"]["items"]["properties"]["text"]["type"],
        "string"
    );
    // Entering from the other side expands Ticket once, inside Note, and cuts Note.
    let n = op(&p, "getTicketsByIdNotes").response.as_ref().unwrap();
    assert_eq!(
        n["items"]["properties"]["ticket"]["properties"]["notes"]["items"]["x-dtc-ref"],
        "Note"
    );
}

#[test]
fn remote_refs_are_refused_and_dangling_local_refs_are_placeholders() {
    let remote = json!({"openapi": "3.0.0", "info": {"title": "x", "version": "1"}, "paths": {"/a": {"get": {"responses": {"200": {"description": "ok", "content": {"application/json": {"schema": {"$ref": "https://evil.example.test/s.json#/X"}}}}}}}}});
    let err = parse(remote.to_string().as_bytes())
        .unwrap_err()
        .to_string();
    assert!(err.contains("remote $ref"), "{err}");
    let file = json!({"openapi": "3.0.0", "info": {"title": "x", "version": "1"}, "paths": {"/a": {"get": {"parameters": [{"$ref": "other.yaml#/p"}], "responses": {}}}}});
    assert!(parse(file.to_string().as_bytes())
        .unwrap_err()
        .to_string()
        .contains("remote $ref"));

    let dangling = json!({"openapi": "3.0.0", "info": {"title": "x", "version": "1"}, "paths": {"/a": {"get": {"responses": {"200": {"description": "ok", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Missing"}}}}}}}}});
    let p = parse(dangling.to_string().as_bytes()).unwrap();
    assert_eq!(
        p.operations[0].response.as_ref().unwrap()["x-dtc-ref"],
        "Missing"
    );
}

#[test]
fn json_pointer_escapes_in_refs_resolve() {
    let d = json!({"openapi": "3.0.0", "info": {"title": "x", "version": "1"},
        "paths": {"/a": {"get": {"responses": {"200": {"description": "ok", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/a~1b%20c"}}}}}}}},
        "components": {"schemas": {"a/b c": {"type": "string", "example": "no"}}}});
    let p = parse(d.to_string().as_bytes()).unwrap();
    assert_eq!(p.operations[0].response, Some(json!({"type": "string"})));
}

// ---------- parse: 3.1, 2.0, YAML ----------

#[test]
fn openapi_31_with_type_arrays_const_and_relative_servers() {
    let p = parse(&fixture("ticketing_31.json")).unwrap();
    assert_eq!(p.servers, vec!["/relative/base"]);
    let o = op(&p, "getItem"); // "get-item" cleaned
    let r = o.response.as_ref().unwrap(); // application/vnd.api+json picked, "2XX" counted
    assert_eq!(r["properties"]["kind"], json!({"const": "item"}));
    assert_eq!(r["properties"]["label"]["type"], json!(["string", "null"]));
    assert_eq!(o.params[0].name, "item-id");
}

#[test]
fn swagger_20_yaml_with_integer_response_keys_and_body_param() {
    let p = parse(&fixture("legacy_20.yaml")).unwrap();
    assert_eq!(
        (p.title.as_str(), p.version.as_str()),
        ("Legacy Inventory", "3")
    );
    assert_eq!(
        p.servers,
        vec!["https://inv.example.test/v3", "http://inv.example.test/v3"]
    );
    let list = op(&p, "devices_list");
    let seen: Vec<(&str, bool)> = list
        .params
        .iter()
        .map(|x| (x.name.as_str(), x.required))
        .collect();
    assert_eq!(seen, vec![("kinds", false), ("site", true)]);
    assert_eq!(
        list.params[0].schema,
        json!({"type": "array", "items": {"type": "string", "enum": ["laptop", "phone"]}})
    );
    let post = op(&p, "postDevices");
    assert!(post.body_required);
    assert_eq!(post.body.as_ref().unwrap()["required"], json!(["name"]));
    assert_eq!(
        post.body.as_ref().unwrap()["properties"]["owner"]["nullable"],
        true
    ); // x-nullable
    assert!(post.params.is_empty()); // formData dropped
                                     // "200" beats 201.
    assert_eq!(
        post.response.as_ref().unwrap()["properties"]["id"]["type"],
        "string"
    );
    // Recursion through definitions is cut.
    assert_eq!(
        list.response.as_ref().unwrap()["items"]["properties"]["parts"]["items"]["x-dtc-ref"],
        "Device"
    );
}

#[test]
fn json_and_yaml_give_the_same_result_and_a_bom_is_fine() {
    let json_doc = r#"{"openapi":"3.0.0","info":{"title":"T","version":"1"},"paths":{"/a":{"get":{"summary":"A","responses":{"200":{"description":"ok"}}}}}}"#;
    let yaml_doc = "openapi: 3.0.0\ninfo:\n  title: T\n  version: '1'\npaths:\n  /a:\n    get:\n      summary: A\n      responses:\n        200:\n          description: ok\n";
    let a = serde_json::to_value(parse(json_doc.as_bytes()).unwrap()).unwrap();
    let b = serde_json::to_value(parse(yaml_doc.as_bytes()).unwrap()).unwrap();
    assert_eq!(a, b);
    let mut bom = vec![0xEF, 0xBB, 0xBF];
    bom.extend_from_slice(json_doc.as_bytes());
    assert_eq!(serde_json::to_value(parse(&bom).unwrap()).unwrap(), a);
}

#[test]
fn not_a_spec_is_an_error() {
    assert!(parse(b"{}")
        .unwrap_err()
        .to_string()
        .contains("not an OpenAPI"));
    assert!(parse(b"hello: [").is_err());
    assert!(parse(b"\xff\xfe").is_err());
    assert!(parse(br#"{"swagger":"1.2"}"#).is_err());
}

#[test]
fn a_yaml_alias_bomb_is_refused_before_it_expands() {
    // Each level refers to the previous one ten times: 10^9 nodes if followed.
    let mut y = String::from("openapi: 3.0.0\ninfo: {title: T, version: '1'}\nbomb:\n  l0: &l0 [a, a, a, a, a, a, a, a, a, a]\n");
    for i in 1..9 {
        let refs = vec![format!("*l{}", i - 1); 10].join(", ");
        y.push_str(&format!("  l{i}: &l{i} [{refs}]\n"));
    }
    let err = parse(y.as_bytes()).unwrap_err().to_string();
    assert!(err.contains("alias"), "{err}");
    // A document using a couple of aliases normally is fine.
    let ok = "openapi: 3.0.0\ninfo: {title: T, version: '1'}\npaths: {}\nx-common: &c {a: 1}\nx-other: *c\n";
    assert!(parse(ok.as_bytes()).is_ok());
}

#[test]
fn operation_ids_are_unique_stable_identifiers() {
    let d = json!({"openapi": "3.0.0", "info": {"title": "x", "version": "1"}, "paths": {
        "/a": {"get": {"operationId": "x"}, "post": {"operationId": "x"}, "put": {"operationId": "x2"}},
        "/b/{id}": {"get": {"operationId": "123-start"}, "delete": {}},
        "/": {"get": {}}
    }});
    let p = parse(d.to_string().as_bytes()).unwrap();
    let ids: Vec<&str> = p
        .operations
        .iter()
        .map(|o| o.operation_id.as_str())
        .collect();
    // Methods go get, put, post: "x" (GET) keeps its id, "x2" is the PUT's own, and the POST's duplicate "x" skips x2 to become x3.
    assert_eq!(
        ids,
        vec!["getRoot", "x", "x2", "x3", "op123Start", "deleteBById"]
    );
    assert_eq!(
        (
            p.operations[2].method.as_str(),
            p.operations[3].method.as_str()
        ),
        ("PUT", "POST")
    );
    // Same input, same output.
    let again = parse(d.to_string().as_bytes()).unwrap();
    assert_eq!(
        ids,
        again
            .operations
            .iter()
            .map(|o| o.operation_id.as_str())
            .collect::<Vec<_>>()
    );
}

// ---------- auth detection ----------

#[test]
fn authorization_code_is_preferred_over_a_key_and_says_so() {
    let p = parse(&fixture("ticketing_30.json")).unwrap();
    // `unused` basic is not in any security requirement, so it is not counted.
    assert_eq!(p.security.len(), 3);
    match detect_auth(&p) {
        AuthDetection::Oauth2AuthCode {
            authorize_url,
            token_url,
            scopes,
            summary,
        } => {
            assert_eq!(authorize_url, "https://auth.example.test/authorize");
            assert_eq!(token_url, "https://auth.example.test/token");
            assert_eq!(scopes, vec!["tickets.read", "tickets.write"]);
            assert!(
                summary.contains("preferring the authorization-code flow")
                    && summary.contains("X-Api-Key"),
                "{summary}"
            );
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn swagger_access_code_flow_is_per_person() {
    let p = parse(&fixture("legacy_20.yaml")).unwrap();
    assert!(
        matches!(detect_auth(&p), AuthDetection::Oauth2AuthCode { ref scopes, .. } if scopes == &vec!["inventory".to_string()])
    );
}

#[test]
fn a_key_only_spec_is_a_service_credential() {
    let p = parse(&fixture("keyonly_30.yaml")).unwrap();
    assert_eq!(
        p.security,
        vec![SecurityScheme::ApiKey {
            location: ParamIn::Header,
            name: "X-API-Key".into()
        }]
    );
    assert_eq!(
        detect_auth(&p),
        AuthDetection::ServiceCredential {
            summary: "shared credential, needs admin approval: API key in the X-API-Key header"
                .into()
        }
    );
}

fn auth_for(schemes: Value, security: Value) -> AuthDetection {
    let d = json!({"openapi": "3.0.0", "info": {"title": "x", "version": "1"}, "security": security, "paths": {}, "components": {"securitySchemes": schemes}});
    detect_auth(&parse(d.to_string().as_bytes()).unwrap())
}

#[test]
fn bearer_basic_client_credentials_and_other_are_service_credentials() {
    let a = auth_for(
        json!({"b": {"type": "http", "scheme": "bearer"}}),
        json!([{"b": []}]),
    );
    assert_eq!(
        a,
        AuthDetection::ServiceCredential {
            summary: "shared credential, needs admin approval: HTTP bearer token".into()
        }
    );
    let a = auth_for(
        json!({"b": {"type": "http", "scheme": "basic"}}),
        json!([{"b": []}]),
    );
    assert!(
        matches!(a, AuthDetection::ServiceCredential { ref summary } if summary.contains("basic"))
    );
    let a = auth_for(
        json!({"c": {"type": "oauth2", "flows": {"clientCredentials": {"tokenUrl": "https://t.example.test/token", "scopes": {}}}}}),
        json!([{"c": []}]),
    );
    assert!(
        matches!(a, AuthDetection::ServiceCredential { ref summary } if summary.contains("client credentials") && summary.contains("t.example.test"))
    );
    let a = auth_for(
        json!({"p": {"type": "oauth2", "flows": {"password": {"tokenUrl": "https://t.example.test/token", "scopes": {}}}}}),
        json!([{"p": []}]),
    );
    assert!(
        matches!(a, AuthDetection::ServiceCredential { ref summary } if summary.contains("password flow"))
    );
    let a = auth_for(
        json!({"k": {"type": "apiKey", "in": "cookie", "name": "s"}}),
        json!([{"k": []}]),
    );
    assert!(
        matches!(a, AuthDetection::ServiceCredential { ref summary } if summary.contains("cookie"))
    );
}

#[test]
fn no_schemes_or_an_empty_security_requirement_is_none() {
    let d = json!({"openapi": "3.0.0", "info": {"title": "x", "version": "1"}, "paths": {}});
    assert!(matches!(
        detect_auth(&parse(d.to_string().as_bytes()).unwrap()),
        AuthDetection::None { .. }
    ));
    // Declared, but `security: []` says the API is open.
    assert!(matches!(
        auth_for(
            json!({"k": {"type": "apiKey", "in": "header", "name": "K"}}),
            json!([])
        ),
        AuthDetection::None { .. }
    ));
    // Declared and no `security` anywhere: counted as used.
    let d = json!({"openapi": "3.0.0", "info": {"title": "x", "version": "1"}, "paths": {}, "components": {"securitySchemes": {"k": {"type": "apiKey", "in": "header", "name": "K"}}}});
    assert!(matches!(
        detect_auth(&parse(d.to_string().as_bytes()).unwrap()),
        AuthDetection::ServiceCredential { .. }
    ));
}

#[test]
fn per_operation_security_counts() {
    let d = json!({"openapi": "3.0.0", "info": {"title": "x", "version": "1"},
        "paths": {"/a": {"get": {"security": [{"o": ["s1"]}]}}},
        "components": {"securitySchemes": {"o": {"type": "oauth2", "flows": {"authorizationCode": {"authorizationUrl": "https://a.example.test/a", "tokenUrl": "https://a.example.test/t", "scopes": {"s1": "", "s2": ""}}}}, "k": {"type": "apiKey", "in": "header", "name": "K"}}}});
    let p = parse(d.to_string().as_bytes()).unwrap();
    // Only the scheme an operation names counts, with only the scope it asks for.
    assert_eq!(
        p.security,
        vec![SecurityScheme::Oauth2AuthCode {
            authorize_url: "https://a.example.test/a".into(),
            token_url: "https://a.example.test/t".into(),
            scopes: vec!["s1".into()]
        }]
    );
}

// ---------- declarations ----------

#[test]
fn declarations_for_a_key_only_spec_are_exact() {
    let p = parse(&fixture("keyonly_30.yaml")).unwrap();
    assert_eq!(decl_all(&p), "declare const dtc: {\n  api: {\n    /** Ping */\n    getPing(): Promise<unknown>;\n  };\n};\n");
}

#[test]
fn declarations_for_31_are_exact() {
    let p = parse(&fixture("ticketing_31.json")).unwrap();
    assert_eq!(
        decl_all(&p),
        "declare const dtc: {\n  api: {\n    /** Get an item */\n    getItem(args: {\n      \"item-id\": string;\n    }): Promise<{ kind: \"item\"; label?: string | null; pair?: [string, number]; \"weird key\"?: boolean; [key: string]: unknown }>;\n  };\n};\n"
    );
}

#[test]
fn declarations_merge_params_and_body_and_mark_required_and_writes() {
    let p = parse(&fixture("ticketing_30.json")).unwrap();
    let d = decl_all(&p);
    // Required query, enum union, description as a doc comment, header left out.
    assert!(d.contains("    /** List tickets */\n    listTickets(args: {\n      limit: number;\n      /** Filter by status */\n      status?: \"open\" | \"closed\" | \"on hold\";\n    }): Promise<Array<{"), "{d}");
    assert!(!d.contains("X-Trace") && !d.contains("session"));
    // Body fields merge into args, allOf flattened, a required body field required, enum and format right.
    assert!(d.contains("    /** Create a ticket @write */\n    createTicket(args: {\n      due?: string;\n      priority?: 1 | 2 | 3;\n      summary: string;\n    })"), "{d}");
    // Path param required, a name collision (`id` in the body) puts the whole body under `body`, optional because the body is.
    assert!(d.contains("    /** Add a note @write */\n    postTicketsByIdNotes(args: {\n      /** Ticket id */\n      id: number;\n      body?: { id?: string; text: string };\n    }): Promise<unknown>;"), "{d}");
    // A oneOf body is not mergeable: nested, a union; all-optional args make `args` optional.
    assert!(d.contains("    searchTickets(args?: {\n      body?: { q?: string } | string;\n    }): Promise<unknown>;"), "{d}");
    // Nullable, index signature, cycle placeholder in a response.
    assert!(d.contains("summary?: string | null"));
    assert!(d.contains("custom?: { [key: string]: string }"));
    assert!(d.contains("parent?: unknown /* Ticket */"));
    // Sorted by operation id.
    let order: Vec<usize> = [
        "createTicket(",
        "getTicket(",
        "getTicket2(",
        "getTicketsByIdNotes(",
        "listTickets(",
        "postTicketsByIdNotes(",
        "searchTickets(",
    ]
    .iter()
    .map(|n| d.find(n).unwrap())
    .collect();
    assert!(order.windows(2).all(|w| w[0] < w[1]), "{order:?}");
}

#[test]
fn body_placement_rule_is_shared() {
    let p = parse(&fixture("ticketing_30.json")).unwrap();
    assert_eq!(
        body_placement(op(&p, "createTicket")),
        BodyPlacement::Merged(vec!["due".into(), "priority".into(), "summary".into()])
    );
    assert_eq!(
        body_placement(op(&p, "postTicketsByIdNotes")),
        BodyPlacement::Nested
    );
    assert_eq!(
        body_placement(op(&p, "searchTickets")),
        BodyPlacement::Nested
    );
    assert_eq!(body_placement(op(&p, "listTickets")), BodyPlacement::None);
}

#[test]
fn declarations_are_deterministic_whatever_the_input_order() {
    let p = parse(&fixture("ticketing_30.json")).unwrap();
    let forward: Vec<&Operation> = p.operations.iter().collect();
    let backward: Vec<&Operation> = p.operations.iter().rev().collect();
    assert_eq!(
        declarations("halo", &forward),
        declarations("halo", &backward)
    );
    assert_eq!(
        declarations("halo", &forward),
        declarations("halo", &forward)
    );
}

#[test]
fn types_cover_the_schema_shapes() {
    let mut o = parse(&fixture("keyonly_30.yaml"))
        .unwrap()
        .operations
        .remove(0);
    o.operation_id = "shapes".into();
    o.response = Some(json!({
        "type": "object",
        "required": ["a"],
        "properties": {
            "a": {"anyOf": [{"type": "string"}, {"type": "integer"}, {"type": "array", "items": {"oneOf": [{"type": "boolean"}, {"type": "null"}]}}]},
            "b": {"allOf": [{"type": "object", "properties": {"x": {"type": "string"}}}, {"type": "object", "properties": {"y": {"type": "number"}}}]},
            "c": {"type": "string", "enum": ["a\"b", "c"], "nullable": true},
            "d": {"type": "object", "additionalProperties": {"type": "integer"}},
            "e": {"type": "object"},
            "f": {"type": "array"},
            "g": {"allOf": [{"x-dtc-ref": "Base"}], "properties": {"own": {"type": "string"}}},
            "h": {"oneOf": [{"type": "string"}, {"type": "number"}], "nullable": true},
            "i": {"enum": [1, "two", null, true]},
            "j": {}
        }
    }));
    let d = declarations("x-api", &[&o]);
    let line = d.lines().find(|l| l.contains("shapes()")).unwrap();
    assert!(d.contains("\"x-api\": {"), "{d}");
    for want in [
        "a: string | number | Array<boolean | null>",
        "b?: { x?: string } & { y?: number }",
        "c?: \"a\\\"b\" | \"c\" | null",
        "d?: { [key: string]: number }",
        "e?: Record<string, unknown>",
        "f?: Array<unknown>",
        "g?: unknown /* Base */ & { own?: string }",
        "h?: string | number | null",
        "i?: 1 | \"two\" | null | true",
        "j?: unknown",
    ] {
        assert!(line.contains(want), "missing `{want}` in {line}");
    }
}

#[test]
fn a_union_inside_an_intersection_is_parenthesized() {
    let mut o = parse(&fixture("keyonly_30.yaml"))
        .unwrap()
        .operations
        .remove(0);
    o.response = Some(
        json!({"allOf": [{"oneOf": [{"type": "string"}, {"type": "number"}]}, {"type": "object", "properties": {"k": {"type": "string"}}}]}),
    );
    assert!(declarations("api", &[&o]).contains("Promise<(string | number) & { k?: string }>"));
}

#[test]
fn doc_comments_cannot_close_themselves() {
    let mut o = parse(&fixture("keyonly_30.yaml"))
        .unwrap()
        .operations
        .remove(0);
    o.summary = "Ends */ early\nand has a newline".into();
    let d = declarations("api", &[&o]);
    assert!(d.contains("/** Ends * / early and has a newline */"), "{d}");
}

// ---------- declarations are valid TypeScript ----------

/// Brackets, braces, parens and angle brackets balance outside strings and comments, and every statement ends properly.
fn structurally_valid(ts: &str) -> Result<(), String> {
    let b: Vec<char> = ts.chars().collect();
    let mut stack: Vec<char> = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            '"' => {
                i += 1;
                while i < b.len() && b[i] != '"' {
                    if b[i] == '\\' {
                        i += 1;
                    }
                    i += 1;
                }
            }
            '/' if b.get(i + 1) == Some(&'*') => {
                i += 2;
                while i + 1 < b.len() && !(b[i] == '*' && b[i + 1] == '/') {
                    i += 1;
                }
                i += 1;
            }
            c @ ('(' | '[' | '{' | '<') => stack.push(c),
            c @ (')' | ']' | '}' | '>') => {
                let want = match c {
                    ')' => '(',
                    ']' => '[',
                    '}' => '{',
                    _ => '<',
                };
                if stack.pop() != Some(want) {
                    return Err(format!("unbalanced {c} at {i}"));
                }
            }
            _ => {}
        }
        i += 1;
    }
    if stack.is_empty() {
        Ok(())
    } else {
        Err(format!("unclosed {stack:?}"))
    }
}

fn all_fixture_declarations() -> Vec<(String, String)> {
    [
        "ticketing_30.json",
        "ticketing_31.json",
        "legacy_20.yaml",
        "keyonly_30.yaml",
    ]
    .iter()
    .map(|f| (f.to_string(), decl_all(&parse(&fixture(f)).unwrap())))
    .collect()
}

#[test]
fn declarations_are_structurally_valid() {
    for (f, d) in all_fixture_declarations() {
        structurally_valid(&d).unwrap_or_else(|e| panic!("{f}: {e}\n{d}"));
    }
    assert!(structurally_valid("declare const x: { a: (string;").is_err());
}

/// Feeds the declarations through TypeScript when a compiler is reachable offline: `DTCMCP_TSC` (the path of a `tsc`
/// script, run with bun or node), else bun's own TypeScript parser (`bun build`, which checks syntax, not types).
/// Says which one ran; when neither is installed it reports that and relies on the structural test above.
#[test]
fn declarations_parse_as_typescript_when_a_toolchain_is_present() {
    use std::process::Command;
    let dir = std::env::temp_dir().join(format!("hmcp-spec-ts-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut ran = false;
    for (f, d) in all_fixture_declarations() {
        let file = dir.join(format!("{f}.ts"));
        std::fs::write(&file, format!("{d}\nexport {{}};\n")).unwrap();
        let out = if let Ok(tsc) = std::env::var("DTCMCP_TSC") {
            let runner = if Command::new("bun").arg("--version").output().is_ok() {
                "bun"
            } else {
                "node"
            };
            Command::new(runner)
                .arg(tsc)
                .args(["--noEmit", "--strict", "--target", "es2022"])
                .arg(&file)
                .output()
        } else {
            Command::new("bun")
                .args(["build", "--no-bundle"])
                .arg(&file)
                .output()
        };
        match out {
            Ok(o) => {
                ran = true;
                assert!(
                    o.status.success(),
                    "{f}: {}{}",
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr)
                );
            }
            Err(_) => break,
        }
    }
    if !ran {
        eprintln!("no bun/tsc on this machine: the TypeScript syntax check was structural only");
    }
    let _ = std::fs::remove_dir_all(&dir);
    // The checker itself must be able to fail, or a pass means nothing.
    if ran {
        let bad = dir.join("bad.ts");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            &bad,
            "declare const dtc: { a: { f(args: { x: }): Promise<; } };\n",
        )
        .unwrap();
        let out = if let Ok(tsc) = std::env::var("DTCMCP_TSC") {
            let runner = if Command::new("bun").arg("--version").output().is_ok() {
                "bun"
            } else {
                "node"
            };
            Command::new(runner)
                .arg(tsc)
                .args(["--noEmit"])
                .arg(&bad)
                .output()
                .unwrap()
        } else {
            Command::new("bun")
                .args(["build", "--no-bundle"])
                .arg(&bad)
                .output()
                .unwrap()
        };
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            !out.status.success(),
            "the TypeScript checker accepted garbage, so its passes prove nothing"
        );
    }
}

// ---------- search ----------

fn search_fixture() -> Vec<Operation> {
    parse(&fixture("ticketing_30.json")).unwrap().operations
}

#[test]
fn search_ranks_by_id_summary_tags_and_path() {
    let ops = search_fixture();
    let names = |q: &str, limit: usize| {
        search_operations(&ops, q, limit)
            .into_iter()
            .map(|i| ops[i].operation_id.clone())
            .collect::<Vec<_>>()
    };
    // "notes" matches the two operations on the notes path, and nothing else.
    assert_eq!(
        names("notes", 10),
        vec!["getTicketsByIdNotes", "postTicketsByIdNotes"]
    );
    // A plural folds to the singular; "add a note" finds the one summarized "Add a note" first.
    assert_eq!(names("add a note", 10)[0], "postTicketsByIdNotes");
    assert_eq!(names("create ticket", 3)[0], "createTicket");
    // camelCase ids split: "list" finds listTickets.
    assert_eq!(names("list", 10)[0], "listTickets");
    assert_eq!(names("getTicket", 2)[0], "getTicket");
    // Limit holds; a word nothing has returns nothing.
    assert_eq!(names("ticket", 2).len(), 2);
    assert!(names("zebra", 10).is_empty());
    assert!(search_operations(&ops, "ticket", 0).is_empty());
}

#[test]
fn search_is_deterministic_and_ties_break_by_operation_id() {
    let ops = search_fixture();
    let a = search_operations(&ops, "ticket", 20);
    assert_eq!(a, search_operations(&ops, "ticket", 20));
    // Operations with identical text tie and come out in id order.
    let mut twin = ops[0].clone();
    let mut other = ops[0].clone();
    twin.operation_id = "zzz".into();
    other.operation_id = "aaa".into();
    let both = vec![twin, other];
    assert_eq!(
        search_operations(&both, &both[0].summary.clone(), 5),
        vec![1, 0]
    );
}

#[test]
fn an_empty_query_lists_by_operation_id() {
    let ops = search_fixture();
    let got: Vec<&str> = search_operations(&ops, "  ", 3)
        .into_iter()
        .map(|i| ops[i].operation_id.as_str())
        .collect();
    assert_eq!(got, vec!["createTicket", "getTicket", "getTicket2"]);
}

// ---------- big specs ----------

/// A generated spec shaped like Microsoft Graph's problem: thousands of operations over entity schemas that reference
/// each other heavily and in cycles.
fn generated_spec(ops: usize, entities: usize) -> String {
    let mut schemas = serde_json::Map::new();
    for e in 0..entities {
        let mut props = serde_json::Map::new();
        for f in 0..12 {
            props.insert(format!("f{f}"), json!({"type": "string", "description": "A field with a description that is deliberately a little long so that sizes are realistic."}));
        }
        for r in 1..=6 {
            props.insert(format!("rel{r}"), json!({"type": "array", "items": {"$ref": format!("#/components/schemas/E{}", (e * 7 + r * 13) % entities)}}));
        }
        schemas.insert(
            format!("E{e}"),
            json!({"type": "object", "properties": props}),
        );
    }
    let mut paths = serde_json::Map::new();
    for i in 0..ops {
        let e = i % entities;
        paths.insert(
            format!("/e{e}/items{i}/{{id}}"),
            json!({"get": {"operationId": format!("get{i}"), "summary": format!("Get thing {i}"), "tags": [format!("t{}", i % 40)],
                "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}, {"name": "$top", "in": "query", "schema": {"type": "integer"}}],
                "responses": {"200": {"description": "ok", "content": {"application/json": {"schema": {"$ref": format!("#/components/schemas/E{e}")}}}}}},
                "patch": {"operationId": format!("patch{i}"), "requestBody": {"content": {"application/json": {"schema": {"$ref": format!("#/components/schemas/E{e}")}}}}, "responses": {"204": {"description": "ok"}}}}),
        );
    }
    json!({"openapi": "3.0.0", "info": {"title": "Big", "version": "1"}, "paths": paths, "components": {"schemas": schemas}}).to_string()
}

#[test]
fn a_five_thousand_operation_spec_parses_fast_and_bounded() {
    let raw = generated_spec(2500, 400); // 2500 paths x get+patch = 5000 operations
    assert!(
        raw.len() > 1_500_000,
        "the generated spec should be megabytes, not {}",
        raw.len()
    );
    let started = std::time::Instant::now();
    let p = parse(raw.as_bytes()).unwrap();
    let took = started.elapsed();
    assert_eq!(p.operations.len(), 5000);
    // The point of the budget: schema copies per operation stay small however tangled the entities are.
    let biggest = p
        .operations
        .iter()
        .map(|o| {
            o.response
                .iter()
                .chain(o.body.iter())
                .map(|v| v.to_string().len())
                .max()
                .unwrap_or(0)
        })
        .max()
        .unwrap();
    assert!(
        biggest < 120_000,
        "a single operation's schema is {biggest} bytes"
    );
    let total: usize = p
        .operations
        .iter()
        .map(|o| serde_json::to_string(o).unwrap().len())
        .sum();
    eprintln!("5000 operations from {} bytes in {took:?}; normalized size {total} bytes; biggest schema {biggest} bytes", raw.len());
    assert!(total < 400 * 1024 * 1024);
    assert!(
        took < std::time::Duration::from_secs(20),
        "parse took {took:?}"
    );
    // Search and declarations stay quick over the whole thing.
    let started = std::time::Instant::now();
    let hits = search_operations(&p.operations, "get thing 42", 10);
    assert_eq!(p.operations[hits[0]].operation_id, "get42");
    let refs: Vec<&Operation> = hits.iter().map(|i| &p.operations[*i]).collect();
    let d = declarations("big", &refs);
    assert!(d.contains("get42("));
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "search+declarations took {:?}",
        started.elapsed()
    );
}

#[test]
fn a_long_reference_chain_is_cut_at_the_budget_with_a_name() {
    // E0 -> E1 -> ... -> E199, no cycle: the budget, not a cycle, stops the expansion.
    let mut schemas = serde_json::Map::new();
    for i in 0..200 {
        let next = format!("#/components/schemas/E{}", i + 1);
        schemas.insert(format!("E{i}"), json!({"type": "object", "properties": {"id": {"type": "string"}, "next": {"$ref": next}}}));
    }
    let d = json!({"openapi": "3.0.0", "info": {"title": "x", "version": "1"},
        "paths": {"/a": {"get": {"responses": {"200": {"description": "ok", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/E0"}}}}}}}},
        "components": {"schemas": schemas}});
    let p = parse(d.to_string().as_bytes()).unwrap();
    let mut cur = p.operations[0].response.as_ref().unwrap();
    let mut depth = 0;
    while let Some(n) = cur.get("properties").and_then(|p| p.get("next")) {
        cur = n;
        depth += 1;
    }
    assert!(depth > 5 && depth < 60, "expanded {depth} levels");
    assert_eq!(cur["x-dtc-ref"], format!("E{depth}"));
}

#[tokio::test]
async fn the_public_fetch_refuses_a_private_address() {
    let http = reqwest::Client::new();
    let err = fetch(&http, "https://169.254.169.254/latest/meta-data/")
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("not allowed"), "{err}");
}

// ---- Error text never echoes the document -----------------------------------------------------------------------------

/// A parse error reaches an admin as they typed the URL, so it says what kind of failure and where, never a piece of the document:
/// a duplicate key's name, a quoted scalar, a token that sat in a bad line.
#[test]
fn parse_errors_name_the_kind_and_the_place_and_never_the_documents_text() {
    let marker = "SECRET-IN-BODY-9f3a";
    let docs: Vec<(&str, String)> = vec![
        ("duplicate yaml key", format!("openapi: 3.0.0\n{marker}: 1\n{marker}: 2\n")),
        ("yaml syntax", format!("openapi: 3.0.0\ninfo: [unterminated {marker}\n")),
        ("yaml unknown alias", format!("openapi: 3.0.0\ninfo: *{marker}\n")),
        ("yaml tag", format!("openapi: 3.0.0\ninfo: !{marker} x\n")),
        ("yaml tag uri", format!("%TAG !e! tag:{marker}.example,2000:\n---\nopenapi: 3.0.0\ninfo: !e!x y\n")),
        ("yaml directive", format!("%YAML 9.9 {marker}\n---\nopenapi: 3.0.0\n")),
        ("yaml anchor key", format!("&{marker} openapi: 3.0.0\n")),
        ("yaml complex key", format!("? [{marker}]\n: 1\nopenapi: 3.0.0\n")),
        ("yaml deep", format!("openapi: 3.0.0\ninfo: {}{marker}{}\n", "[".repeat(150), "]".repeat(150))),
        ("yaml tab", format!("openapi: 3.0.0\n\t{marker}: x\n")),
        ("yaml bad escape", format!("openapi: 3.0.0\ninfo: \"bad \\q {marker}\"\n")),
        ("json syntax", format!("{{\"openapi\": \"3.0.0\", \"{marker}\" \"x\"}}")),
        ("json trailing", format!("{{\"openapi\": \"3.0.0\"}} {marker}")),
        ("json eof", format!("{{\"openapi\": \"3.0.0\", \"{marker}\": ")),
        ("json control char", format!("{{\"openapi\": \"3.0.0\", \"{marker}\": \"a\u{1}b\"}}")),
        ("remote ref", format!("{{\"openapi\": \"3.0.0\", \"paths\": {{\"/a\": {{\"get\": {{\"responses\": {{\"200\": {{\"$ref\": \"https://{marker}.example/x\"}}}}}}}}}}}}")),
        ("not a spec", format!("{marker}: 1\n")),
        ("version", format!("{{\"swagger\": \"{marker}\"}}")),
    ];
    for (what, d) in docs {
        let e = match parse(d.as_bytes()) {
            Err(e) => e,
            // Some of these are valid YAML (serde_yaml_ng keeps the last of two equal keys): then there is no error text to check.
            Ok(_) if what.contains("yaml") => continue,
            Ok(_) => panic!("{what}: should not parse"),
        };
        for text in [format!("{e}"), format!("{e:#}"), format!("{e:?}")] {
            assert!(
                !text.contains(marker),
                "{what}: the error echoes the document: {text}"
            );
        }
    }
    // Still useful: the kind and the line.
    let e = parse(b"{\n  \"openapi\": \n").unwrap_err().to_string();
    assert!(e.contains("not valid JSON") && e.contains("line 3"), "{e}");
    let e = parse(b"openapi: 3.0.0\ninfo: [oops\n")
        .unwrap_err()
        .to_string();
    assert!(e.contains("not valid YAML") && e.contains("line"), "{e}");
}

// ---------- hostile documents (security review 1, H2) ----------

fn refused_quickly(doc: &[u8], what: &str) -> String {
    let t = std::time::Instant::now();
    let e = parse(doc).expect_err(what).to_string();
    assert!(
        t.elapsed() < std::time::Duration::from_secs(2),
        "{what}: refusing took {:?}",
        t.elapsed()
    );
    e
}

#[test]
fn a_deeply_nested_yaml_document_is_refused_fast() {
    // 100,000 nested flow sequences took the parser about 13 seconds before the depth check.
    let flow = format!(
        "openapi: 3.0.0\ninfo: {{title: T, version: '1'}}\npaths: {{}}\nx: {}1{}\n",
        "[".repeat(100_000),
        "]".repeat(100_000)
    );
    let e = refused_quickly(flow.as_bytes(), "flow nesting");
    assert!(e.contains("nested") || e.contains("not valid"), "{e}");
    // Shallow enough for the scanner to follow, deep enough for the limit: refused for its depth.
    let flow = format!(
        "openapi: 3.0.0\ninfo: {{title: T, version: '1'}}\npaths: {{}}\nx: {}1{}\n",
        "[".repeat(150),
        "]".repeat(150)
    );
    assert!(refused_quickly(flow.as_bytes(), "flow nesting 150").contains("nested"));
    let mut block = String::from("openapi: 3.0.0\ninfo: {title: T, version: '1'}\npaths: {}\nx:\n");
    for i in 0..3000 {
        block.push_str(&" ".repeat(i + 1));
        block.push_str("a:\n");
    }
    let e = refused_quickly(block.as_bytes(), "block nesting");
    assert!(e.contains("nested") || e.contains("not valid"), "{e}");
}

#[test]
fn a_deeply_nested_json_document_is_refused_fast() {
    let json = format!(
        "{{\"openapi\":\"3.0.0\",\"x\":{}1{}}}",
        "[".repeat(100_000),
        "]".repeat(100_000)
    );
    let e = refused_quickly(json.as_bytes(), "json nesting");
    assert!(e.contains("nested") || e.contains("not valid"), "{e}");
}

#[test]
fn nesting_just_inside_the_limit_parses() {
    let mut x = json!(1);
    for _ in 0..(MAX_DEPTH - 6) {
        x = json!([x]);
    }
    let doc = json!({"openapi": "3.0.0", "info": {"title": "x", "version": "1"}, "paths": {}, "x-deep": x});
    assert!(parse(doc.to_string().as_bytes()).is_ok());
    let yaml = format!(
        "openapi: 3.0.0\ninfo: {{title: T, version: '1'}}\npaths: {{}}\nx: {}1{}\n",
        "[".repeat(MAX_DEPTH - 6),
        "]".repeat(MAX_DEPTH - 6)
    );
    assert!(parse(yaml.as_bytes()).is_ok());
}

#[test]
fn a_document_with_too_many_nodes_is_refused_by_the_limit_given() {
    let limits = ParseLimits {
        max_nodes: 1000,
        ..ParseLimits::default()
    };
    let yaml = format!(
        "openapi: 3.0.0\ninfo: {{title: T, version: '1'}}\npaths: {{}}\nx:\n{}",
        "- a\n".repeat(2000)
    );
    let e = parse_with_limits(yaml.as_bytes(), &limits)
        .unwrap_err()
        .to_string();
    assert!(e.contains("nodes"), "{e}");
    let json = format!("{{\"openapi\":\"3.0.0\",\"x\":[{}1]}}", "1,".repeat(2000));
    let e = parse_with_limits(json.as_bytes(), &limits)
        .unwrap_err()
        .to_string();
    assert!(e.contains("nodes"), "{e}");
    // The same documents are fine under the default.
    assert!(parse_with_limits(yaml.as_bytes(), &ParseLimits::default()).is_ok());
}

#[test]
fn the_default_node_limit_keeps_a_forty_megabyte_list_from_becoming_a_gigabyte() {
    assert!(ParseLimits::default().max_nodes <= 6_000_000);
}

// ---- security review 2, N2: what aliases expand to is budgeted in bytes, not only in nodes ---------------------------------------

/// One anchored scalar of `scalar_bytes` and `aliases` aliases of it: a few hundred lines that a YAML reader that copies the scalar for
/// each alias turns into `scalar_bytes * aliases` of memory (an alias to a scalar is one node, so the node count never noticed).
fn alias_doc(scalar_bytes: usize, aliases: usize) -> String {
    format!("openapi: 3.0.0\ninfo: {{title: T, version: '1'}}\npaths: {{}}\nx-big: &a \"{}\"\nx-copies:\n{}", "a".repeat(scalar_bytes), "  - *a\n".repeat(aliases))
}

#[test]
fn the_alias_count_and_the_expanded_bytes_each_have_a_limit() {
    // 100 aliases of something small is fine; 101 is not.
    assert!(parse(alias_doc(10, 100).as_bytes()).is_ok());
    let e = parse(alias_doc(10, 101).as_bytes())
        .unwrap_err()
        .to_string();
    assert!(e.contains("more than 100 aliases"), "{e}");
    // A few megabytes of expansion is fine; more is not, however few the aliases.
    assert!(
        parse(alias_doc(1_000_000, 3).as_bytes()).is_ok(),
        "3 MB of expansion"
    );
    let e = parse(alias_doc(1_000_000, 5).as_bytes())
        .unwrap_err()
        .to_string();
    assert!(e.contains("alias") && e.contains("bytes"), "{e}");
    // Collections count by what is inside them, nested aliases included.
    let nested = format!("openapi: 3.0.0\ninfo: {{title: T, version: '1'}}\npaths: {{}}\nx-big: &a \"{}\"\nx-pair: &p [*a, *a, *a]\nx-more: [*p, *p, *p]\n", "a".repeat(1_000_000));
    let e = parse(nested.as_bytes()).unwrap_err().to_string();
    assert!(e.contains("alias") && e.contains("bytes"), "{e}");
    // The limits are the caller's to set.
    let tight = ParseLimits {
        max_aliases: 2,
        ..ParseLimits::default()
    };
    assert!(parse_with_limits(alias_doc(10, 3).as_bytes(), &tight).is_err());
    assert!(parse_with_limits(alias_doc(10, 2).as_bytes(), &tight).is_ok());
}

#[test]
fn a_document_over_the_input_limit_is_refused_whichever_format_it_is() {
    let limits = ParseLimits {
        max_input_bytes: 1000,
        ..ParseLimits::default()
    };
    let yaml = format!(
        "openapi: 3.0.0\ninfo: {{title: T, version: '1'}}\npaths: {{}}\nx: {}\n",
        "a".repeat(2000)
    );
    let json = format!("{{\"openapi\":\"3.0.0\",\"x\":\"{}\"}}", "a".repeat(2000));
    for d in [&yaml, &json] {
        let e = parse_with_limits(d.as_bytes(), &limits)
            .unwrap_err()
            .to_string();
        assert!(e.contains("bytes"), "{e}");
    }
    assert_eq!(
        ParseLimits::default().max_input_bytes,
        40 * 1024 * 1024,
        "as large as the fetch allows, so a real spec isn't refused"
    );
    assert!(parse_with_limits(yaml.as_bytes(), &ParseLimits::default()).is_ok());
}
