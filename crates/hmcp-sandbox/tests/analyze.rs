//! The static pass: every `dtc.<api>.<operation>(...)` call is found, and anything it cannot follow is refused.
use hmcp_sandbox::analyze;

fn uses(code: &str) -> Vec<(String, String)> {
    analyze(code).unwrap_or_else(|e| panic!("`{code}` was refused: {e}"))
}

fn refused(code: &str) -> String {
    match analyze(code) {
        Ok(found) => panic!("`{code}` was accepted with {found:?}"),
        Err(e) => e.message,
    }
}

fn pair(a: &str, o: &str) -> (String, String) {
    (a.to_string(), o.to_string())
}

#[test]
fn finds_every_call_once_sorted() {
    let code = r#"
        const open = await dtc.halo.listTickets({ status: 'open' });
        for (const t of open) {
            const detail = await dtc.halo.getTicket({ id: t.id });
            await dtc.ninja.getDevice({ id: detail.device });
        }
        await dtc.halo.listTickets({});
        return open.length;
    "#;
    assert_eq!(
        uses(code),
        vec![
            pair("halo", "getTicket"),
            pair("halo", "listTickets"),
            pair("ninja", "getDevice")
        ]
    );
}

#[test]
fn no_calls_is_an_empty_list() {
    assert_eq!(uses("return args.a + 1;"), vec![]);
    assert_eq!(uses(""), vec![]);
    assert_eq!(uses("// only a comment"), vec![]);
}

#[test]
fn calls_in_every_position_are_found() {
    let code = r#"
        const results = await Promise.all([dtc.halo.a(), dtc.halo.b()]);
        const x = cond ? await dtc.ninja.c() : await dtc.ninja.d();
        const f = async () => dtc.entra.e();
        function g() { return dtc.entra.f(); }
        class K { async m() { return dtc.rip.g(); } }
        try { await dtc.halo.h(); } catch (e) { await dtc.halo.i(); } finally { await dtc.halo.j(); }
        await dtc.halo.k(await dtc.halo.l(await dtc.halo.m()));
        label: for (;;) { await dtc.halo.n(); break label; }
        const t = `${await dtc.halo.o()}`;
        const o = { v: await dtc.halo.p(), [await dtc.halo.q()]: 1 };
        return [results, x, f, g, K, t, o];
    "#;
    let mut found = uses(code);
    found.sort();
    let mut expected: Vec<(String, String)> = [
        ("halo", "a"),
        ("halo", "b"),
        ("ninja", "c"),
        ("ninja", "d"),
        ("entra", "e"),
        ("entra", "f"),
        ("rip", "g"),
        ("halo", "h"),
        ("halo", "i"),
        ("halo", "j"),
        ("halo", "k"),
        ("halo", "l"),
        ("halo", "m"),
        ("halo", "n"),
        ("halo", "o"),
        ("halo", "p"),
        ("halo", "q"),
    ]
    .iter()
    .map(|(a, o)| pair(a, o))
    .collect();
    expected.sort();
    assert_eq!(found, expected);
}

#[test]
fn optional_chaining_and_string_keys_are_followed() {
    assert_eq!(
        uses("return await dtc.halo?.list();"),
        vec![pair("halo", "list")]
    );
    assert_eq!(
        uses("return await dtc?.halo.list();"),
        vec![pair("halo", "list")]
    );
    assert_eq!(
        uses("return await dtc.halo.list?.();"),
        vec![pair("halo", "list")]
    );
    assert_eq!(
        uses("return await dtc.halo['list']();"),
        vec![pair("halo", "list")]
    );
    assert_eq!(
        uses("return await dtc['halo']['list']();"),
        vec![pair("halo", "list")]
    );
    assert_eq!(
        uses("return await (dtc.halo.list)();"),
        vec![pair("halo", "list")]
    );
}

#[test]
fn computed_access_is_refused() {
    refused("return await dtc[api].list();");
    refused("return await dtc.halo[op]();");
    refused("return await dtc['ha' + 'lo'].list();");
    refused("const k = 'list'; return await dtc.halo[k]();");
    refused("return await dtc.halo[`list`]();");
}

#[test]
fn aliasing_is_refused() {
    refused("const d = dtc; return await d.halo.list();");
    refused("const h = dtc.halo; return await h.list();");
    refused("const f = dtc.halo.list; return await f();");
    refused("return await dtc.halo.list.call(null, {});");
    refused("return [dtc];");
    refused("run(dtc); return 1;");
    refused("return { dtc };");
    refused("return typeof dtc;");
    refused("return dtc.halo;");
    refused("const { halo } = dtc; return await halo.list();");
    refused("const { list } = dtc.halo; return await list();");
    refused("let d; d = dtc; return d;");
    refused("return await new dtc.halo.list();");
    refused("return await dtc.halo.list`x`;");
    refused("return await (0, dtc.halo.list)();");
    refused("return dtc ? 1 : 2;");
    refused("return await [dtc.halo.list][0]();");
    refused("return (() => dtc)();");
}

#[test]
fn shadowing_is_refused() {
    refused("const dtc = { halo: { list() {} } }; return await dtc.halo.list();");
    refused("let dtc = 1; return dtc;");
    refused("var dtc; return 1;");
    refused("function dtc() {} return 1;");
    refused("const f = (dtc) => dtc.halo.list(); return f;");
    refused("const f = function (dtc) { return 1; }; return f;");
    refused("class dtc {} return 1;");
    refused("try { throw 1; } catch (dtc) { return 1; }");
    refused("const { dtc } = args; return 1;");
    refused("const [dtc] = args; return 1;");
    refused("for (const dtc of args.list) {} return 1;");
}

#[test]
fn with_and_dynamic_code_are_refused() {
    refused("with (args) { return await dtc.halo.list(); }");
    refused("return await import('x');");
    refused("return eval('1');");
    refused("return new Function('return 1')();");
    refused("return globalThis.dtc;");
    refused("return globalThis['dt' + 'c'];");
}

#[test]
fn a_nested_call_in_arguments_is_still_found() {
    assert_eq!(
        uses("return await dtc.halo.get({ id: await dtc.ninja.find() });"),
        vec![pair("halo", "get"), pair("ninja", "find")]
    );
    refused("return await dtc.halo.get({ id: dtc });");
    refused("return await dtc.halo.get(dtc.halo);");
}

#[test]
fn names_that_only_look_like_dtc_are_fine() {
    assert_eq!(
        uses("const dtcs = [1]; const mydtc = { dtc: 1 }; return [dtcs, mydtc.dtc, args.dtc];"),
        vec![]
    );
    assert_eq!(
        uses("const o = { halo: { list() { return 1; } } }; return o.halo.list();"),
        vec![]
    );
    assert_eq!(uses("return 'dtc.halo.list()';"), vec![]);
    assert_eq!(uses("// dtc.halo.list()\nreturn 1;"), vec![]);
    assert_eq!(uses("return /dtc/.test('dtc');"), vec![]);
}

#[test]
fn syntax_errors_and_bodies_that_escape_the_function_are_refused() {
    refused("this is not javascript");
    refused("return (;");
    // The body can't close the function it is wrapped in and keep going.
    refused("} async function sneaky() { await dtc.halo.list(); ");
    refused("}\ndtc.halo.list();\n(function () {");
    refused("}); (function () {");
}

#[test]
fn top_level_await_and_return_are_allowed() {
    assert_eq!(
        uses("const x = await dtc.halo.one(); if (x) return 1; else return 2;"),
        vec![pair("halo", "one")]
    );
}

#[test]
fn the_error_says_where() {
    let e = analyze("const a = 1;\nconst b = 2;\nreturn dtc;").unwrap_err();
    assert_eq!(e.line, Some(3));
    assert!(e.to_string().starts_with("line 3:"));
}

// ---- Hostile input: the pass must refuse, never crash the process (security review 1, H2) ----------------------------

#[test]
fn deeply_nested_brackets_are_refused_not_a_stack_overflow() {
    // ~3,000 levels used to abort the whole server with a stack overflow.
    let deep = format!("return {}1{};", "[".repeat(20_000), "]".repeat(20_000));
    let e = refused(&deep);
    assert!(e.contains("nested"), "{e}");
    // 100,000 levels is also over the size cap: refused either way.
    assert!(analyze(&format!(
        "return {}1{};",
        "[".repeat(100_000),
        "]".repeat(100_000)
    ))
    .is_err());
    for (open, close) in [("(", ")"), ("{a:", "}"), ("f(", ")"), ("[", "]")] {
        let code = format!("return {}1{};", open.repeat(5_000), close.repeat(5_000));
        assert!(analyze(&code).is_err(), "{open} nesting");
    }
}

#[test]
fn nesting_within_the_limit_still_analyzes() {
    let ok = format!("return {}1{};", "[".repeat(150), "]".repeat(150));
    assert_eq!(uses(&ok), vec![]);
    // Brackets inside strings, comments and template text don't count as nesting.
    let quoted = format!(
        "return \"{}\" + '{}' + `{}`; /* {} */ // {}",
        "[".repeat(1000),
        "(".repeat(1000),
        "{".repeat(1000),
        "[".repeat(1000),
        "[".repeat(1000)
    );
    assert_eq!(uses(&quoted), vec![]);
}

#[test]
fn a_long_unnested_chain_cannot_overflow_either() {
    // `1+1+1+...` is a left-leaning tree: no brackets, but just as deep for a recursive walk.
    let long = format!("return 1{};", "+1".repeat(50_000));
    let r = std::thread::spawn(move || analyze(&long)).join();
    assert!(r.is_ok(), "the analysis panicked");
}

#[test]
fn oversized_source_is_refused_before_parsing() {
    let big = format!("return '{}';", "a".repeat(300 * 1024));
    let e = refused(&big);
    assert!(e.contains("too large") || e.contains("too long"), "{e}");
}

#[test]
fn a_program_that_fools_the_pre_scan_still_cannot_abort_the_process() {
    // After `return`, the scan reads `/` as division, so it takes the quote inside the real regex literal for a string and skips the
    // 30,000 levels of nesting that follow. The stack, not the scan, is what has to hold: this must come back as an answer.
    let code = format!(
        "return /\"/; {}1{}; \"x\";",
        "[".repeat(30_000),
        "]".repeat(30_000)
    );
    assert!(code.len() < hmcp_sandbox::MAX_SOURCE_BYTES);
    let r = analyze(&code);
    assert!(r.is_ok(), "{r:?}");
}

#[test]
fn many_analyses_at_once_all_finish() {
    let hs: Vec<_> = (0..16)
        .map(|i| {
            std::thread::spawn(move || analyze(&format!("return await dtc.halo.op{i}({{}});")))
        })
        .collect();
    for (i, h) in hs.into_iter().enumerate() {
        assert_eq!(
            h.join().unwrap().unwrap(),
            vec![pair("halo", &format!("op{i}"))]
        );
    }
}
