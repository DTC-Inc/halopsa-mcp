//! The sandbox is the security boundary for agent-written code, so most of these tests are hostile.
//! Each one also checks, where it can, that the script really started (a log line) so a broken harness can't pass.
use async_trait::async_trait;
use hmcp_sandbox::{
    run, run_restricted, Host, HostError, HostErrorKind, Limits, Outcome, SandboxError,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Default)]
struct Fake {
    seen: Mutex<Vec<(String, String, Value)>>,
    active: AtomicUsize,
    max_active: AtomicUsize,
    cancelled: AtomicBool,
}

struct Guard<'a>(&'a Fake, bool);
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::SeqCst);
        if self.1 {
            self.0.cancelled.store(true, Ordering::SeqCst);
        }
    }
}

#[async_trait]
impl Host for Fake {
    async fn call(&self, api: &str, operation: &str, args: Value) -> Result<Value, HostError> {
        self.seen
            .lock()
            .unwrap()
            .push((api.into(), operation.into(), args.clone()));
        let now = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_active.fetch_max(now, Ordering::SeqCst);
        let _guard = Guard(self, operation == "forever");
        match operation {
            "echo" => Ok(args),
            "slow" => {
                tokio::time::sleep(Duration::from_millis(80)).await;
                Ok(json!({"ok": true}))
            }
            "forever" => {
                std::future::pending::<()>().await;
                unreachable!()
            }
            "fail" => Err(HostError {
                kind: HostErrorKind::NeedsSignIn,
                message: "sign in to Halo".into(),
            }),
            "huge" => Ok(Value::String("x".repeat(40 << 20))),
            "panic" => panic!("the host panicked"),
            "deep" => {
                let mut v = json!(1);
                for _ in 0..100 {
                    v = json!([v]);
                }
                Ok(v)
            }
            _ => Ok(json!({"api": api, "operation": operation})),
        }
    }
}

fn limits() -> Limits {
    Limits {
        timeout: Duration::from_secs(5),
        memory_bytes: 32 << 20,
        ..Limits::default()
    }
}

fn apis() -> Vec<String> {
    vec!["halo".into(), "ninja".into()]
}

async fn exec(code: &str) -> Outcome {
    exec_with(code, json!({}), limits(), Arc::new(Fake::default())).await
}

async fn exec_with(code: &str, args: Value, limits: Limits, host: Arc<Fake>) -> Outcome {
    run(code, args, &apis(), limits, host).await
}

fn ok(o: &Outcome) -> &Value {
    o.result
        .as_ref()
        .unwrap_or_else(|e| panic!("expected Ok, got {e:?} (logs {:?})", o.logs))
}

fn script_err(o: &Outcome) -> String {
    match &o.result {
        Err(SandboxError::Script(m)) => m.clone(),
        other => panic!("expected a script error, got {other:?}"),
    }
}

#[tokio::test]
async fn returns_json_and_reads_args() {
    let o = exec_with(
        "return { sum: args.a + args.b, list: [1, 'two', null, true] };",
        json!({"a": 2, "b": 40}),
        limits(),
        Arc::new(Fake::default()),
    )
    .await;
    assert_eq!(ok(&o), &json!({"sum": 42, "list": [1, "two", null, true]}));
    assert_eq!(o.host_calls, 0);
}

#[tokio::test]
async fn undefined_becomes_null() {
    assert_eq!(ok(&exec("const x = 1;").await), &Value::Null);
    assert_eq!(ok(&exec("return undefined;").await), &Value::Null);
}

#[tokio::test]
async fn a_host_call_resolves_through_the_host() {
    let host = Arc::new(Fake::default());
    let o = exec_with("const r = await dtc.halo.echo({ id: 7, tags: ['a'] }); const s = await dtc.ninja.lookup(); return [r, s];", json!({}), limits(), host.clone()).await;
    assert_eq!(
        ok(&o),
        &json!([{"id": 7, "tags": ["a"]}, {"api": "ninja", "operation": "lookup"}])
    );
    assert_eq!(o.host_calls, 2);
    let seen = host.seen.lock().unwrap();
    assert_eq!(
        seen[0],
        (
            "halo".into(),
            "echo".into(),
            json!({"id": 7, "tags": ["a"]})
        )
    );
    assert_eq!(
        seen[1].2,
        json!({}),
        "an omitted argument reaches the host as an empty object"
    );
}

#[tokio::test]
async fn a_host_error_rejects_with_its_message_and_kind() {
    let o = exec("try { await dtc.halo.fail(); return 'no'; } catch (e) { return { message: e.message, kind: e.kind, isError: e instanceof Error }; }").await;
    assert_eq!(
        ok(&o),
        &json!({"message": "sign in to Halo", "kind": "needs_sign_in", "isError": true})
    );
    // Uncaught, the same error ends the run with its message and nothing more.
    let o = exec("await dtc.halo.fail();").await;
    assert_eq!(script_err(&o), "HostError: sign in to Halo");
}

#[tokio::test]
async fn a_thrown_error_is_its_message_only() {
    assert_eq!(
        script_err(&exec("throw new Error('plain');").await),
        "plain"
    );
    assert_eq!(
        script_err(&exec("throw new TypeError('typed');").await),
        "TypeError: typed"
    );
    assert_eq!(script_err(&exec("throw 'a string';").await), "a string");
    assert_eq!(
        script_err(&exec("throw { code: 7 };").await),
        "{\"code\":7}"
    );
    let m = script_err(&exec("null.x;").await);
    assert!(m.starts_with("TypeError"), "{m}");
    assert!(
        !m.contains("/") && !m.contains("at "),
        "no paths or stack frames: {m}"
    );
    assert!(script_err(&exec("this is not javascript").await).contains("SyntaxError"));
    // The body can't close the function it is wrapped in.
    assert!(matches!(
        exec("}); globalThis.x = 1; (function(){").await.result,
        Err(SandboxError::Script(_))
    ));
}

#[tokio::test]
async fn console_output_is_collected_and_capped() {
    let o =
        exec("console.log('a', 1, {b: 2}); console.warn('w'); console.error('e'); return 1;").await;
    assert_eq!(
        o.logs,
        vec![
            "a 1 {\"b\":2}".to_string(),
            "[warn] w".into(),
            "[error] e".into()
        ]
    );
    let l = Limits {
        max_log_bytes: 100,
        ..limits()
    };
    let o = exec_with("for (let i = 0; i < 1000; i++) console.log('line ' + i + ' ' + 'x'.repeat(20)); return 'done';", json!({}), l, Arc::new(Fake::default())).await;
    assert_eq!(ok(&o), &json!("done"));
    let total: usize = o.logs.iter().map(|l| l.len() + 1).sum();
    assert!(
        total <= 100 + "[log truncated]".len() + 2,
        "logs stayed near the cap: {total}"
    );
    assert!(o.logs.last().unwrap().ends_with("[log truncated]"));
    assert!(o.logs.len() < 10);
}

#[tokio::test]
async fn only_the_bridge_exists() {
    let o = exec("return Object.getOwnPropertyNames(globalThis).sort();").await;
    let names: Vec<String> = serde_json::from_value(ok(&o).clone()).unwrap();
    let expected_extra: BTreeSet<&str> = [
        "args",
        "console",
        "dtc",
        "Iterator",
        "Float16Array",
        "InternalError",
        "AggregateError",
    ]
    .into_iter()
    .collect();
    let allowed: BTreeSet<&str> = [
        "Object",
        "Function",
        "Array",
        "Number",
        "Boolean",
        "String",
        "Symbol",
        "BigInt",
        "Math",
        "Date",
        "JSON",
        "Reflect",
        "Proxy",
        "Promise",
        "Map",
        "Set",
        "WeakMap",
        "WeakSet",
        "ArrayBuffer",
        "DataView",
        "Int8Array",
        "Uint8Array",
        "Uint8ClampedArray",
        "Int16Array",
        "Uint16Array",
        "Int32Array",
        "Uint32Array",
        "Float32Array",
        "Float64Array",
        "BigInt64Array",
        "BigUint64Array",
        "RegExp",
        "Error",
        "EvalError",
        "RangeError",
        "ReferenceError",
        "SyntaxError",
        "TypeError",
        "URIError",
        "parseInt",
        "parseFloat",
        "isNaN",
        "isFinite",
        "decodeURI",
        "decodeURIComponent",
        "encodeURI",
        "encodeURIComponent",
        "escape",
        "unescape",
        "NaN",
        "Infinity",
        "undefined",
        "globalThis",
    ]
    .into_iter()
    .collect();
    for n in &names {
        assert!(
            allowed.contains(n.as_str()) || expected_extra.contains(n.as_str()),
            "unexpected global {n}"
        );
    }
    for n in ["args", "console", "dtc", "Object", "Promise", "JSON"] {
        assert!(names.iter().any(|x| x == n), "missing {n}");
    }
    let o = exec("return [typeof process, typeof require, typeof module, typeof fetch, typeof XMLHttpRequest, typeof WebSocket, typeof setTimeout, typeof setInterval, typeof queueMicrotask, typeof std, typeof os, typeof print, typeof scriptArgs, typeof Atomics, typeof SharedArrayBuffer, typeof WeakRef, typeof FinalizationRegistry, typeof eval, typeof Deno, typeof Bun, typeof window, typeof self];").await;
    assert_eq!(
        ok(&o),
        &json!([
            "undefined",
            "undefined",
            "undefined",
            "undefined",
            "undefined",
            "undefined",
            "undefined",
            "undefined",
            "undefined",
            "undefined",
            "undefined",
            "undefined",
            "undefined",
            "undefined",
            "undefined",
            "undefined",
            "undefined",
            "undefined",
            "undefined",
            "undefined",
            "undefined",
            "undefined"
        ])
    );
}

#[tokio::test]
async fn dtc_exists_only_for_the_apis_named() {
    let o = exec("return [Object.keys(dtc), typeof dtc.halo, typeof dtc.ninja, typeof dtc.entra, typeof dtc.halo.anything, typeof dtc.halo.then, typeof dtc.halo.toJSON, typeof dtc.halo[Symbol.iterator], JSON.stringify(dtc.halo)];").await;
    assert_eq!(
        ok(&o),
        &json!([
            ["halo", "ninja"],
            "object",
            "object",
            "undefined",
            "function",
            "undefined",
            "undefined",
            "undefined",
            "{}"
        ])
    );
    assert!(script_err(&exec("await dtc.entra.users();").await).starts_with("TypeError"));
    // Awaiting the namespace itself must not look like a thenable.
    assert_eq!(
        ok(&exec("const x = await dtc.halo; return typeof x;").await),
        &json!("object")
    );
}

#[tokio::test]
async fn dtc_cannot_be_modified() {
    for code in [
        "dtc.halo = 1;",
        "dtc.entra = {};",
        "delete dtc.halo;",
        "dtc.halo.anything = 1;",
        "dtc.halo.anything.x = 1;",
        "Object.defineProperty(dtc.halo, 'x', { value: 1 });",
        "Object.setPrototypeOf(dtc.halo, {});",
        "dtc = {};",
        "console.log = () => 1;",
        "dtc.halo.echo = () => 1;",
        "Object.defineProperty(dtc, 'entra', { value: {} });",
    ] {
        let o = exec(&format!("{code} return 'modified';")).await;
        assert!(
            matches!(&o.result, Err(SandboxError::Script(m)) if m.starts_with("TypeError")),
            "`{code}` should have been refused with a TypeError, got {:?}",
            o.result
        );
    }
    // A read afterwards, in a fresh run, is untouched.
    assert_eq!(
        ok(&exec("return Object.keys(dtc);").await),
        &json!(["halo", "ninja"])
    );
}

#[tokio::test]
async fn code_cannot_be_built_from_strings() {
    for code in [
        "return Function('return this')();",
        "return new Function('return 1')();",
        "return (async () => {}).constructor('return 1')();",
        "return (function () {}).constructor('return 1')();",
        "return (function* () {}).constructor('yield 1');",
        "return (async function* () {}).constructor('yield 1');",
        "return globalThis.constructor.constructor('return 1')();",
        "return Object.getPrototypeOf(Object).constructor('return 1')();",
        "return eval('1 + 1');",
        "return (0, globalThis.eval)('1');",
        "return Reflect.getPrototypeOf(async function () {}).constructor('return 1');",
        "class F extends Function {} return new F('return 1')();",
    ] {
        let o = exec(code).await;
        assert!(
            matches!(&o.result, Err(SandboxError::Script(m)) if m.contains("not available in the sandbox") || m.contains("not defined") || m.contains("not a function")),
            "`{code}` should have been refused, got {:?}",
            o.result
        );
    }
    // instanceof Function still works: the replacement keeps the prototype.
    assert_eq!(ok(&exec("return [(() => 1) instanceof Function, (async () => 1) instanceof Function, typeof Function];").await), &json!([true, true, "function"]));
    // `this` at the top of the body is not the global object.
    assert_eq!(ok(&exec("return typeof this;").await), &json!("undefined"));
}

#[tokio::test]
async fn modules_and_import_do_not_work() {
    let o =
        exec("try { await import('x'); return 'imported'; } catch (e) { return 'refused'; }").await;
    assert!(
        matches!(&o.result, Ok(v) if v == "refused")
            || matches!(o.result, Err(SandboxError::Script(_))),
        "{:?}",
        o.result
    );
    for code in [
        "import x from 'y';",
        "const m = await import('node:fs'); return m;",
        "return import.meta;",
    ] {
        assert!(
            matches!(exec(code).await.result, Err(SandboxError::Script(_))),
            "{code}"
        );
    }
}

#[tokio::test]
async fn intrinsics_cannot_be_polluted() {
    for code in [
        "Object.prototype.polluted = 1;",
        "Array.prototype.push = function () {};",
        "Array.prototype[0] = 'x';",
        "Promise.prototype.then = function () {};",
        "Promise.resolve = () => 1;",
        "JSON.stringify = () => '\"owned\"';",
        "JSON.parse = () => ({});",
        "Object.defineProperty(Object.prototype, 'then', { get() { return () => 1; } });",
        "Object.assign(Object.prototype, { toJSON() { return 1; } });",
        "Object.prototype.__proto__ = {};",
        "Function.prototype.call = () => 1;",
        "Reflect.apply = () => 1;",
        "Object.freeze = () => 1;",
        "Map.prototype.get = () => 1;",
        "String.prototype.slice = () => 'x';",
        "Object.setPrototypeOf(Object.prototype, { polluted: 1 });",
        "Symbol.iterator = 1;",
        "[].constructor.prototype.map = () => 1;",
        "Object.getPrototypeOf([][Symbol.iterator]()).next = () => 1;",
    ] {
        let o = exec(&format!("{code} return 'polluted';")).await;
        assert!(
            matches!(&o.result, Err(SandboxError::Script(m)) if m.starts_with("TypeError")),
            "`{code}` should have been refused with a TypeError, got {:?}",
            o.result
        );
    }
    // And the next run in the same process sees clean intrinsics.
    assert_eq!(ok(&exec("return [({}).polluted, [].polluted, typeof Promise.prototype.then, JSON.stringify({ a: 1 })];").await), &json!([null, null, "function", "{\"a\":1}"]));
}

#[tokio::test]
async fn error_subclasses_still_work() {
    let o = exec("class Mine extends Error { constructor(m) { super(m); this.name = 'Mine'; } } try { throw new Mine('custom'); } catch (e) { return [e.name, e.message, e instanceof Error]; }").await;
    assert_eq!(ok(&o), &json!(["Mine", "custom", true]));
}

#[tokio::test]
async fn the_result_is_taken_by_the_bridges_own_stringify() {
    // Replacing toJSON-adjacent machinery on the result's own objects only affects that result.
    assert_eq!(
        ok(&exec("return { toJSON() { return { replaced: true }; } };").await),
        &json!({"replaced": true})
    );
    assert_eq!(
        script_err(&exec("return { get a() { throw new Error('getter boom'); } };").await),
        "getter boom"
    );
    let o = exec("const p = new Proxy({}, { get() { throw new Error('trap boom'); }, ownKeys() { throw new Error('trap boom'); } }); return p;").await;
    assert!(script_err(&o).contains("trap boom"));
    assert_eq!(
        ok(&exec("return new Proxy({ a: 1 }, {});").await),
        &json!({"a": 1})
    );
    let o =
        exec("const { proxy, revoke } = Proxy.revocable({}, {}); revoke(); return proxy;").await;
    assert!(matches!(o.result, Err(SandboxError::Script(_))));
    // A thenable result that never calls back never settles.
    let l = Limits {
        timeout: Duration::from_millis(300),
        ..limits()
    };
    let o = exec_with(
        "return { then() {} };",
        json!({}),
        l,
        Arc::new(Fake::default()),
    )
    .await;
    assert_eq!(o.result.unwrap_err(), SandboxError::Timeout);
}

#[tokio::test]
async fn results_must_be_json() {
    let m = script_err(&exec("return 10n;").await);
    assert!(m.contains("BigInt"), "{m}");
    let m = script_err(&exec("return { deep: { n: 1n } };").await);
    assert!(m.contains("BigInt") && m.contains("n"), "{m}");
    let m = script_err(&exec("return () => 1;").await);
    assert!(m.contains("function"), "{m}");
    let m = script_err(&exec("return { f() {} };").await);
    assert!(m.contains("function") && m.contains("\"f\""), "{m}");
    let m = script_err(&exec("return Symbol('s');").await);
    assert!(m.contains("symbol"), "{m}");
    let m = script_err(&exec("const a = {}; a.self = a; return a;").await);
    assert!(m.to_lowercase().contains("circular"), "{m}");
    assert_eq!(
        ok(&exec("return [NaN, Infinity, undefined, new Date(0)];").await),
        &json!([null, null, null, "1970-01-01T00:00:00.000Z"])
    );
}

#[tokio::test]
async fn a_huge_result_is_too_large() {
    let l = Limits {
        max_result_bytes: 1000,
        ..limits()
    };
    let o = exec_with(
        "console.log('started'); return 'x'.repeat(5000);",
        json!({}),
        l.clone(),
        Arc::new(Fake::default()),
    )
    .await;
    assert_eq!(o.result.unwrap_err(), SandboxError::ResultTooLarge);
    assert_eq!(o.logs, vec!["started"]);
    let o = exec_with(
        "return 'x'.repeat(900);",
        json!({}),
        l,
        Arc::new(Fake::default()),
    )
    .await;
    assert!(o.result.is_ok());
    // Far past anything the memory limit allows: still a clean error, not a crash.
    let o = exec("return 'x'.repeat(2 ** 30);").await;
    assert!(
        matches!(
            o.result,
            Err(SandboxError::Memory | SandboxError::Script(_) | SandboxError::ResultTooLarge)
        ),
        "{:?}",
        o.result
    );
}

fn within(started: Instant, limit: Duration) {
    let took = started.elapsed();
    assert!(took < limit, "took {took:?}, limit {limit:?}");
}

#[tokio::test]
async fn a_tight_loop_times_out() {
    let l = Limits {
        timeout: Duration::from_millis(400),
        ..limits()
    };
    let t = Instant::now();
    let o = exec_with(
        "console.log('started'); while (true) {}",
        json!({}),
        l,
        Arc::new(Fake::default()),
    )
    .await;
    assert_eq!(o.result.unwrap_err(), SandboxError::Timeout);
    assert_eq!(o.logs, vec!["started"]);
    within(t, Duration::from_secs(3));
}

#[tokio::test]
async fn an_await_that_never_resolves_times_out() {
    let l = Limits {
        timeout: Duration::from_millis(400),
        ..limits()
    };
    let t = Instant::now();
    let o = exec_with(
        "console.log('started'); await new Promise(() => {});",
        json!({}),
        l,
        Arc::new(Fake::default()),
    )
    .await;
    assert_eq!(o.result.unwrap_err(), SandboxError::Timeout);
    assert_eq!(o.logs, vec!["started"]);
    within(t, Duration::from_secs(3));
}

#[tokio::test]
async fn a_microtask_loop_times_out() {
    let l = Limits {
        timeout: Duration::from_millis(500),
        ..limits()
    };
    let t = Instant::now();
    let o = exec_with("console.log('started'); let n = 0; async function spin() { while (n < 1e9) { n++; await null; } } await spin();", json!({}), l.clone(), Arc::new(Fake::default())).await;
    assert_eq!(o.result.unwrap_err(), SandboxError::Timeout);
    assert_eq!(o.logs, vec!["started"]);
    within(t, Duration::from_secs(3));
    // Promise chains that re-queue themselves.
    let t = Instant::now();
    let o = exec_with(
        "const loop = () => Promise.resolve().then(loop); loop(); await new Promise(() => {});",
        json!({}),
        l,
        Arc::new(Fake::default()),
    )
    .await;
    assert_eq!(o.result.unwrap_err(), SandboxError::Timeout);
    within(t, Duration::from_secs(3));
}

#[tokio::test]
async fn catastrophic_regex_times_out() {
    let l = Limits {
        timeout: Duration::from_millis(500),
        ..limits()
    };
    let t = Instant::now();
    let o = exec_with(
        "console.log('started'); return /(a+)+$/.test('a'.repeat(60) + 'b');",
        json!({}),
        l,
        Arc::new(Fake::default()),
    )
    .await;
    assert_eq!(o.result.unwrap_err(), SandboxError::Timeout);
    within(t, Duration::from_secs(4));
}

#[tokio::test]
async fn a_script_cannot_catch_its_timeout() {
    let l = Limits {
        timeout: Duration::from_millis(400),
        ..limits()
    };
    let t = Instant::now();
    let o = exec_with(
        "while (true) { try { while (true) {} } catch (e) { console.log('caught'); } finally { } }",
        json!({}),
        l,
        Arc::new(Fake::default()),
    )
    .await;
    assert_eq!(o.result.unwrap_err(), SandboxError::Timeout);
    assert!(o.logs.is_empty());
    within(t, Duration::from_secs(3));
}

#[tokio::test]
async fn memory_is_limited() {
    let l = Limits {
        memory_bytes: 8 << 20,
        timeout: Duration::from_secs(10),
        ..limits()
    };
    let hog = [
        "const a = []; while (true) a.push('x'.repeat(100000) + a.length);",
        "const a = []; while (true) a.push(new Array(10000).fill(a.length));",
        "let s = 'x'; while (true) s = s + s;",
        "return new ArrayBuffer(10 ** 10).byteLength;",
        "return new Array(10 ** 10).length;",
        "return 'x'.repeat(10 ** 10).length;",
        "return new Uint8Array(2 ** 31).length;",
        "const m = new Map(); for (let i = 0; ; i++) m.set(i, { i });",
    ];
    for code in hog {
        let t = Instant::now();
        let o = exec_with(
            &format!("console.log('started'); {code}"),
            json!({}),
            l.clone(),
            Arc::new(Fake::default()),
        )
        .await;
        assert!(
            matches!(
                o.result,
                Err(SandboxError::Memory | SandboxError::Script(_))
            ),
            "`{code}` gave {:?}",
            o.result
        );
        assert_eq!(o.logs, vec!["started"], "`{code}` must have started");
        within(t, Duration::from_secs(10));
    }
    // The loops that only allocate until they are stopped end in exactly Memory.
    // (When the engine has no room left even for its error object it throws a bare null; the bridge words that as out of memory.)
    for code in &hog[..2] {
        let o = exec_with(code, json!({}), l.clone(), Arc::new(Fake::default())).await;
        assert!(
            matches!(&o.result, Err(SandboxError::Memory)),
            "`{code}` gave {:?}",
            o.result
        );
    }
    // Doubling a string hits the engine's own string-length ceiling or the memory limit, whichever is first.
    let o = exec_with(hog[2], json!({}), l.clone(), Arc::new(Fake::default())).await;
    assert!(
        matches!(&o.result, Err(SandboxError::Memory))
            || matches!(&o.result, Err(SandboxError::Script(m)) if m.contains("too long")),
        "{:?}",
        o.result
    );
    // A script that catches the out-of-memory error and carries on is still held to the limit. What it sees in the catch
    // block depends on what the engine had left to build an error with, so only "ends cleanly, in bounded time" is asserted.
    let t = Instant::now();
    let o = exec_with("let n = 0; try { const a = []; while (true) a.push('x'.repeat(10000) + n++); } catch (e) { return 'survived'; }", json!({}), l, Arc::new(Fake::default())).await;
    assert!(
        matches!(&o.result, Ok(v) if v == "survived")
            || matches!(
                o.result,
                Err(SandboxError::Memory | SandboxError::Script(_))
            ),
        "{:?}",
        o.result
    );
    within(t, Duration::from_secs(10));
}

#[tokio::test]
async fn deep_recursion_is_a_script_error() {
    let o =
        exec("console.log('started'); function f(n) { return f(n + 1) + 1; } return f(0);").await;
    let m = script_err(&o);
    assert!(m.to_lowercase().contains("stack"), "{m}");
    assert_eq!(o.logs, vec!["started"]);
    let o = exec("const r = (n) => [r(n + 1)]; return r(0);").await;
    assert!(script_err(&o).to_lowercase().contains("stack"));
    let o = exec("let a = []; for (let i = 0; i < 100000; i++) a = [a]; return a;").await;
    assert!(
        matches!(
            o.result,
            Err(SandboxError::Script(_) | SandboxError::Memory)
        ),
        "{:?}",
        o.result
    );
    // Deeply recursive async functions too.
    let o = exec("async function f() { return await f(); } return await f();").await;
    assert!(
        matches!(o.result, Err(SandboxError::Script(_))),
        "{:?}",
        o.result
    );
    // The limit is honored: a bigger stack allows deeper recursion, and none of them crash. (How deep depends on how the engine was built.)
    let depth = "let d = 0; function f() { d++; f(); } try { f(); } catch (e) { if (!(e instanceof RangeError)) throw e; } return d;";
    let mut reached = vec![];
    for stack in [128 << 10, 512 << 10, 2 << 20] {
        let l = Limits {
            max_stack_bytes: stack,
            ..limits()
        };
        reached.push(
            ok(&exec_with(depth, json!({}), l, Arc::new(Fake::default())).await)
                .as_u64()
                .unwrap(),
        );
    }
    assert!(
        reached[0] > 5 && reached[0] < reached[1] && reached[1] < reached[2],
        "depth grows with the stack limit: {reached:?}"
    );
    assert_eq!(
        ok(&exec("function f(n) { return n === 0 ? 0 : 1 + f(n - 1); } return f(5);").await),
        &json!(5)
    );
}

#[tokio::test]
async fn the_host_call_budget_is_enforced() {
    let host = Arc::new(Fake::default());
    let l = Limits {
        max_host_calls: 3,
        ..limits()
    };
    let o = exec_with("console.log('started'); for (let i = 0; i < 10; i++) await dtc.halo.echo({ i }); return 'done';", json!({}), l.clone(), host.clone()).await;
    assert_eq!(o.result.unwrap_err(), SandboxError::TooManyCalls);
    assert_eq!(o.host_calls, 3);
    assert_eq!(host.seen.lock().unwrap().len(), 3);
    assert_eq!(o.logs, vec!["started"]);
    // Swallowing the error does not keep the run alive.
    let host = Arc::new(Fake::default());
    let o = exec_with("for (let i = 0; i < 10; i++) { try { await dtc.halo.echo({ i }); } catch (e) {} } return 'done';", json!({}), l.clone(), host.clone()).await;
    assert_eq!(o.result.unwrap_err(), SandboxError::TooManyCalls);
    assert_eq!(host.seen.lock().unwrap().len(), 3);
    // Exactly the budget is fine.
    let o = exec_with(
        "for (let i = 0; i < 3; i++) await dtc.halo.echo({ i }); return 'done';",
        json!({}),
        l.clone(),
        Arc::new(Fake::default()),
    )
    .await;
    assert_eq!(ok(&o), &json!("done"));
    // Calls issued without awaiting count too.
    let host = Arc::new(Fake::default());
    let o = exec_with(
        "const p = []; for (let i = 0; i < 50; i++) p.push(dtc.halo.slow()); await Promise.all(p);",
        json!({}),
        l,
        host.clone(),
    )
    .await;
    assert_eq!(o.result.unwrap_err(), SandboxError::TooManyCalls);
    assert!(host.seen.lock().unwrap().len() <= 3);
}

#[tokio::test]
async fn host_calls_in_flight_are_bounded() {
    let host = Arc::new(Fake::default());
    let o = exec_with("const r = await Promise.all(Array.from({ length: 30 }, () => dtc.halo.slow())); return r.length;", json!({}), limits(), host.clone()).await;
    assert_eq!(ok(&o), &json!(30));
    assert_eq!(o.host_calls, 30);
    let max = host.max_active.load(Ordering::SeqCst);
    assert_eq!(max, 8, "calls overlapped, up to the bound and no further");
}

#[tokio::test]
async fn a_huge_host_value_rejects_the_call_not_the_sandbox() {
    let o = exec("try { await dtc.halo.huge(); return 'got it'; } catch (e) { return { kind: e.kind, message: e.message }; }").await;
    assert_eq!(
        ok(&o),
        &json!({"kind": "invalid", "message": "the result is too large for the sandbox"})
    );
    // Even when the script does nothing with the rejection, the run ends cleanly.
    let o = exec("await dtc.halo.huge();").await;
    assert!(matches!(o.result, Err(SandboxError::Script(_))));
    // Deeply nested values from the host come through (the engine has a stack for them).
    let o = exec("let v = await dtc.halo.deep(); let n = 0; while (Array.isArray(v)) { v = v[0]; n++; } return n;").await;
    assert_eq!(ok(&o), &json!(100));
}

#[tokio::test]
async fn a_panicking_host_is_a_failed_call() {
    let o = exec("try { await dtc.halo.panic(); } catch (e) { return [e.kind, e.message]; }").await;
    assert_eq!(ok(&o), &json!(["vendor_error", "the call failed"]));
    // The next call on the same run still works.
    let o = exec(
        "try { await dtc.halo.panic(); } catch (e) {} return await dtc.halo.echo({ again: true });",
    )
    .await;
    assert_eq!(ok(&o), &json!({"again": true}));
}

#[tokio::test]
async fn bad_call_arguments_reject_in_the_script() {
    let o = exec("const r = []; for (const bad of [10n, () => 1, (() => { const a = {}; a.a = a; return a; })()]) { try { await dtc.halo.echo(bad); r.push('sent'); } catch (e) { r.push(e.constructor === TypeError); } } return r;").await;
    assert_eq!(ok(&o), &json!([true, true, true]));
    assert_eq!(o.host_calls, 0, "nothing reached the host");
}

#[tokio::test]
async fn timeout_cancels_host_calls_in_flight() {
    let host = Arc::new(Fake::default());
    let l = Limits {
        timeout: Duration::from_millis(300),
        ..limits()
    };
    let o = exec_with("await dtc.halo.forever();", json!({}), l, host.clone()).await;
    assert_eq!(o.result.unwrap_err(), SandboxError::Timeout);
    for _ in 0..50 {
        if host.cancelled.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        host.cancelled.load(Ordering::SeqCst),
        "the pending host future was dropped"
    );
}

#[tokio::test]
async fn nothing_leaks_between_runs() {
    let o = exec("globalThis.leak = 1; leak2 = 2; args.mutated = true; return Object.keys(globalThis).filter((k) => k.startsWith('leak'));").await;
    // Strict mode: the undeclared assignment is an error; the explicit global is allowed within the run.
    assert!(matches!(o.result, Err(SandboxError::Script(_))));
    let o = exec("globalThis.leak = 1; return 'set';").await;
    assert_eq!(ok(&o), &json!("set"));
    let o = exec("return [typeof leak, JSON.stringify(args)];").await;
    assert_eq!(ok(&o), &json!(["undefined", "{}"]));
    // Hostile runs in between change nothing for the ones after.
    for code in [
        "while (true) {}",
        "let s = 'x'; while (true) s += s;",
        "Object.prototype.x = 1;",
    ] {
        let l = Limits {
            timeout: Duration::from_millis(200),
            memory_bytes: 8 << 20,
            ..limits()
        };
        let _ = exec_with(code, json!({}), l, Arc::new(Fake::default())).await;
        assert_eq!(
            ok(&exec("return ({}).x === undefined && [1, 2, 3].map((n) => n * 2).join();").await),
            &json!("2,4,6")
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn runs_are_independent_and_parallel() {
    let mut handles = vec![];
    for i in 0..12 {
        handles.push(tokio::spawn(async move {
            let host = Arc::new(Fake::default());
            let o = exec_with("const r = await dtc.halo.echo({ n: args.n }); globalThis.mine = args.n; await dtc.halo.slow(); return [r.n, mine];", json!({"n": i}), limits(), host).await;
            (i, o)
        }));
    }
    for h in handles {
        let (i, o) = h.await.unwrap();
        assert_eq!(ok(&o), &json!([i, i]));
    }
}

#[tokio::test]
async fn date_and_math_work() {
    let o = exec("const t = Date.now(); return [typeof t, t > 1.7e12, Math.max(1, 2), new Date(86400000).toISOString().slice(0, 10), /a(b+)c/.exec('xabbc')[1]];").await;
    assert_eq!(ok(&o), &json!(["number", true, 2, "1970-01-02", "bb"]));
}

#[tokio::test]
async fn run_restricted_refuses_calls_outside_the_list() {
    let allowed: BTreeSet<(String, String)> = [("halo".to_string(), "echo".to_string())]
        .into_iter()
        .collect();
    let host = Arc::new(Fake::default());
    let code = "const good = await dtc.halo.echo({ a: 1 }); let refused; try { await dtc.halo.slow(); } catch (e) { refused = [e.kind, e.message]; } let other; try { await dtc.ninja.echo(); } catch (e) { other = e.kind; } return { good, refused, other };";
    let o = run_restricted(code, json!({}), &apis(), &allowed, limits(), host.clone()).await;
    assert_eq!(
        ok(&o),
        &json!({"good": {"a": 1}, "refused": ["not_permitted", "halo.slow is not allowed in this program"], "other": "not_permitted"})
    );
    {
        let seen = host.seen.lock().unwrap();
        assert_eq!(
            seen.len(),
            1,
            "the refused calls never reached the host: {seen:?}"
        );
    }
    assert_eq!(o.host_calls, 3);
    // Plain `run` has no such list.
    let o = exec_with(
        "return await dtc.halo.slow();",
        json!({}),
        limits(),
        Arc::new(Fake::default()),
    )
    .await;
    assert!(o.result.is_ok());
    // The limits still apply to refused calls (an endless loop of them is cut by the call budget).
    let l = Limits {
        max_host_calls: 5,
        ..limits()
    };
    let o = run_restricted(
        "while (true) { try { await dtc.halo.slow(); } catch (e) {} }",
        json!({}),
        &apis(),
        &allowed,
        l,
        Arc::new(Fake::default()),
    )
    .await;
    assert_eq!(o.result.unwrap_err(), SandboxError::TooManyCalls);
}

#[tokio::test]
async fn run_restricted_cannot_be_talked_around() {
    let allowed: BTreeSet<(String, String)> = [("halo".to_string(), "echo".to_string())]
        .into_iter()
        .collect();
    for code in [
        "return await dtc.halo['slow']();",
        "const k = 'sl' + 'ow'; return await dtc.halo[k]();",
        "const { slow } = dtc.halo; return await slow();",
        "const f = dtc.halo.slow; return await f();",
        "return await dtc.halo.echo.call(null, {}) && await dtc.halo.slow.call(null, {});",
        "return await Reflect.get(dtc.halo, 'slow')();",
        "return await globalThis.dtc.halo.slow();",
    ] {
        let host = Arc::new(Fake::default());
        let o = run_restricted(code, json!({}), &apis(), &allowed, limits(), host.clone()).await;
        assert!(
            matches!(o.result, Err(SandboxError::Script(_))),
            "`{code}` gave {:?}",
            o.result
        );
        assert!(
            host.seen
                .lock()
                .unwrap()
                .iter()
                .all(|(_, op, _)| op == "echo"),
            "`{code}` reached the host with {:?}",
            host.seen.lock().unwrap()
        );
    }
}

#[tokio::test]
async fn a_large_but_legal_result_and_logs_work() {
    let l = Limits {
        memory_bytes: 64 << 20,
        ..limits()
    };
    let o = exec_with("const rows = []; for (let i = 0; i < 5000; i++) rows.push({ id: i, name: 'ticket ' + i }); return rows;", json!({}), l, Arc::new(Fake::default())).await;
    assert_eq!(ok(&o).as_array().unwrap().len(), 5000);
}

#[tokio::test]
async fn unicode_survives_both_ways() {
    let o = exec_with(
        "console.log(args.s); return { s: args.s + '!', e: await dtc.halo.echo({ s: args.s }) };",
        json!({"s": "héllo \u{1F41D} \u{2603}"}),
        limits(),
        Arc::new(Fake::default()),
    )
    .await;
    assert_eq!(
        ok(&o),
        &json!({"s": "héllo \u{1F41D} \u{2603}!", "e": {"s": "héllo \u{1F41D} \u{2603}"}})
    );
    assert_eq!(o.logs, vec!["héllo \u{1F41D} \u{2603}"]);
}

#[tokio::test]
async fn silly_limits_are_clamped_not_obeyed() {
    // Zero means "unlimited" to the engine; it must not mean that here.
    let l = Limits {
        memory_bytes: 0,
        max_stack_bytes: 0,
        timeout: Duration::from_millis(500),
        ..limits()
    };
    let o = exec_with(
        "let s = 'x'; while (true) s = s + s;",
        json!({}),
        l.clone(),
        Arc::new(Fake::default()),
    )
    .await;
    assert!(
        matches!(&o.result, Err(SandboxError::Memory))
            || matches!(&o.result, Err(SandboxError::Script(m)) if m.contains("too long")),
        "{:?}",
        o.result
    );
    assert_eq!(
        ok(&exec_with("return 1 + 1;", json!({}), l, Arc::new(Fake::default())).await),
        &json!(2)
    );
    // A timeout of "forever" must not overflow the clock.
    let l = Limits {
        timeout: Duration::MAX,
        ..limits()
    };
    assert_eq!(
        ok(&exec_with("return 'fine';", json!({}), l, Arc::new(Fake::default())).await),
        &json!("fine")
    );
}
