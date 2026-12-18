//! The run loop: one OS thread per run owns the QuickJS runtime; the async side serves its host calls.
use crate::{Host, HostError, HostErrorKind, Limits, Outcome, SandboxError, MAX_IN_FLIGHT};
use rquickjs::{Context, Ctx, Function, Object, Runtime};
use serde_json::Value;
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, AtomicU8, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc as tmpsc, oneshot};
use tokio::task::JoinSet;

const BRIDGE: &str = include_str!("bridge.js");
/// Extra OS-stack the engine needs beyond `max_stack_bytes` (native frames, the allocator, the bridge).
const STACK_SLACK: usize = 2 << 20;
/// How long the async side waits past the deadline for a thread stuck in native code before it gives up on it.
const HARD_GRACE: Duration = Duration::from_millis(750);

const MAX_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);
const MIN_MEMORY: usize = 2 << 20;
const MAX_MEMORY: usize = 4 << 30;
/// The bridge itself needs more than 32 KiB of stack in an unoptimized build.
const MIN_STACK: usize = 64 << 10;
const MAX_STACK: usize = 64 << 20;

const ABORT_NONE: u8 = 0;
const ABORT_TIMEOUT: u8 = 1;
const ABORT_MEMORY: u8 = 2;
const ABORT_CALLS: u8 = 3;

struct Request {
    id: u32,
    api: String,
    operation: String,
    args: String,
}
struct Response {
    id: u32,
    result: Result<String, HostError>,
}

#[derive(Default)]
struct LogBuf {
    lines: Vec<String>,
    bytes: usize,
    full: bool,
}

struct Shared {
    abort: AtomicU8,
    calls: AtomicU32,
    logs: Mutex<LogBuf>,
}

impl Shared {
    fn set_abort(&self, reason: u8) {
        let _ = self
            .abort
            .compare_exchange(ABORT_NONE, reason, Ordering::SeqCst, Ordering::SeqCst);
    }
    fn aborted(&self) -> Option<SandboxError> {
        match self.abort.load(Ordering::SeqCst) {
            ABORT_TIMEOUT => Some(SandboxError::Timeout),
            ABORT_MEMORY => Some(SandboxError::Memory),
            ABORT_CALLS => Some(SandboxError::TooManyCalls),
            _ => None,
        }
    }
    fn log(&self, level: &str, text: &str, cap: usize) {
        let mut buf = self.logs.lock().unwrap_or_else(|e| e.into_inner());
        if buf.full {
            return;
        }
        let line = if level == "log" {
            text.to_string()
        } else {
            format!("[{level}] {text}")
        };
        // One byte of room for the newline a reader will add.
        if buf.bytes + line.len() + 1 > cap {
            let room = cap.saturating_sub(buf.bytes + 1);
            let mut end = room.min(line.len());
            while end > 0 && !line.is_char_boundary(end) {
                end -= 1;
            }
            let mut kept = line[..end].to_string();
            kept.push_str(" [log truncated]");
            buf.bytes = cap;
            buf.lines.push(kept);
            buf.full = true;
            return;
        }
        buf.bytes += line.len() + 1;
        buf.lines.push(line);
    }
    fn take_logs(&self) -> Vec<String> {
        std::mem::take(&mut self.logs.lock().unwrap_or_else(|e| e.into_inner()).lines)
    }
}

struct Job {
    code: String,
    args_json: String,
    apis_json: String,
    allowed: Option<Arc<BTreeSet<(String, String)>>>,
    limits: Limits,
    deadline: Instant,
    shared: Arc<Shared>,
    requests: tmpsc::UnboundedSender<Request>,
    responses: mpsc::Receiver<Response>,
}

pub(crate) async fn run(
    code: &str,
    args: Value,
    apis: &[String],
    allowed: Option<Arc<BTreeSet<(String, String)>>>,
    limits: Limits,
    host: Arc<dyn Host>,
) -> Outcome {
    let shared = Arc::new(Shared {
        abort: AtomicU8::new(ABORT_NONE),
        calls: AtomicU32::new(0),
        logs: Mutex::new(LogBuf::default()),
    });
    let fail = |shared: &Shared, error: SandboxError| Outcome {
        result: Err(error),
        logs: shared.take_logs(),
        host_calls: shared.calls.load(Ordering::SeqCst),
    };
    let (args_json, apis_json) = match (serde_json::to_string(&args), serde_json::to_string(apis)) {
        (Ok(a), Ok(b)) => (a, b),
        _ => {
            return fail(
                &shared,
                SandboxError::Script("the arguments are not JSON".into()),
            )
        }
    };
    // Zero means "no limit" to the engine, and an enormous timeout overflows the clock: both are clamped into a sane range.
    let limits = Limits {
        timeout: limits.timeout.min(MAX_TIMEOUT),
        memory_bytes: limits.memory_bytes.clamp(MIN_MEMORY, MAX_MEMORY),
        max_stack_bytes: limits.max_stack_bytes.clamp(MIN_STACK, MAX_STACK),
        ..limits
    };
    let deadline = Instant::now() + limits.timeout;
    let (req_tx, mut req_rx) = tmpsc::unbounded_channel::<Request>();
    let (resp_tx, resp_rx) = mpsc::channel::<Response>();
    let (done_tx, mut done_rx) = oneshot::channel::<Result<Value, SandboxError>>();
    let max_call_value = (limits.memory_bytes / 4).max(1 << 16);
    let stack = limits.max_stack_bytes + STACK_SLACK;
    let job = Job {
        code: code.to_string(),
        args_json,
        apis_json,
        allowed,
        limits: limits.clone(),
        deadline,
        shared: shared.clone(),
        requests: req_tx,
        responses: resp_rx,
    };
    let spawned = std::thread::Builder::new()
        .name("hmcp-sandbox".into())
        .stack_size(stack)
        .spawn(move || {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| worker(job)))
                .unwrap_or_else(|_| {
                    Err(SandboxError::Script("the sandbox failed internally".into()))
                });
            let _ = done_tx.send(outcome);
        });
    if spawned.is_err() {
        return fail(
            &shared,
            SandboxError::Script("the sandbox could not start".into()),
        );
    }

    let mut set: JoinSet<(u32, Result<Value, HostError>)> = JoinSet::new();
    // Which call each task serves, so a host that panics still answers its call.
    let mut ids: HashMap<tokio::task::Id, u32> = HashMap::new();
    let mut queue: VecDeque<Request> = VecDeque::new();
    let hard = tokio::time::sleep(limits.timeout + HARD_GRACE);
    tokio::pin!(hard);
    let result = loop {
        while set.len() < MAX_IN_FLIGHT {
            let Some(request) = queue.pop_front() else {
                break;
            };
            let host = host.clone();
            let id = request.id;
            let handle = set.spawn(async move {
                let args = serde_json::from_str(&request.args).unwrap_or(Value::Null);
                (
                    request.id,
                    host.call(&request.api, &request.operation, args).await,
                )
            });
            ids.insert(handle.id(), id);
        }
        tokio::select! {
            biased;
            done = &mut done_rx => break done.unwrap_or_else(|_| Err(SandboxError::Script("the sandbox failed internally".into()))),
            Some(request) = req_rx.recv() => queue.push_back(request),
            Some(joined) = set.join_next_with_id(), if !set.is_empty() => {
                let (id, result) = match joined {
                    Ok((task, pair)) => { ids.remove(&task); pair }
                    // The host panicked: the script sees a plain failure, never the panic.
                    Err(e) => (ids.remove(&e.id()).unwrap_or(0), Err(HostError { kind: HostErrorKind::VendorError, message: "the call failed".into() })),
                };
                let result = result.and_then(|value| {
                    let text = serde_json::to_string(&value).map_err(|_| HostError { kind: HostErrorKind::Invalid, message: "the result is not JSON".into() })?;
                    if text.len() > max_call_value {
                        Err(HostError { kind: HostErrorKind::Invalid, message: "the result is too large for the sandbox".into() })
                    } else { Ok(text) }
                });
                let _ = resp_tx.send(Response { id, result });
            }
            _ = &mut hard => {
                // The thread is stuck in native code that never polls the interrupt handler.
                shared.set_abort(ABORT_TIMEOUT);
                break Err(SandboxError::Timeout);
            }
        }
    };
    // Dropping the set cancels host calls still in flight.
    drop(set);
    let result = match shared.aborted() {
        Some(reason) if result.is_ok() => Err(reason),
        _ => result,
    };
    Outcome {
        result,
        logs: shared.take_logs(),
        host_calls: shared.calls.load(Ordering::SeqCst),
    }
}

fn script_error(ctx: &Ctx<'_>, shared: &Shared, error: rquickjs::Error) -> SandboxError {
    if let Some(reason) = shared.aborted() {
        return reason;
    }
    match error {
        rquickjs::Error::Allocation => SandboxError::Memory,
        rquickjs::Error::Exception => {
            let thrown = ctx.catch();
            let message = thrown
                .as_exception()
                .and_then(|e| e.message())
                .unwrap_or_else(|| "the script failed".into());
            if message.contains("out of memory") {
                SandboxError::Memory
            } else {
                SandboxError::Script(message)
            }
        }
        _ => SandboxError::Script("the sandbox failed internally".into()),
    }
}

fn worker(job: Job) -> Result<Value, SandboxError> {
    let internal = |_| SandboxError::Script("the sandbox could not start".into());
    let runtime = Runtime::new().map_err(internal)?;
    let context = Context::full(&runtime).map_err(internal)?;
    // Limits go on after the context exists, so a small memory limit is measured against the script, not the engine's start-up.
    runtime.set_max_stack_size(job.limits.max_stack_bytes);
    runtime.set_memory_limit(job.limits.memory_bytes);
    let (shared, deadline) = (job.shared.clone(), job.deadline);
    runtime.set_interrupt_handler(Some(Box::new(move || {
        if shared.abort.load(Ordering::SeqCst) != ABORT_NONE {
            return true;
        }
        if Instant::now() >= deadline {
            shared.set_abort(ABORT_TIMEOUT);
            return true;
        }
        false
    })));
    let result = context.with(|ctx| drive(ctx, &job));
    // Anything the engine broke when it hit a limit is dropped with the runtime, here.
    drop(context);
    drop(runtime);
    result
}

fn drive(ctx: Ctx<'_>, job: &Job) -> Result<Value, SandboxError> {
    let shared = &job.shared;
    let fail = |e: rquickjs::Error| script_error(&ctx, shared, e);
    // Responses the bridge answers itself (a refused call) go through this queue so they settle like any other.
    let local: Rc<RefCell<VecDeque<Response>>> = Rc::new(RefCell::new(VecDeque::new()));

    let request_fn = {
        let (shared, requests, allowed, local) = (
            shared.clone(),
            job.requests.clone(),
            job.allowed.clone(),
            local.clone(),
        );
        let max_calls = job.limits.max_host_calls;
        Function::new(
            ctx.clone(),
            move |id: u32, api: String, operation: String, args: String| -> i32 {
                if shared.aborted().is_some() {
                    return 1;
                }
                let n = shared.calls.fetch_add(1, Ordering::SeqCst) + 1;
                if n > max_calls {
                    shared.calls.store(max_calls, Ordering::SeqCst);
                    shared.set_abort(ABORT_CALLS);
                    return 1;
                }
                if let Some(allowed) = &allowed {
                    if !allowed.contains(&(api.clone(), operation.clone())) {
                        local.borrow_mut().push_back(Response {
                            id,
                            result: Err(HostError {
                                kind: HostErrorKind::NotPermitted,
                                message: format!(
                                    "{api}.{operation} is not allowed in this program"
                                ),
                            }),
                        });
                        return 0;
                    }
                }
                if requests
                    .send(Request {
                        id,
                        api,
                        operation,
                        args,
                    })
                    .is_err()
                {
                    return 1;
                }
                0
            },
        )
    }
    .map_err(fail)?;
    let log_fn = {
        let (shared, cap) = (shared.clone(), job.limits.max_log_bytes);
        Function::new(ctx.clone(), move |level: String, text: String| {
            shared.log(&level, &text, cap);
        })
    }
    .map_err(fail)?;

    let setup: Function = ctx.eval(BRIDGE).map_err(fail)?;
    let bridge: Object = setup
        .call((
            request_fn,
            log_fn,
            job.apis_json.clone(),
            job.args_json.clone(),
        ))
        .map_err(fail)?;
    let start: Function = bridge.get("start").map_err(fail)?;
    let settle: Function = bridge.get("settle").map_err(fail)?;
    let status: Function = bridge.get("status").map_err(fail)?;
    let payload: Function = bridge.get("payload").map_err(fail)?;

    let started = start.call::<_, ()>((job.code.clone(),));
    if let Err(e) = started {
        return Err(fail(e));
    }

    let check_deadline = || {
        if Instant::now() >= job.deadline {
            shared.set_abort(ABORT_TIMEOUT);
        }
        shared.aborted()
    };
    loop {
        // Run every microtask the script has queued; a hostile loop of them is cut by the checks here and by the interrupt handler.
        let mut ran = 0u32;
        while ctx.execute_pending_job() {
            ran = ran.wrapping_add(1);
            if ran.is_multiple_of(256) {
                if let Some(reason) = check_deadline() {
                    return Err(reason);
                }
            }
            if let Some(reason) = shared.aborted() {
                return Err(reason);
            }
        }
        if let Some(reason) = check_deadline() {
            return Err(reason);
        }

        match status.call::<_, i32>(()).map_err(fail)? {
            1 => {
                let text: String = payload.call(()).map_err(fail)?;
                if text.len() > job.limits.max_result_bytes {
                    return Err(SandboxError::ResultTooLarge);
                }
                return serde_json::from_str(&text)
                    .map_err(|_| SandboxError::Script("the result is nested too deeply".into()));
            }
            2 => {
                let text: String = payload.call(()).map_err(fail)?;
                return Err(if text.contains("out of memory") {
                    SandboxError::Memory
                } else {
                    SandboxError::Script(text)
                });
            }
            _ => {}
        }

        // Nothing left to run: wait for a host call to answer. With none pending this waits out the deadline.
        let next = match local.borrow_mut().pop_front() {
            Some(response) => response,
            None => {
                let remaining = job.deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    shared.set_abort(ABORT_TIMEOUT);
                    return Err(SandboxError::Timeout);
                }
                match job.responses.recv_timeout(remaining) {
                    Ok(response) => response,
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        shared.set_abort(ABORT_TIMEOUT);
                        return Err(SandboxError::Timeout);
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        return Err(SandboxError::Script("the sandbox failed internally".into()))
                    }
                }
            }
        };
        let (ok, text, kind) = match next.result {
            Ok(text) => (true, text, String::new()),
            Err(e) => (false, e.message, e.kind.as_str().to_string()),
        };
        settle
            .call::<_, ()>((next.id, ok, text, kind))
            .map_err(fail)?;
    }
}
