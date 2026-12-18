// The sandbox bridge. Evaluated once per run, in a fresh context, before any agent code.
// It captures every intrinsic it relies on, closes the ways of compiling code from strings,
// removes every global that is not on the allow-list, freezes the intrinsics, and builds the
// only objects agent code gets: `dtc`, `console` and `args`.
// Nothing here is reachable from agent code except through those three globals.
(function (hostRequest, hostLog, apisJson, argsJson) {
  "use strict";
  const G = globalThis;

  // ---- capture, before anything can be replaced -------------------------------------------
  const ObjectC = Object;
  const defineProperty = ObjectC.defineProperty;
  const freeze = ObjectC.freeze;
  const create = ObjectC.create;
  const getPrototypeOf = ObjectC.getPrototypeOf;
  const getOwnPropertyNames = ObjectC.getOwnPropertyNames;
  const getOwnPropertySymbols = ObjectC.getOwnPropertySymbols;
  const getOwnPropertyDescriptor = ObjectC.getOwnPropertyDescriptor;
  const deleteProperty = Reflect.deleteProperty;
  const apply = Reflect.apply;
  const JSONC = JSON;
  const stringify = JSONC.stringify;
  const parse = JSONC.parse;
  const PromiseC = Promise;
  const promiseThen = PromiseC.prototype.then;
  const ErrorC = Error;
  const TypeErrorC = TypeError;
  const StringC = String;
  const ProxyC = Proxy;
  const WeakSetC = WeakSet;
  const FunctionC = Function;
  const AsyncFunction = getPrototypeOf(async function () {}).constructor;
  const errorPrototypes = [
    ErrorC.prototype, EvalError.prototype, RangeError.prototype, ReferenceError.prototype,
    SyntaxError.prototype, TypeError.prototype, URIError.prototype,
  ];
  if (typeof AggregateError === "function") errorPrototypes.push(AggregateError.prototype);
  if (typeof InternalError === "function") errorPrototypes.push(InternalError.prototype);

  // ---- no compiling code from strings ------------------------------------------------------
  // `eval` goes with the global sweep below. Every route to a Function constructor is replaced,
  // and the AsyncFunction constructor captured above is the bridge's alone.
  function makeBlocked(proto) {
    const blocked = function () {
      throw new TypeErrorC("compiling code from a string is not available in the sandbox");
    };
    defineProperty(blocked, "prototype", { value: proto, writable: false, enumerable: false, configurable: false });
    return blocked;
  }
  const functionKinds = [
    FunctionC.prototype,
    getPrototypeOf(async function () {}),
    getPrototypeOf(function* () {}),
    getPrototypeOf(async function* () {}),
  ];
  let blockedFunction = null;
  for (let i = 0; i < functionKinds.length; i++) {
    const blocked = makeBlocked(functionKinds[i]);
    if (i === 0) blockedFunction = blocked;
    defineProperty(functionKinds[i], "constructor", { value: blocked, writable: false, enumerable: false, configurable: false });
  }

  // ---- the global sweep: only these names survive ----------------------------------------
  const ALLOWED = [
    "Object", "Function", "Array", "Number", "Boolean", "String", "Symbol", "BigInt", "Math", "Date",
    "JSON", "Reflect", "Proxy", "Promise", "Map", "Set", "WeakMap", "WeakSet", "ArrayBuffer", "DataView",
    "Int8Array", "Uint8Array", "Uint8ClampedArray", "Int16Array", "Uint16Array", "Int32Array",
    "Uint32Array", "Float16Array", "Float32Array", "Float64Array", "BigInt64Array", "BigUint64Array",
    "Iterator", "RegExp", "Error", "EvalError", "RangeError", "ReferenceError", "SyntaxError", "TypeError",
    "URIError", "AggregateError", "InternalError", "parseInt", "parseFloat", "isNaN", "isFinite",
    "decodeURI", "decodeURIComponent", "encodeURI", "encodeURIComponent", "escape", "unescape",
    "NaN", "Infinity", "undefined", "globalThis",
  ];
  const allowedMap = create(null);
  for (let i = 0; i < ALLOWED.length; i++) allowedMap[ALLOWED[i]] = true;
  const globalNames = getOwnPropertyNames(G);
  for (let i = 0; i < globalNames.length; i++) {
    if (allowedMap[globalNames[i]] !== true) deleteProperty(G, globalNames[i]);
  }
  defineProperty(G, "Function", { value: blockedFunction, writable: true, enumerable: false, configurable: true });

  // ---- freeze the intrinsics -------------------------------------------------------------
  // Error prototypes stay writable: `this.name = ...` in a subclass constructor must keep working.
  const skip = new WeakSetC();
  for (let i = 0; i < errorPrototypes.length; i++) skip.add(errorPrototypes[i]);
  skip.add(G);
  const seen = new WeakSetC();
  const stack = [];
  const roots = [];
  for (let i = 0; i < ALLOWED.length; i++) {
    const d = getOwnPropertyDescriptor(G, ALLOWED[i]);
    if (d !== undefined && "value" in d) roots.push(d.value);
  }
  roots.push(
    [][Symbol.iterator](), ""[Symbol.iterator](), new Map().entries(), new Set().values(),
    (function* () {})(), (async function* () {})(), functionKinds[1], functionKinds[2], functionKinds[3],
  );
  for (let i = 0; i < roots.length; i++) stack.push(roots[i]);
  while (stack.length > 0) {
    const o = stack.pop();
    if (o === null || (typeof o !== "object" && typeof o !== "function")) continue;
    if (seen.has(o) || skip.has(o)) continue;
    seen.add(o);
    freeze(o);
    stack.push(getPrototypeOf(o));
    const names = getOwnPropertyNames(o);
    const symbols = getOwnPropertySymbols(o);
    for (let i = 0; i < names.length + symbols.length; i++) {
      const key = i < names.length ? names[i] : symbols[i - names.length];
      const d = getOwnPropertyDescriptor(o, key);
      if (d === undefined) continue;
      if ("value" in d) stack.push(d.value);
      else { stack.push(d.get); stack.push(d.set); }
    }
  }

  // ---- reading an error safely -------------------------------------------------------------
  function describe(e) {
    try {
      let text;
      if (e !== null && typeof e === "object") {
        const message = e.message;
        if (typeof message === "string") {
          const name = e.name;
          text = typeof name === "string" && name !== "Error" && name !== "" ? name + ": " + message : message;
        } else {
          text = apply(stringify, JSONC, [e]);
          if (typeof text !== "string") text = "an object was thrown";
        }
      } else if (e === null || e === undefined) {
        // The engine throws a bare null when it cannot allocate the error object itself, so this is usually the memory limit.
        text = StringC(e) + " was thrown (the engine does this when it runs out of memory)";
      } else {
        text = StringC(e);
      }
      return text.length > 4096 ? text.slice(0, 4096) + "..." : text;
    } catch (_) {
      return "the script threw a value that could not be described";
    }
  }

  // ---- console ---------------------------------------------------------------------------
  function format(list) {
    let out = "";
    for (let i = 0; i < list.length; i++) {
      const v = list[i];
      let s;
      try {
        if (typeof v === "string") s = v;
        else if (typeof v === "bigint") s = StringC(v) + "n";
        else if (typeof v === "object" && v !== null) {
          s = v instanceof ErrorC ? describe(v) : apply(stringify, JSONC, [v]);
          if (typeof s !== "string") s = StringC(v);
        } else s = StringC(v);
      } catch (_) {
        s = "[unprintable]";
      }
      out += i === 0 ? s : " " + s;
    }
    return out;
  }
  const consoleObject = create(null);
  function addLevel(name, level) {
    defineProperty(consoleObject, name, {
      value: freeze(function () { hostLog(level, format(arguments)); }),
      enumerable: true,
    });
  }
  addLevel("log", "log");
  addLevel("info", "log");
  addLevel("debug", "log");
  addLevel("warn", "warn");
  addLevel("error", "error");
  freeze(consoleObject);

  // ---- the result: a bridge-owned serializer ----------------------------------------------
  function where(key) { return key === "" ? "" : ' at "' + StringC(key) + '"'; }
  function replacer(key, value) {
    const t = typeof value;
    if (t === "function") throw new TypeErrorC("the result contains a function" + where(key));
    if (t === "symbol") throw new TypeErrorC("the result contains a symbol" + where(key));
    if (t === "bigint") throw new TypeErrorC("the result contains a BigInt" + where(key) + ", which JSON cannot hold");
    return value;
  }
  function serialize(v) {
    if (v === undefined) return "null";
    const s = apply(stringify, JSONC, [v, replacer]);
    if (s === undefined) throw new TypeErrorC("the result is not JSON-serializable");
    return s;
  }

  // ---- host calls ----------------------------------------------------------------------
  const pending = create(null);
  let nextCall = 0;
  function invoke(api, op, callArgs) {
    return new PromiseC(function (resolve, reject) {
      let json;
      try {
        json = callArgs === undefined ? "{}" : apply(stringify, JSONC, [callArgs]);
        if (json === undefined) throw new TypeErrorC("call arguments must be JSON-serializable");
      } catch (e) {
        reject(e);
        return;
      }
      const id = ++nextCall;
      pending[id] = { resolve: resolve, reject: reject };
      if (hostRequest(id, api, op, json) !== 0) {
        delete pending[id];
        reject(new ErrorC("the call was not made: the run has used its host call budget"));
      }
    });
  }
  function makeHostError(message, kind) {
    const e = new ErrorC(message);
    defineProperty(e, "name", { value: "HostError", enumerable: false, writable: true, configurable: true });
    defineProperty(e, "kind", { value: kind, enumerable: true, writable: false, configurable: false });
    return e;
  }
  function settle(id, ok, text, kind) {
    const entry = pending[id];
    if (entry === undefined) return;
    delete pending[id];
    try {
      if (ok) entry.resolve(apply(parse, JSONC, [text]));
      else entry.reject(makeHostError(text, kind));
    } catch (e) {
      entry.reject(e);
    }
  }

  function validOperation(key) {
    if (typeof key !== "string" || key.length === 0 || key.length > 128) return false;
    if (key === "then" || key === "toJSON" || key === "constructor" || key === "__proto__" || key === "prototype") return false;
    for (let i = 0; i < key.length; i++) {
      const c = key.charCodeAt(i);
      const letter = (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c === 36;
      const digit = c >= 48 && c <= 57;
      if (!(letter || (digit && i > 0))) return false;
    }
    return true;
  }
  function makeApi(api) {
    const cache = create(null);
    const handler = create(null);
    handler.get = function (_target, key) {
      if (!validOperation(key)) return undefined;
      let f = cache[key];
      if (f === undefined) {
        f = freeze((callArgs) => invoke(api, key, callArgs));
        cache[key] = f;
      }
      return f;
    };
    handler.has = function () { return false; };
    handler.set = function () { return false; };
    handler.defineProperty = function () { return false; };
    handler.deleteProperty = function () { return false; };
    handler.ownKeys = function () { return []; };
    handler.getOwnPropertyDescriptor = function () { return undefined; };
    handler.getPrototypeOf = function () { return null; };
    handler.setPrototypeOf = function () { return false; };
    handler.preventExtensions = function () { return true; };
    freeze(handler);
    return new ProxyC(freeze(create(null)), handler);
  }

  const dtc = create(null);
  const apiList = apply(parse, JSONC, [apisJson]);
  for (let i = 0; i < apiList.length; i++) {
    defineProperty(dtc, apiList[i], { value: makeApi(apiList[i]), enumerable: true });
  }
  freeze(dtc);

  defineProperty(G, "dtc", { value: dtc, writable: false, enumerable: true, configurable: false });
  defineProperty(G, "console", { value: consoleObject, writable: false, enumerable: true, configurable: false });
  defineProperty(G, "args", { value: apply(parse, JSONC, [argsJson]), writable: true, enumerable: true, configurable: true });

  // ---- running the code -----------------------------------------------------------------
  let status = 0;
  let payload = "";
  function finishOk(value) {
    try { payload = serialize(value); status = 1; }
    catch (e) { payload = describe(e); status = 2; }
  }
  function finishErr(e) { payload = describe(e); status = 2; }
  function start(code) {
    let fn;
    try { fn = new AsyncFunction('"use strict";\n' + code); }
    catch (e) { finishErr(e); return; }
    let promise;
    try { promise = fn(); }
    catch (e) { finishErr(e); return; }
    apply(promiseThen, promise, [finishOk, finishErr]);
  }
  return { start: start, settle: settle, status: function () { return status; }, payload: function () { return payload; } };
})
