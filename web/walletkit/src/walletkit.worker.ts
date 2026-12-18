import init, * as wasm from "./generated/walletkit.js";
import type {
  PoseGuardImages,
  PoseGuardPrompt,
} from "./generated/walletkit.js";
import type {
  Handle,
  PoseGuardReply,
  Ref,
  Request,
  Target,
  WorkerMessage,
} from "./protocol";
import { clearBytes } from "./protocol";
import { holdLivenessLock } from "./liveness";
import {
  isProverThread,
  serveAsProverThread,
  startProverThreadHelpers,
} from "./prover-threads";

const scope = globalThis as unknown as {
  onmessage: ((event: MessageEvent<Request | PoseGuardReply>) => void) | null;
  postMessage(message: WorkerMessage): void;
};

type RustObject = { free(): void };
type RustClass = { prototype: RustObject } & Record<string, unknown>;

const wasmExports = wasm as unknown as Record<string, unknown>;
/** Exports the page must not call: module setup, run by `initialize`. */
const INTERNAL = new Set([
  "default",
  "initSync",
  "start",
  "initializePersistentStorage",
  "runPoseGuardEnrollment",
  "startProverThreads",
  "runProverThread",
]);

const isClass = (value: unknown): value is RustClass =>
  typeof value === "function" &&
  typeof (value as unknown as Partial<RustClass>).prototype?.free ===
    "function";
const classes = Object.values(wasmExports).filter(isClass);

/**
 * Whether the page may call `name`. wasm-bindgen's own members (`__wrap`,
 * `__destroy_into_raw`, …) all start with `_`; `free` goes through `release`.
 */
const callable = (name: string) =>
  !name.startsWith("_") && name !== "free" && name !== "constructor";

/** The module's functions that the page may call, by name. */
const functions = new Map(
  Object.entries(wasmExports).filter(
    (entry): entry is [string, (...args: unknown[]) => unknown] =>
      callable(entry[0]) &&
      !INTERNAL.has(entry[0]) &&
      typeof entry[1] === "function" &&
      !isClass(entry[1]),
  ),
);

/** Live Rust objects, addressed by the page through opaque handles. */
const objects = new Map<Handle, RustObject>();
let nextHandle = 0;

let initialized = false;
// Set once an error cuts through running Rust code; see `isFatal`.
let crashed: Error | undefined;

interface WorkerPoseGuardAttempt {
  id: number;
  controller: AbortController;
  custodyPublicKey: Uint8Array;
  started: boolean;
  capture?: {
    resolve(images: PoseGuardImages): void;
    reject(error: Error): void;
  };
  images?: PoseGuardImages;
}

let poseGuard: WorkerPoseGuardAttempt | undefined;

// Run one complete request at a time so awaited operations cannot interleave
// and race the worker's shared state.
let queue = Promise.resolve();

// The threaded build starts its prover threads from this same script.
if (isProverThread())
  serveAsProverThread(init, wasmExports.runProverThread as () => void);
else scope.onmessage = handleMessage;

function handleMessage({ data }: MessageEvent<Request | PoseGuardReply>) {
  if (data.op === "poseGuardImages" || data.op === "cancelPoseGuard") {
    handlePoseGuardReply(data);
    return;
  }
  let attempt: WorkerPoseGuardAttempt | undefined;
  if (data.op === "enrollPoseGuard") {
    if (poseGuard) {
      clearBytes(data.custodyPublicKey);
      scope.postMessage({
        id: data.id,
        ok: false,
        error: {
          name: "Error",
          message: "PoseGuard enrollment already in progress",
        },
      });
      return;
    }
    // Register before queuing so abort can reach the attempt before it starts.
    attempt = {
      id: data.id,
      controller: new AbortController(),
      custodyPublicKey: data.custodyPublicKey,
      started: false,
    };
    poseGuard = attempt;
  }
  queue = queue.then(async () => {
    // A queued cancellation already replied and may have made room for a retry.
    if (attempt && poseGuard !== attempt) return;
    try {
      // A crashed module can still be closed; the client then terminates the worker.
      if (crashed && data.op !== "close") throw crashed;
      if (attempt) attempt.started = true;
      const result = await perform(data, attempt);
      scope.postMessage({ id: data.id, ok: true, result });
    } catch (error) {
      if (isFatal(error)) {
        crashed = new Error(
          `WalletKit crashed and must be reinitialized: ${error.message}`,
        );
      }
      scope.postMessage({
        id: data.id,
        ok: false,
        error: { ...serialize(error), ...(crashed && { fatal: true }) },
      });
    } finally {
      if (attempt) {
        clearBytes(attempt.custodyPublicKey);
        rejectPoseGuardCapture(
          attempt,
          new Error("PoseGuard enrollment ended"),
        );
        clearBytes(attempt.images);
        poseGuard = undefined;
      }
    }
  });
}

async function perform(
  request: Request,
  attempt: WorkerPoseGuardAttempt | undefined,
): Promise<unknown> {
  switch (request.op) {
    case "initialize":
      return initialize(request.wasmUrl, request.crashChannel);
    case "call":
      return call(request.target, request.args);
    case "enrollPoseGuard":
      if (!attempt) throw new Error("Missing PoseGuard enrollment attempt");
      if (!initialized) throw new Error("WalletKit is not initialized");
      return enrollPoseGuard(request, attempt);
    case "release":
      return release(request.handle);
    case "close":
      return close();
  }
}

/**
 * Whether `error` cut through running Rust code: a panic traps as a `RuntimeError`, and
 * a stack overflow throws a `RangeError`, or an `InternalError` in Firefox. No Rust
 * destructor runs then, so the module's state is unknown: a lock it held stays held,
 * and in the threaded build the next attempt to take it waits forever.
 */
function isFatal(error: unknown): error is Error {
  return (
    error instanceof WebAssembly.RuntimeError ||
    error instanceof RangeError ||
    (error instanceof Error && error.name === "InternalError")
  );
}

function enrollPoseGuard(
  request: Extract<Request, { op: "enrollPoseGuard" }>,
  attempt: WorkerPoseGuardAttempt,
) {
  const capture = (prompt: PoseGuardPrompt) =>
    requestPoseGuardCapture(attempt, prompt);
  attempt.controller.signal.throwIfAborted();
  return wasm.runPoseGuardEnrollment(
    request.configJson,
    request.sub,
    attempt.custodyPublicKey,
    capture,
    attempt.controller.signal,
  );
}

function requestPoseGuardCapture(
  attempt: WorkerPoseGuardAttempt,
  prompt: PoseGuardPrompt,
) {
  attempt.controller.signal.throwIfAborted();
  return new Promise<PoseGuardImages>((resolve, reject) => {
    attempt.capture = { resolve, reject };
    scope.postMessage({
      id: attempt.id,
      event: "poseGuardCaptureRequested",
      prompt,
    });
  });
}

function handlePoseGuardReply(reply: PoseGuardReply) {
  const attempt = poseGuard?.id === reply.id ? poseGuard : undefined;
  if (reply.op === "cancelPoseGuard") {
    if (!attempt) return;
    const reason = new DOMException(
      "PoseGuard enrollment was cancelled",
      "AbortError",
    );
    rejectPoseGuardCapture(attempt, reason);
    attempt.controller.abort(reason);
    if (!attempt.started) {
      clearBytes(attempt.custodyPublicKey);
      poseGuard = undefined;
      scope.postMessage({
        id: attempt.id,
        ok: false,
        error: serialize(reason),
      });
    }
    return;
  }
  const capture = attempt?.capture;
  if (!attempt || !capture || attempt.controller.signal.aborted) {
    clearBytes(reply.images);
    return;
  }
  attempt.capture = undefined;
  attempt.images = reply.images;
  capture.resolve(reply.images);
}

function rejectPoseGuardCapture(
  attempt: WorkerPoseGuardAttempt,
  reason: Error,
) {
  const capture = attempt.capture;
  attempt.capture = undefined;
  capture?.reject(reason);
}

/** Exported only by the threaded build (`dist/threaded`). */
const startProverThreads = wasmExports.startProverThreads as
  | ((
      available: number,
      startHelpers: (
        module: WebAssembly.Module,
        memory: WebAssembly.Memory,
        count: number,
      ) => Promise<void>,
    ) => Promise<void>)
  | undefined;

async function initialize(
  wasmUrl: string,
  crashChannel: string,
): Promise<void> {
  if (initialized) throw new Error("WalletKit is already initialized");
  await holdLivenessLock(crashChannel);
  if (startProverThreads) {
    if (!globalThis.crossOriginIsolated)
      throw new Error(
        "The threaded WalletKit build needs a cross-origin isolated page (COOP and COEP headers)",
      );
    copySharedWebSocketSends();
  }
  await init({ module_or_path: new URL(wasmUrl) });
  await startProverThreads?.(
    navigator.hardwareConcurrency,
    (module, memory, count) =>
      startProverThreadHelpers({ module, memory, crashChannel }, count),
  );
  await installPersistentStorage();
  initialized = true;
}

/**
 * `WebSocket.send` rejects views of shared memory, and the OPRF and selfie enrollment
 * clients send bytes straight from the module's memory. The threaded build copies them.
 */
function copySharedWebSocketSends(): void {
  const send = WebSocket.prototype.send;
  WebSocket.prototype.send = function (data) {
    const shared =
      ArrayBuffer.isView(data) && data.buffer instanceof SharedArrayBuffer;
    send.call(
      this,
      shared
        ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength).slice()
        : data,
    );
  };
}

/**
 * Backoff before each retry of the OPFS pool install. A context that just closed
 * (a reload, a remount) releases its handles asynchronously, so its successor can
 * briefly see the pool as owned. About 3 s in total, then the error is reported.
 */
const POOL_RETRY_DELAYS_MS = [100, 200, 400, 800, 1600];

async function installPersistentStorage(): Promise<void> {
  for (let attempt = 0; ; attempt++) {
    try {
      return await wasm.initializePersistentStorage();
    } catch (error) {
      const delay = POOL_RETRY_DELAYS_MS[attempt];
      // Every install failure has code `PersistentStorage`; only another context
      // holding the pool is transient. sqlite-wasm-vfs (pinned) reports that as a
      // failure to create a sync access handle. Not-supported, directory and
      // quota failures are reported at once.
      const { code, message } = error as { code?: unknown; message?: unknown };
      const poolBusy =
        code === "PersistentStorage" &&
        typeof message === "string" &&
        message.includes("creating sync access handle");
      if (!poolBusy || delay === undefined) throw error;
      // Jitter so contexts racing for the pool do not retry in lockstep.
      await new Promise((resolve) =>
        setTimeout(resolve, delay * (0.5 + Math.random() / 2)),
      );
    }
  }
}

async function call(target: Target, encodedArgs: unknown[]): Promise<unknown> {
  if (!initialized) throw new Error("WalletKit is not initialized");
  let result: unknown;
  try {
    result = invoke(target, encodedArgs.map(resolve));
  } finally {
    // wasm-bindgen copies byte arguments into Rust during the call itself, so clear
    // the page's copies (seeds, keys) now: not after a network call settles, which
    // may take long. Also cleared when an argument fails to resolve.
    clearBytes(encodedArgs);
  }
  return reveal(await result);
}

/** Calls only functions and methods the Rust module exports. */
function invoke(target: Target, args: unknown[]): unknown {
  if ("function" in target) {
    const fn = functions.get(target.function);
    if (!fn) throw new Error(`Unknown function: ${target.function}`);
    return fn(...args);
  }
  if ("class" in target) {
    const cls = Object.hasOwn(wasmExports, target.class)
      ? wasmExports[target.class]
      : undefined;
    if (!isClass(cls)) throw new Error(`Unknown class: ${target.class}`);
    return own(cls, target.static, `${target.class}.${target.static}`)(...args);
  }
  const object = objects.get(target.handle);
  if (!object) throw new Error("WalletKit object was released");
  const method = own(
    Object.getPrototypeOf(object),
    target.method,
    target.method,
  );
  return method.apply(object, args);
}

/** An own function property of `home` that the page may call. */
function own(
  home: Record<string, unknown>,
  name: string,
  label: string,
): (...args: unknown[]) => unknown {
  const value = Object.hasOwn(home, name) ? home[name] : undefined;
  if (!callable(name) || typeof value !== "function")
    throw new Error(`Unknown function: ${label}`);
  return value as (...args: unknown[]) => unknown;
}

/** Swaps handles from the page for the Rust objects they refer to. */
function resolve(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(resolve);
  if (typeof value === "object" && value !== null && "$ref" in value) {
    const object = objects.get((value as Ref).$ref);
    if (!object) throw new Error("WalletKit object was released");
    return object;
  }
  return value;
}

/** Keeps Rust objects in the worker and returns handles for the page. */
function reveal(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(reveal);
  if (classes.some((cls) => value instanceof (cls as unknown as Function))) {
    const handle = nextHandle++;
    objects.set(handle, value as RustObject);
    return { $ref: handle } satisfies Ref;
  }
  return value;
}

function release(handle: Handle): void {
  const object = objects.get(handle);
  objects.delete(handle);
  object?.free();
}

function close(): void {
  // The client terminates this worker after the reply, releasing the OPFS pool.
  // A crashed module cannot run destructors, so ignore their failures.
  for (const handle of [...objects.keys()]) {
    try {
      release(handle);
    } catch (error) {
      if (!crashed) throw error;
    }
  }
}

function serialize(error: unknown): {
  name: string;
  message: string;
  code?: string;
} {
  if (!(error instanceof Error))
    return { name: "Error", message: String(error) };
  const { detail, code } = error as { detail?: unknown; code?: unknown };
  return {
    name: error.name,
    message:
      typeof detail === "string"
        ? `${error.message} (${detail})`
        : error.message,
    ...(typeof code === "string" && { code }),
  };
}
