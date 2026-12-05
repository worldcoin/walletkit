import { createApi, decode, encode } from "./remote";
import type { PoseGuardCapture, Rpc, WalletKit } from "./remote";
import { isRecord, PROVER_THREAD_CRASHED } from "./protocol";
import type {
  Handle,
  Ping,
  PoseGuardReply,
  Request,
  Response,
  Target,
  WorkerEvent,
  WorkerMessage,
} from "./protocol";
import type {
  PoseGuardImages,
  PoseGuardPrompt,
  SelfieEnrollmentResult,
} from "./generated/walletkit.js";

export type {
  ActivityQuery,
  Authenticator,
  Credential,
  CredentialStore,
  EmbeddedZkArtifacts,
  FieldElement,
  InitializingAuthenticator,
  PoseGuardCapture,
  PoseGuardOptions,
  ProofRequest,
  ProofResponse,
  RemoteClass,
  RemoteObject,
  StorageKeys,
  StoragePaths,
  WalletKit,
} from "./remote";
// Records are plain data and need no proxy.
export type {
  ActivityEntry,
  ActivityFailureReason,
  ActivityMetadata,
  ActivityOutcome,
  CredentialConstraintsCheckItem,
  CredentialConstraintsCheckResult,
  CredentialRecord,
  Environment,
  GatewayRequestStatus,
  LogLevel,
  RecoveryData,
  RecoveryUpdateSignature,
  Region,
  RegistrationStatus,
  FaceEmbedding,
  SelfieEmbeddingResult,
  PoseGuardImages,
  PoseGuardPrompt,
  PoseGuardTarget,
  SelfieCaptureFailure,
  SelfieChallengeFailure,
  SelfieEnrollmentBundle,
  SelfieEnrollmentField,
  SelfieEnrollmentResult,
  SelfieFailure,
} from "./generated/walletkit.js";

export interface InitializeOptions {
  workerUrl?: string | URL;
  wasmUrl?: string | URL;
  /** Abort initialization and release the worker (for example on unmount). */
  signal?: AbortSignal;
}

/** How long `close()` waits for the worker before terminating it. */
const CLOSE_TIMEOUT_MS = 5000;

/**
 * How long a worker with a pending request may answer nothing before the client stops
 * it as stuck. Only synchronous Rust code, such as a proof, keeps a worker from
 * answering, and a proof takes seconds at most.
 */
const UNRESPONSIVE_TIMEOUT_MS = 2 * 60_000;
/** How often the client pings a worker with a pending request. */
const PING_INTERVAL_MS = 10_000;

// Match MAX_SUB_BYTES in crates/walletkit-web/src/enrollment.rs.
const MAX_SUB_BYTES = 66;

type Distribute<T> = T extends unknown ? Omit<T, "id"> : never;
type Message = Distribute<Request>;

interface PoseGuardAttempt {
  id: number;
  capture: PoseGuardCapture;
  controller: AbortController;
  prompted: boolean;
  cancellation?: { reason: unknown };
}

class WorkerClient implements Rpc {
  private nextId = 0;
  private pending = new Map<
    number,
    { resolve(value: unknown): void; reject(reason: unknown): void }
  >();
  private stopped = false;
  /** Why the client stopped; any value, since an `AbortSignal` reason can be one. */
  private stopReason: unknown;
  private closing?: Promise<void>;
  private poseGuard?: PoseGuardAttempt;
  /**
   * @internal The `BroadcastChannel` on which the instance's workers report a crash
   * or announce their liveness locks. Unique per instance, so it stops only this one.
   */
  readonly crashChannel = `walletkit-crash-${randomHex(16)}`;
  private readonly crashes = new BroadcastChannel(this.crashChannel);
  /** Aborts the requests for liveness locks once the client stops the workers itself. */
  private readonly unwatch = new AbortController();
  /** When the worker last sent a message, by `performance.now()`. */
  private lastHeard = 0;
  private pinger?: ReturnType<typeof setInterval>;

  /** @internal Use initializeWalletKit(). */
  constructor(private readonly worker: Worker) {
    worker.onmessage = ({ data }: MessageEvent<WorkerMessage>) => {
      this.lastHeard = performance.now();
      if (!("event" in data)) this.handleResponse(data);
      else if (data.event === "poseGuardCaptureRequested")
        this.handleEvent(data);
    };
    worker.onerror = (event) =>
      this.stop(new Error(event.message || "WalletKit worker failed"));
    worker.onmessageerror = () =>
      this.stop(new Error("WalletKit worker message could not be decoded"));
    // A proof blocks the worker, so it cannot relay a crashed prover thread itself.
    this.crashes.onmessage = ({ data }: MessageEvent<unknown>) => {
      if (data === PROVER_THREAD_CRASHED)
        this.stop(
          new Error(
            "WalletKit crashed and must be reinitialized: a prover thread crashed",
          ),
        );
      else if (isRecord(data) && typeof data.held === "string")
        this.watchLiveness(data.held);
    };
  }

  /** Stops the client as soon as the worker holding `lock` stops (`liveness.ts`). */
  private watchLiveness(lock: string) {
    navigator.locks
      .request(lock, { signal: this.unwatch.signal }, () =>
        this.stop(
          new Error(
            "WalletKit crashed and must be reinitialized: one of its workers stopped",
          ),
        ),
      )
      .catch((error: unknown) => {
        // `stop` aborts the requests before it terminates the workers.
        if (!this.unwatch.signal.aborted) throw error;
      });
  }

  /**
   * Sends a request to the worker and returns a promise that is settled by the
   * response with the matching request ID. Rejects immediately if the client is
   * closing or closed.
   */
  send(message: Message, transfer: Transferable[] = []): Promise<unknown> {
    return this.request({ ...message, id: this.nextId++ }, transfer);
  }

  private request(
    message: Request,
    transfer: Transferable[],
  ): Promise<unknown> {
    if (this.stopped) return Promise.reject(this.stopReason);
    if (this.closing && message.op !== "close")
      return Promise.reject(new Error("WalletKit is closed"));
    const { id } = message;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.watchResponsiveness();
      try {
        this.worker.postMessage(message, transfer);
      } catch (error) {
        this.pending.delete(id);
        reject(error);
      }
    });
  }

  async call(target: Target, args: unknown[]): Promise<unknown> {
    const transfer: ArrayBuffer[] = [];
    let reply: Promise<unknown>;
    try {
      const encoded = args.map((arg) => encode(this, arg, transfer));
      reply = this.send({ op: "call", target, args: encoded }, transfer);
    } finally {
      // Transferred buffers are now detached and empty. Any copy left behind, because
      // encoding failed part-way or nothing was posted, is cleared here instead of
      // waiting for garbage collection.
      clearUnsent(transfer);
    }
    return decode(this, await reply);
  }

  enrollSelfieWithPoseGuard: WalletKit["enrollSelfieWithPoseGuard"] = async (
    configJson,
    sub,
    custodyPublicKey,
    capture,
    { signal } = {},
  ) => {
    signal?.throwIfAborted();
    if (this.stopped) throw this.stopReason;
    if (this.closing) throw new Error("WalletKit is closed");
    if (this.poseGuard)
      throw new Error("PoseGuard enrollment already in progress");
    if (typeof configJson !== "string" || typeof sub !== "string")
      throw new TypeError("Expected configJson and sub strings");
    if (
      sub.length === 0 ||
      sub.length > MAX_SUB_BYTES ||
      new TextEncoder().encode(sub).length > MAX_SUB_BYTES
    )
      throw new TypeError(
        `\`sub\` must contain 1 to ${MAX_SUB_BYTES} UTF-8 bytes`,
      );
    if (typeof capture !== "function")
      throw new TypeError("Expected a capture callback");
    if (
      !(custodyPublicKey instanceof Uint8Array) ||
      custodyPublicKey.length !== 32
    )
      throw new TypeError("custodyPublicKey must contain 32 bytes");

    const attempt: PoseGuardAttempt = {
      id: this.nextId++,
      capture,
      controller: new AbortController(),
      prompted: false,
    };
    this.poseGuard = attempt;
    const abort = () => this.cancelPoseGuard(attempt, signal?.reason);
    signal?.addEventListener("abort", abort, { once: true });

    try {
      const key = new Uint8Array(custodyPublicKey);
      let reply: Promise<unknown>;
      try {
        reply = this.request(
          {
            id: attempt.id,
            op: "enrollPoseGuard",
            configJson,
            sub,
            custodyPublicKey: key,
          },
          [key.buffer],
        );
      } finally {
        clearUnsent([key.buffer]);
      }
      const result = (await reply) as SelfieEnrollmentResult;
      if (attempt.cancellation) throw attempt.cancellation.reason;
      return result;
    } catch (error) {
      const reason = attempt.cancellation ? attempt.cancellation.reason : error;
      attempt.controller.abort(reason);
      throw reason;
    } finally {
      signal?.removeEventListener("abort", abort);
      this.poseGuard = undefined;
    }
  };

  private async sendPoseGuardImages(
    attempt: PoseGuardAttempt,
    prompt: PoseGuardPrompt,
  ) {
    const transfer: ArrayBuffer[] = [];
    try {
      const images = await attempt.capture(prompt, attempt.controller.signal);
      if (this.poseGuard !== attempt || attempt.controller.signal.aborted)
        return;
      const checked = validatePoseGuardImages(images);
      const copy = (image: Uint8Array) => {
        const owned = new Uint8Array(image);
        transfer.push(owned.buffer);
        return owned;
      };
      const [first, second, third] = checked.captures;
      this.worker.postMessage(
        {
          id: attempt.id,
          op: "poseGuardImages",
          images: {
            centralPng: copy(checked.centralPng),
            captures: [copy(first), copy(second), copy(third)],
          },
        } satisfies PoseGuardReply,
        transfer,
      );
    } catch (error) {
      this.cancelPoseGuard(attempt, error);
    } finally {
      clearUnsent(transfer);
    }
  }

  private cancelPoseGuard(attempt: PoseGuardAttempt, reason: unknown) {
    if (
      this.poseGuard !== attempt ||
      attempt.cancellation ||
      !this.pending.has(attempt.id)
    )
      return;
    attempt.cancellation = { reason };
    attempt.controller.abort(reason);
    try {
      this.worker.postMessage({
        id: attempt.id,
        op: "cancelPoseGuard",
      } satisfies PoseGuardReply);
    } catch (error) {
      this.stop(error);
    }
  }

  release(handle: Handle): void {
    // Best effort: a stopped worker has already dropped its objects.
    this.send({ op: "release", handle }).catch(() => {});
  }

  /**
   * Releases every Rust object, then terminates the worker. The worker handles
   * requests in order, so a call that never settles would block the reply: after
   * {@link CLOSE_TIMEOUT_MS} the worker is terminated and the promise rejects.
   */
  close = (): Promise<void> => {
    if (this.stopped) return Promise.resolve();
    return (this.closing ??= Promise.resolve().then(() =>
      this.closeWithDeadline(),
    ));
  };

  /** Whether this instance can no longer serve calls: closed, terminated or crashed. */
  isStopped = (): boolean => this.stopped;

  /** Immediately stops the worker and rejects pending calls. */
  terminate = (): void => {
    this.abort(new Error("WalletKit was terminated"));
  };

  /** Stops the worker and rejects pending calls with `reason`, whatever it is. */
  abort(reason: unknown): void {
    this.stop(reason);
  }

  private async closeWithDeadline(): Promise<void> {
    if (this.poseGuard)
      this.cancelPoseGuard(this.poseGuard, new Error("WalletKit is closing"));
    let timer: ReturnType<typeof setTimeout> | undefined;
    const deadline = new Promise<never>((_, reject) => {
      timer = setTimeout(
        () =>
          reject(
            new Error(
              `WalletKit did not close within ${CLOSE_TIMEOUT_MS} ms; the worker was terminated`,
            ),
          ),
        CLOSE_TIMEOUT_MS,
      );
    });
    try {
      await Promise.race([this.send({ op: "close" }), deadline]);
    } finally {
      clearTimeout(timer);
      this.stop(new Error("WalletKit is closed"));
    }
  }

  /**
   * While a request is pending, pings the worker, and stops the client once the worker
   * has answered nothing for {@link UNRESPONSIVE_TIMEOUT_MS}.
   */
  private watchResponsiveness() {
    if (this.pinger !== undefined) return;
    this.lastHeard = performance.now();
    this.pinger = setInterval(() => {
      if (this.pending.size === 0) {
        clearInterval(this.pinger);
        this.pinger = undefined;
      } else if (performance.now() - this.lastHeard > UNRESPONSIVE_TIMEOUT_MS) {
        this.stop(
          new Error(
            `WalletKit didn't respond for ${UNRESPONSIVE_TIMEOUT_MS / 60_000} minutes and must be reinitialized`,
          ),
        );
      } else {
        this.worker.postMessage({ op: "ping" } satisfies Ping);
      }
    }, PING_INTERVAL_MS);
  }

  private handleEvent({
    id,
    prompt,
  }: Extract<WorkerEvent, { event: "poseGuardCaptureRequested" }>) {
    const attempt = this.poseGuard;
    if (attempt?.id !== id || attempt.cancellation || !this.pending.has(id))
      return;
    if (attempt.prompted) {
      this.cancelPoseGuard(
        attempt,
        new Error("Unexpected PoseGuard capture request"),
      );
      return;
    }
    attempt.prompted = true;
    void this.sendPoseGuardImages(attempt, prompt);
  }

  private handleResponse(response: Response) {
    const pending = this.pending.get(response.id);
    if (!pending) return;
    this.pending.delete(response.id);
    if (response.ok) pending.resolve(response.result);
    else {
      const { name, message } = response.error;
      const error =
        name === "TypeError" ? new TypeError(message) : new Error(message);
      error.name = name;
      if (response.error.code)
        Object.assign(error, { code: response.error.code });
      pending.reject(error);
      // A trapped module cannot recover: stop, so every later call fails fast with
      // this error and `isStopped()` tells the app to reinitialize.
      if (response.error.fatal) this.stop(error);
    }
  }

  private stop(reason: unknown) {
    if (!this.stopped) {
      this.stopped = true;
      this.stopReason = reason;
    }
    this.unwatch.abort();
    clearInterval(this.pinger);
    this.worker.terminate();
    this.crashes.close();
    for (const pending of this.pending.values()) pending.reject(reason);
    this.pending.clear();
  }
}

/**
 * Unlike `crypto.randomUUID`, works on an insecure page too, which then gets the
 * worker's own error about what is missing.
 */
function randomHex(bytes: number): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(bytes)), (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");
}

function clearUnsent(transfer: ArrayBuffer[]) {
  for (const buffer of transfer) {
    // Buffers already transferred are detached.
    if (buffer.byteLength > 0) new Uint8Array(buffer).fill(0);
  }
}

function validatePoseGuardImages(value: unknown): PoseGuardImages {
  if (!isRecord(value))
    throw new TypeError(
      "PoseGuard capture must return a plain object with centralPng and captures",
    );
  const { centralPng, captures } = value;
  // Match the MAX_IMAGE_BYTES and PNG signature checks in crates/walletkit-web/src/enrollment.rs.
  const maxImageBytes = 8 * 1024 * 1024;
  const pngSignature = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
  const validImage = (image: unknown): image is Uint8Array =>
    image instanceof Uint8Array &&
    image.length > 0 &&
    image.length <= maxImageBytes;
  if (
    !validImage(centralPng) ||
    !pngSignature.every((byte, index) => centralPng[index] === byte)
  )
    throw new TypeError("centralPng must be a PNG no larger than 8 MiB");
  if (!Array.isArray(captures) || captures.length !== 3)
    throw new TypeError("Expected three PoseGuard capture images");
  const [first, second, third] = captures;
  if (!validImage(first) || !validImage(second) || !validImage(third))
    throw new TypeError(
      "Each PoseGuard capture must be a nonempty Uint8Array no larger than 8 MiB",
    );
  return { centralPng, captures: [first, second, third] };
}

/**
 * Loads WASM and persistent OPFS storage in a package-managed dedicated worker.
 *
 * Open the account's storage with `StorageKeys` and `StoragePaths` on the returned
 * API, as the Swift and Kotlin bindings do.
 */
export async function initializeWalletKit(
  options: InitializeOptions = {},
): Promise<WalletKit> {
  options.signal?.throwIfAborted();

  // Keep this literal form: supported bundlers discover and emit the worker asset.
  const worker = options.workerUrl
    ? new Worker(new URL(options.workerUrl, globalThis.location.href), {
        type: "module",
      })
    : new Worker(new URL("./walletkit.worker.js", import.meta.url), {
        type: "module",
      });

  const client = new WorkerClient(worker);
  // Reject with the signal's own reason, like `signal.throwIfAborted()` does.
  const abort = () => client.abort(options.signal?.reason);

  options.signal?.addEventListener("abort", abort, { once: true });

  try {
    const wasmUrl = options.wasmUrl
      ? new URL(options.wasmUrl, globalThis.location.href).href
      : new URL(
          new URL("./generated/walletkit.wasm", import.meta.url).href,
          globalThis.location.href,
        ).href;

    await client.send({
      op: "initialize",
      wasmUrl,
      crashChannel: client.crashChannel,
    });

    return createApi(client, client);
  } catch (error) {
    client.terminate();
    throw error;
  } finally {
    options.signal?.removeEventListener("abort", abort);
  }
}
