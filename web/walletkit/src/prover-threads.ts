// Helper workers of the threaded build's prover thread pool
// (`crates/walletkit-web/src/threads.rs`).
//
// The threaded worker starts each helper from its own script. A helper instantiates the
// module on the worker's shared memory, reports that it is ready and then runs one Rayon
// thread until the worker is terminated. While a proof runs, the worker is blocked in
// Rayon and cannot handle events, so a crashed helper reports straight to the page, on
// the instance's crash channel.
import { holdLivenessLock } from "./liveness";
import { PROVER_THREAD_CRASHED } from "./protocol";

const HELPER_NAME = "walletkit-prover-thread";
/** How long the helpers get to load and instantiate the module. */
const STARTUP_TIMEOUT_MS = 10_000;

/** What a helper needs to join the pool. */
export interface ProverThreadSetup {
  module: WebAssembly.Module;
  memory: WebAssembly.Memory;
  /** The `BroadcastChannel` on which the page listens for a crashed helper. */
  crashChannel: string;
}

type HelperReport = { ready: true } | { error: string };

const scope = globalThis as unknown as {
  name: string;
  location: { href: string };
  onmessage: ((event: MessageEvent<ProverThreadSetup>) => void) | null;
  postMessage(message: HelperReport): void;
};

/** Whether this worker was started as a helper by {@link startProverThreadHelpers}. */
export const isProverThread = (): boolean => scope.name === HELPER_NAME;

/**
 * Starts `count` helpers and resolves once each has instantiated the module.
 *
 * @throws Once every helper has started or failed, if one failed to load or
 * instantiate the module; or if they don't all start within
 * {@link STARTUP_TIMEOUT_MS}. The page then terminates this worker, which stops the
 * helpers too.
 */
export async function startProverThreadHelpers(
  setup: ProverThreadSetup,
  count: number,
): Promise<void> {
  const ready = Array.from({ length: count }, () => {
    const worker = new Worker(scope.location.href, {
      type: "module",
      name: HELPER_NAME,
    });
    return new Promise<void>((resolve, reject) => {
      worker.onmessage = ({ data }: MessageEvent<HelperReport>) =>
        "ready" in data
          ? resolve()
          : reject(new Error(`A prover thread failed to start: ${data.error}`));
      worker.onerror = (event) => {
        // Uncancelled, a helper's error also reaches the page as this worker's own,
        // before this worker reports it. The crash channel reports errors after ready.
        event.preventDefault();
        reject(
          new Error(
            `A prover thread failed to load: ${event.message || "its script did not load"}`,
          ),
        );
      };
      worker.onmessageerror = () =>
        reject(new Error("A prover thread sent an unreadable message"));
      worker.postMessage(setup);
    });
  });
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(
      () =>
        reject(
          new Error(
            `Prover threads did not start within ${STARTUP_TIMEOUT_MS} ms`,
          ),
        ),
      STARTUP_TIMEOUT_MS,
    );
  });
  // On failure, wait until no helper is still starting, and leave stopping them to the
  // page, which terminates this worker. Chrome often leaves this worker's teardown
  // unfinished until the page closes if a helper is starting, or was just terminated.
  const settled = Promise.allSettled(ready).then((results) => {
    for (const result of results)
      if (result.status === "rejected") throw result.reason;
  });
  try {
    await Promise.race([settled, deadline]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Serves this worker as a helper: waits for its {@link ProverThreadSetup}, instantiates
 * the module, reports ready and runs `runProverThread`, which returns only if the pool
 * failed to start. The worker reports that failure itself.
 */
export function serveAsProverThread(
  instantiate: (options: {
    module_or_path: WebAssembly.Module;
    memory: WebAssembly.Memory;
  }) => Promise<unknown>,
  runProverThread: () => void,
): void {
  scope.onmessage = async ({ data: { module, memory, crashChannel } }) => {
    scope.onmessage = null;
    try {
      await instantiate({ module_or_path: module, memory });
      await holdLivenessLock(crashChannel);
    } catch (error) {
      scope.postMessage({
        error: error instanceof Error ? error.message : String(error),
      });
      return;
    }
    scope.postMessage({ ready: true });
    try {
      runProverThread();
    } catch (error) {
      // Any failure here can leave the worker waiting for this thread. Only a fixed
      // message crosses: the error's text, a panic's included, can contain secrets.
      const channel = new BroadcastChannel(crashChannel);
      channel.postMessage(PROVER_THREAD_CRASHED);
      channel.close();
      throw error;
    }
  };
}
