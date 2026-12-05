import { expect, test, type Page, type Route } from "@playwright/test";
import { ISOLATED_ORIGIN, THREADED } from "./builds";

const THREADED_GLUE = "/threaded/generated/walletkit.js";

test("the threaded build starts its pool, serves calls and storage, and stops its threads on close", async ({
  page,
}) => {
  const threads = trackThreads(page);
  await open(page, ISOLATED_ORIGIN);
  const result = await page.evaluate(async (urls) => {
    const wallet = await (window as any).initializeWalletKit(urls);
    try {
      const identity = await wallet.recoveryDataFromSeed(
        new Uint8Array(32).fill(1),
      );
      const root = `/walletkit/threaded-${crypto.randomUUID()}`;
      const store = async (byte: number) =>
        wallet.CredentialStore.new(
          await wallet.StoragePaths.fromRoot(root),
          await wallet.StorageKeys.fromBytes(new Uint8Array(32).fill(byte)),
        );
      const created = await store(1);
      await created.init(42n, 1000n);
      const wrongKey = await (await store(2)).init(42n, 1000n).then(
        () => "opened",
        (e: Error) => e.name,
      );
      await created.destroyStorage();
      const unknown = (name: string) =>
        wallet[name]().then(
          () => "called",
          (e: Error) => e.message,
        );
      return {
        crossOriginIsolated,
        cores: navigator.hardwareConcurrency,
        address: identity.authenticatorAddress,
        wrongKey,
        startProverThreads: await unknown("startProverThreads"),
        runProverThread: await unknown("runProverThread"),
        livenessLocks: ((await navigator.locks.query()).held ?? []).filter(
          (lock) => lock.name?.startsWith("walletkit-crash-"),
        ).length,
      };
    } finally {
      await wallet.close();
    }
  }, THREADED);

  expect(result.crossOriginIsolated).toBe(true);
  // The worker is the pool's first thread; the pool has at most 10. Each holds a
  // liveness lock while it runs.
  const poolSize = Math.min(Math.max(result.cores, 1), 10);
  await expect.poll(() => threads.started).toBe(poolSize);
  expect(result.livenessLocks).toBe(poolSize);
  expect(result.address).toMatch(/^0x[0-9a-f]{40}$/i);
  expect(result.wrongKey).toBe("StorageError");
  expect(result.startProverThreads).toMatch(/^Unknown /);
  expect(result.runProverThread).toMatch(/^Unknown /);
  await expectThreadsStopped(page, threads);
});

test("the threaded build rejects a page that is not cross-origin isolated", async ({
  page,
}) => {
  const threads = trackThreads(page);
  await open(page);
  expect(await page.evaluate(() => crossOriginIsolated)).toBe(false);
  expect(await initializeThreaded(page)).toContain(
    "The threaded WalletKit build needs a cross-origin isolated page",
  );
  await expectThreadsStopped(page, threads);
  expect(threads.started).toBe(1);
});

test("the threaded build rejects and stops its threads when a helper fails to load", async ({
  page,
}) => {
  const threads = trackThreads(page);
  await routeHelpers(page, (route) => route.abort());
  await open(page, ISOLATED_ORIGIN);
  expect(await initializeThreaded(page)).toContain(
    "A prover thread failed to load",
  );
  await expectThreadsStopped(page, threads);
  await expectDefaultBuildToRun(page);
});

test("the threaded build rejects and stops its threads when helpers do not start in time", async ({
  page,
}) => {
  const threads = trackThreads(page);
  // A helper whose glue never finishes loading neither reports ready nor fails.
  await routeHelpers(page, async (route) => {
    const response = await route.fetch();
    const glue = await response.text();
    await route.fulfill({
      response,
      body: `await new Promise(() => {});\n${glue}`,
    });
  });
  await open(page, ISOLATED_ORIGIN);
  expect(await initializeThreaded(page)).toContain(
    "Prover threads did not start within 10000 ms",
  );
  await expectThreadsStopped(page, threads);
  await expectDefaultBuildToRun(page);
});

test("the threaded build reports why it failed to start when only some helpers start", async ({
  page,
}) => {
  const threads = trackThreads(page);
  // The first helper fails to load once the others report ready and wait for their
  // threads. Their wait then ends without a thread, which isn't a crash.
  await routeHelpers(page, async (route, helper) => {
    if (helper !== 1) return route.continue();
    const response = await route.fetch();
    const glue = await response.text();
    await route.fulfill({
      response,
      body: `await new Promise((resolve) => setTimeout(resolve, 2_000));\nthrow new Error("simulated load failure");\n${glue}`,
    });
  });
  await open(page, ISOLATED_ORIGIN);
  expect(await initializeThreaded(page)).toContain(
    "A prover thread failed to load",
  );
  await expectThreadsStopped(page, threads);
  await expectDefaultBuildToRun(page);
});

// A panic traps as a `RuntimeError`; a stack overflow throws a `RangeError`.
for (const thrown of ["WebAssembly.RuntimeError", "RangeError"]) {
  test(`a prover thread that throws a ${thrown} stops WalletKit instead of leaving it blocked`, async ({
    page,
  }) => {
    const threads = trackThreads(page);
    // Helpers fail right after reporting ready, while the worker blocks in Rayon
    // waiting for them to take their threads. Only the page can see it.
    const patched = await patchGlueFunction(
      page,
      "runProverThread",
      `throw new ${thrown}("simulated failure");`,
    );
    await open(page, ISOLATED_ORIGIN);
    expect(await initializeThreaded(page)).toBe(
      "WalletKit crashed and must be reinitialized: a prover thread crashed",
    );
    expect(patched.workers).toBeGreaterThan(0);
    await expectThreadsStopped(page, threads);
    await expectDefaultBuildToRun(page);
  });

  // The default build's worker handles errors the same way, but bundles its glue,
  // which a test then can't patch.
  test(`a ${thrown} from a call stops WalletKit, which then refuses calls`, async ({
    page,
  }) => {
    const threads = trackThreads(page);
    await patchGlueFunction(
      page,
      "recoveryDataFromSeed",
      `throw new ${thrown}("simulated failure");`,
    );
    await open(page, ISOLATED_ORIGIN);
    const result = await page.evaluate(async (urls) => {
      const wallet = await (window as any).initializeWalletKit(urls);
      const seed = new Uint8Array(32).fill(1);
      const message = (call: Promise<unknown>) =>
        call.then(
          () => "returned",
          (e: Error) => `${e.name}: ${e.message}`,
        );
      return {
        failed: await message(wallet.recoveryDataFromSeed(seed)),
        stopped: wallet.isStopped(),
        later: await message(wallet.recoveryDataFromSeed(seed)),
      };
    }, THREADED);
    expect(result.failed).toBe(
      `${thrown.replace("WebAssembly.", "")}: simulated failure`,
    );
    // Only a fatal error stops the instance; later calls then fail with it.
    expect(result.stopped).toBe(true);
    expect(result.later).toBe(result.failed);
    await expectThreadsStopped(page, threads);
  });
}

test("a prover thread that stops without a word stops WalletKit at once", async ({
  page,
}) => {
  const threads = trackThreads(page);
  // As when the browser kills a helper: it reports nothing, and the worker stays
  // blocked in Rayon waiting for it. The helper's released lock tells the page.
  const patched = await patchGlueFunction(
    page,
    "runProverThread",
    "self.close();\n    return;",
  );
  await open(page, ISOLATED_ORIGIN);
  expect(await initializeThreaded(page)).toBe(
    "WalletKit crashed and must be reinitialized: one of its workers stopped",
  );
  expect(patched.workers).toBeGreaterThan(0);
  await expectThreadsStopped(page, threads);
  await expectDefaultBuildToRun(page);
});

async function open(page: Page, origin = "") {
  await page.goto(`${origin}/`);
  await page.waitForFunction(() => "initializeWalletKit" in window);
}

/** Initializes the threaded build, which should fail, and returns why. */
function initializeThreaded(page: Page): Promise<string> {
  return page.evaluate(
    (urls) =>
      (window as any).initializeWalletKit(urls).then(
        (wallet: any) => {
          wallet.terminate();
          return "initialized";
        },
        (e: Error) => e.message,
      ),
    THREADED,
  );
}

// Hosts fall back to the default build when the threaded one rejects, on the same page.
async function expectDefaultBuildToRun(page: Page) {
  const address = await page.evaluate(async () => {
    const wallet = await (window as any).initializeWalletKit();
    try {
      const identity = await wallet.recoveryDataFromSeed(
        new Uint8Array(32).fill(1),
      );
      return identity.authenticatorAddress;
    } finally {
      await wallet.close();
    }
  });
  expect(address).toMatch(/^0x[0-9a-f]{40}$/i);
}

/**
 * Runs `code` first in the glue's exported function `name`, and counts the workers
 * served the patched glue. Only helpers call `runProverThread`.
 */
async function patchGlueFunction(page: Page, name: string, code: string) {
  const patched = { workers: 0 };
  await page.route(`**${THREADED_GLUE}`, async (route) => {
    const response = await route.fetch();
    const glue = await response.text();
    const body = glue.replace(
      new RegExp(`^export function ${name}\\(.*\\) \\{$`, "m"),
      `$&\n    ${code}`,
    );
    if (body !== glue) patched.workers++;
    await route.fulfill({ response, body });
  });
  return patched;
}

/**
 * Serves the threaded glue to the worker, and hands each helper's import of it to
 * `helper`, with the helper's number from 1. The worker imports it first: it starts
 * the helpers once it has instantiated the module. Playwright can't route a worker's
 * own script.
 */
async function routeHelpers(
  page: Page,
  helper: (route: Route, helper: number) => Promise<void>,
) {
  let requests = 0;
  await page.route(`**${THREADED_GLUE}`, (route) => {
    const request = requests++;
    return request === 0 ? route.continue() : helper(route, request);
  });
}

// Counts the threaded build's workers: the WalletKit worker, then the helpers it starts
// from the same script.
function trackThreads(page: Page) {
  const threads = { started: 0, helpersStopped: 0 };
  page.on("worker", (worker) => {
    if (!worker.url().endsWith(THREADED.workerUrl)) return;
    if (threads.started++ > 0)
      worker.on("close", () => threads.helpersStopped++);
  });
  return threads;
}

/**
 * Waits until the instance has stopped every worker it started. Chrome sometimes keeps
 * the WalletKit worker's DevTools target, whose end Playwright reports as `close`, until
 * the page closes, after the worker is gone. So that worker's stop is read from the
 * liveness lock it takes first, which the browser releases once the worker's context is
 * destroyed.
 */
async function expectThreadsStopped(
  page: Page,
  threads: ReturnType<typeof trackThreads>,
) {
  await expect.poll(() => threads.helpersStopped).toBe(threads.started - 1);
  await expect.poll(() => heldLivenessLocks(page)).toBe(0);
}

const heldLivenessLocks = (page: Page) =>
  page.evaluate(
    async () =>
      ((await navigator.locks.query()).held ?? []).filter((lock) =>
        lock.name?.startsWith("walletkit-crash-"),
      ).length,
  );
