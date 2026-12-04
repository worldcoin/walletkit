import { expect, test, type Page, type Worker } from "@playwright/test";
import { ISOLATED_ORIGIN, THREADED } from "./builds";

test("the threaded build starts its pool, serves calls and storage, and stops its helpers on close", async ({
  page,
}) => {
  const helpers = trackHelpers(page);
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
      };
    } finally {
      await wallet.close();
    }
  }, THREADED);

  expect(result.crossOriginIsolated).toBe(true);
  // The worker is the pool's first thread; the pool has at most 10.
  await expect
    .poll(() => helpers.started)
    .toBe(Math.min(Math.max(result.cores, 1), 10) - 1);
  expect(result.address).toMatch(/^0x[0-9a-f]{40}$/i);
  expect(result.wrongKey).toBe("StorageError");
  expect(result.startProverThreads).toMatch(/^Unknown /);
  expect(result.runProverThread).toMatch(/^Unknown /);
  await expect.poll(() => helpers.stopped).toBe(helpers.started);
});

test("the threaded build rejects a page that is not cross-origin isolated", async ({
  page,
}) => {
  const helpers = trackHelpers(page);
  await open(page);
  const result = await page.evaluate(
    async (urls) => ({
      crossOriginIsolated,
      error: await (window as any).initializeWalletKit(urls).then(
        (wallet: any) => {
          wallet.terminate();
          return "initialized";
        },
        (e: Error) => e.message,
      ),
    }),
    THREADED,
  );
  expect(result.crossOriginIsolated).toBe(false);
  expect(result.error).toContain(
    "The threaded WalletKit build needs a cross-origin isolated page",
  );
  expect(helpers.started).toBe(0);
});

// Hosts fall back to the default build when the threaded one rejects, on the same page.
test("the default build also runs on a cross-origin isolated page", async ({
  page,
}) => {
  await open(page, ISOLATED_ORIGIN);
  const result = await page.evaluate(async () => {
    const wallet = await (window as any).initializeWalletKit();
    try {
      return {
        crossOriginIsolated,
        identity: await wallet.recoveryDataFromSeed(new Uint8Array(32).fill(1)),
      };
    } finally {
      await wallet.close();
    }
  });
  expect(result.crossOriginIsolated).toBe(true);
  expect(result.identity.authenticatorAddress).toMatch(/^0x[0-9a-f]{40}$/i);
});

async function open(page: Page, origin = "") {
  await page.goto(`${origin}/`);
  await page.waitForFunction(() => "initializeWalletKit" in window);
}

// Counts the pool's helper workers, which `threads.js` starts from its own URL.
function trackHelpers(page: Page) {
  const helpers = { started: 0, stopped: 0 };
  page.on("worker", (worker: Worker) => {
    if (!worker.url().endsWith("/src/threads.js")) return;
    helpers.started++;
    worker.on("close", () => helpers.stopped++);
  });
  return helpers;
}
