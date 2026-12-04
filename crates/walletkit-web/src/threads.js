// Helper workers of the threaded prover's Rayon pool (threads.rs).
//
// The WalletKit worker calls `startHelpers`, which starts each helper from this
// module's own URL, so helpers load from the package's origin. A helper imports the
// wasm-bindgen glue, instantiates the module on the shared memory, reports that it is
// ready and then runs one Rayon thread until the worker is terminated.

const HELPER_NAME = "walletkit-prover-thread";

export async function startHelpers(glueUrl, module, memory, count, timeoutMs) {
  const workers = [];
  let timer;
  try {
    const ready = Array.from({ length: count }, () => {
      const worker = new Worker(import.meta.url, {
        type: "module",
        name: HELPER_NAME,
      });
      workers.push(worker);
      return new Promise((resolve, reject) => {
        worker.onmessage = ({ data }) =>
          data?.ready
            ? resolve()
            : reject(
                new Error(`A prover thread failed to start: ${data?.error}`),
              );
        worker.onerror = (event) =>
          reject(new Error(`A prover thread failed to load: ${event.message}`));
        worker.onmessageerror = () =>
          reject(new Error("A prover thread sent an unreadable message"));
        worker.postMessage({ glueUrl, module, memory });
      });
    });
    const deadline = new Promise((_, reject) => {
      timer = setTimeout(
        () =>
          reject(
            new Error(`Prover threads did not start within ${timeoutMs} ms`),
          ),
        timeoutMs,
      );
    });
    await Promise.race([Promise.all(ready), deadline]);
  } catch (error) {
    for (const worker of workers) worker.terminate();
    throw error;
  } finally {
    clearTimeout(timer);
  }
}

if (typeof WorkerGlobalScope !== "undefined" && self.name === HELPER_NAME) {
  self.onmessage = async ({ data: { glueUrl, module, memory } }) => {
    self.onmessage = null;
    let glue;
    try {
      glue = await import(glueUrl);
      await glue.default({ module_or_path: module, memory });
    } catch (error) {
      self.postMessage({ error: String(error?.message ?? error) });
      return;
    }
    self.postMessage({ ready: true });
    glue.runProverThread();
  };
}
