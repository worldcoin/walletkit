// The threaded build as a host serves it (see `vite.config.ts`).
export const THREADED = {
  workerUrl: "/threaded/walletkit.worker.js",
  wasmUrl: "/threaded/generated/walletkit.wasm",
};

// `test:serve:isolated`, which sends COOP and COEP with every response.
export const ISOLATED_ORIGIN = "http://127.0.0.1:4174";

/** The build a staging spec runs on: `WALLETKIT_STAGING_BUILD=threaded` selects the threaded one. */
export function stagingBuild() {
  const name = process.env.WALLETKIT_STAGING_BUILD ?? "default";
  if (name === "default") return { origin: "", options: {} };
  if (name === "threaded")
    return { origin: ISOLATED_ORIGIN, options: THREADED };
  throw new Error(
    `WALLETKIT_STAGING_BUILD must be "default" or "threaded", not "${name}"`,
  );
}
