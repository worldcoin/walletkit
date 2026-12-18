import { cpSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";

const poseGuardWasm = fileURLToPath(
  new URL("./fixture/poseguard-wasm.ts", import.meta.url),
);

export default defineConfig({
  root: new URL("./fixture", import.meta.url).pathname,
  plugins: [
    {
      // Serves the packaged threaded build at `/threaded/`, as a host serves `dist/threaded`.
      name: "walletkit-threaded-dist",
      writeBundle() {
        cpSync(
          fileURLToPath(new URL("../dist/threaded", import.meta.url)),
          fileURLToPath(new URL("./site/threaded", import.meta.url)),
          { recursive: true },
        );
      },
    },
  ],
  worker: {
    format: "es",
    plugins: () => [
      {
        name: "poseguard-wasm-fixture",
        enforce: "pre",
        resolveId(source, importer) {
          if (
            source === "./generated/walletkit.js" &&
            importer?.endsWith("/src/walletkit.worker.ts")
          ) {
            return poseGuardWasm;
          }
        },
      },
    ],
  },
  build: { outDir: "../site", emptyOutDir: true },
  // The threaded build needs a cross-origin isolated origin (`test:serve:isolated`).
  preview: {
    headers: process.env.WALLETKIT_TEST_ISOLATED
      ? {
          "Cross-Origin-Opener-Policy": "same-origin",
          "Cross-Origin-Embedder-Policy": "require-corp",
        }
      : {},
  },
});
