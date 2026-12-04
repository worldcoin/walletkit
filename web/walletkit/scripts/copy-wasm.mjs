import {
  copyFileSync,
  cpSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";

const source = new URL("../src/generated/", import.meta.url);
const output = new URL("../dist/generated/", import.meta.url);
mkdirSync(output, { recursive: true });
copyFileSync(
  new URL("walletkit.wasm", source),
  new URL("walletkit.wasm", output),
);

// The published typings derive the API from the generated declarations, so ship
// them too. Drop `[Symbol.dispose]`: the page frees objects with `free()`, and the
// symbol would otherwise require consumers to compile against `esnext.disposable`.
const declarations = readFileSync(new URL("walletkit.d.ts", source), "utf8");
writeFileSync(
  new URL("walletkit.d.ts", output),
  declarations.replace(/^\s*\[Symbol\.dispose\]\(\): void;\n/gm, ""),
);

// The threaded worker is bundled from the same source with its glue left external, so
// it imports the threaded glue at runtime: it ships unbundled beside the WASM.
cpSync(
  new URL("../src/generated-threaded/", import.meta.url),
  new URL("../dist/threaded/generated/", import.meta.url),
  { recursive: true, filter: (path) => !path.endsWith(".d.ts") },
);
