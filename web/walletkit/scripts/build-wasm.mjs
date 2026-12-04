// Builds both browser variants of the `walletkit-web` crate and stages the
// wasm-bindgen glue plus the optimized module (`walletkit.wasm`) of each:
// - `src/generated`: single-threaded, the package's default entry.
// - `src/generated-threaded`: proves on a Rayon pool over shared memory; the
//   package ships it under `dist/threaded`.
// The pinned wasm-bindgen CLI, Binaryen and threaded nightly come from `nix develop .#wasm`.
import { execFileSync } from "node:child_process";
import { readFileSync, renameSync, rmSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const packageDir = fileURLToPath(new URL("..", import.meta.url));
const run = (command, args, env = {}) =>
  execFileSync(command, args, {
    cwd: packageDir,
    stdio: "inherit",
    env: { ...process.env, ...env },
  });

checkWasmBindgenCli();

const { target_directory: targetDir } = JSON.parse(
  execFileSync("cargo", ["metadata", "--format-version", "1", "--no-deps"], {
    cwd: packageDir,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
  }),
);
// The `browser` profile in the root Cargo.toml optimizes the prover for speed.
const profile = "browser";
const target = "wasm32-unknown-unknown";
const build = [
  "build",
  "-p",
  "walletkit-web",
  "--profile",
  profile,
  "--locked",
  "--target",
  target,
];

run("cargo", build);
stage(join(targetDir, target, profile, "walletkit_web.wasm"), "src/generated");

// Shared memory needs std, and the C code (SQLite), compiled with atomics, and a
// module that imports its memory and exports the symbols wasm-bindgen's thread
// setup uses.
const threadsTargetDir = join(targetDir, "threads");
const threadsRustflags = [
  "-Ctarget-feature=+atomics,+bulk-memory",
  "-Clink-arg=--shared-memory",
  "-Clink-arg=--import-memory",
  "-Clink-arg=--max-memory=1073741824",
  ...[
    "__wasm_init_tls",
    "__tls_size",
    "__tls_align",
    "__tls_base",
    "__heap_base",
    "__stack_pointer",
  ].map((symbol) => `-Clink-arg=--export=${symbol}`),
];
const nightly = threadsCargo();
run(
  nightly.command,
  [
    ...nightly.args,
    ...build,
    "--features",
    "threads",
    "--target-dir",
    threadsTargetDir,
    "-Zbuild-std=std,panic_abort",
    "--config",
    `target.${target}.rustflags=${JSON.stringify(threadsRustflags)}`,
  ],
  {
    ...nightly.env,
    CFLAGS_wasm32_unknown_unknown: "-std=gnu2x -matomics -mbulk-memory",
  },
);
stage(
  join(threadsTargetDir, target, profile, "walletkit_web.wasm"),
  "src/generated-threaded",
);

// The CLI must match the wasm-bindgen crate linked into the module exactly,
// otherwise it rejects the module's embedded descriptors.
function checkWasmBindgenCli() {
  const lockfile = readFileSync(
    new URL("../../../Cargo.lock", import.meta.url),
    "utf8",
  );
  const expected = lockfile.match(
    /\nname = "wasm-bindgen"\nversion = "([^"]+)"/,
  )?.[1];
  if (!expected) throw new Error("wasm-bindgen is missing from Cargo.lock");
  const installed = execFileSync("wasm-bindgen", ["--version"], {
    encoding: "utf8",
  })
    .trim()
    .split(" ")[1];
  if (installed !== expected) {
    throw new Error(
      `wasm-bindgen CLI ${installed} does not match ${expected} from Cargo.lock. ` +
        `Run inside \`nix develop .#wasm\` or install it with ` +
        `\`cargo install wasm-bindgen-cli --version ${expected} --locked\`.`,
    );
  }
}

// The nightly from rust-toolchain-threads.toml: the wasm devshell's, or rustup's.
function threadsCargo() {
  const bin = process.env.WALLETKIT_THREADS_TOOLCHAIN;
  if (bin) {
    return {
      command: join(bin, "cargo"),
      args: [],
      env: { RUSTC: join(bin, "rustc") },
    };
  }
  const toolchain = readFileSync(
    new URL("../../../rust-toolchain-threads.toml", import.meta.url),
    "utf8",
  );
  const channel = toolchain.match(/^channel = "([^"]+)"/m)?.[1];
  if (!channel) throw new Error("rust-toolchain-threads.toml has no channel");
  return { command: "rustup", args: ["run", channel, "cargo"], env: {} };
}

function stage(module, outDirName) {
  const outDir = join(packageDir, outDirName);
  rmSync(outDir, { force: true, recursive: true });
  run("wasm-bindgen", [
    module,
    "--target",
    "web",
    "--omit-default-module-path",
    "--out-dir",
    outDir,
    "--out-name",
    "walletkit",
  ]);
  run("wasm-opt", [
    join(outDir, "walletkit_bg.wasm"),
    "-Oz",
    "--converge",
    "-o",
    join(outDir, "walletkit.wasm"),
  ]);
  rmSync(join(outDir, "walletkit_bg.wasm"));
  renameSync(
    join(outDir, "walletkit_bg.wasm.d.ts"),
    join(outDir, "walletkit.wasm.d.ts"),
  );
}
