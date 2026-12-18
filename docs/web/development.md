# Develop the browser package

This page describes how to build and test `@worldcoin/walletkit-web` and how to
expose a `walletkit-core` API to the browser. For the design behind these steps,
see [How the browser package works](architecture.md).

## Before you begin

- Install Nix. The `wasm` devshell pins the Rust toolchain, the nightly for the
  [threaded build](architecture.md#threaded-build), the `wasm-bindgen` CLI,
  Binaryen, and Bun. Without Nix, you can run the devshell in Docker with
  `nix/docker.sh`; for details, see [Nix development environments](https://github.com/worldcoin/walletkit/blob/main/nix/README.md).
  Outside the devshell, the build runs the nightly through rustup: install the
  toolchain that `rust-toolchain-threads.toml` names, with `rust-src`.
- To run the browser tests, install Google Chrome on the machine that runs them.
  Playwright drives the installed Chrome (the `chrome` channel), not its bundled
  Chromium, and neither the devshell nor the Docker wrapper provides Chrome.

Run every command on this page from the repository root.

## Build the package

1. Install the JavaScript dependencies:

   ```sh
   nix develop .#wasm --command bun install --cwd web/walletkit --frozen-lockfile
   ```

1. Build the WASM module and the TypeScript bundle into `web/walletkit/dist`:

   ```sh
   nix develop .#wasm --command bun run --cwd web/walletkit build
   ```

To rebuild after a TypeScript-only change, run the following command. It reuses
the WASM module from the last full build:

```sh
nix develop .#wasm --command bun run --cwd web/walletkit bundle
```

## Test the package

To run the browser tests, run the following command. It type-checks the tests and
the fixture app, builds the fixture with Vite, and runs the Playwright tests in
Chrome:

```sh
nix develop .#wasm --command bun run --cwd web/walletkit test:browser
```

The tests are in [`web/walletkit/tests`](https://github.com/worldcoin/walletkit/tree/main/web/walletkit/tests):

- `browser.spec.ts` drives the built package in a page.
- `threaded.spec.ts` drives the [threaded build](architecture.md#threaded-build).
  Playwright serves the fixture twice: on port 4173, and on port 4174 with the
  COOP and COEP headers of cross-origin isolation.
- `types/consumer.ts` checks the public TypeScript API at compile time. To check
  that an invalid call doesn't compile, mark it with `// @ts-expect-error`.

The Rust facade also has deterministic WASM tests that run inside a dedicated
worker in headless Firefox, provided by the Linux `wasm` devshell:

```sh
nix develop .#wasm --command cargo test --locked --release -p walletkit-web --target wasm32-unknown-unknown --lib
```

CI also lints the crate and checks the TypeScript formatting. To run the same
checks, run these commands:

```sh
nix develop .#wasm --command cargo clippy -p walletkit-web --no-deps \
  --target wasm32-unknown-unknown --locked -- -D warnings
nix develop .#wasm --command bun run --cwd web/walletkit format:check
```

The [Next.js example](https://github.com/worldcoin/walletkit/tree/main/examples/web) is the package's integration consumer.
CI type-checks, tests, and builds it against the package from the same checkout.

## Expose a core API to the browser

The worker and the page proxy dispatch new exports without changes, but the
public type names are listed by hand. To expose a `walletkit-core` class or
function, do the following:

1. In [`crates/walletkit-web/src`](https://github.com/worldcoin/walletkit/tree/main/crates/walletkit-web/src), add a wrapper
   with `#[wasm_bindgen]`. Follow the conventions of the wrappers there:
   - Keep the UniFFI name and arguments, with `js_name` in `camelCase`.
   - Hold the core object in an `Arc`, so that asynchronous methods can return a
     `'static` future.
   - Take a `u64` as a `BigInt` and validate it with `js::u64_arg`.
   - Return records as plain objects with `ToJs`, and read record arguments with
     `FromJs`. Declare each record or enum once, with `#[js_type]`, in
     [`records.rs`](https://github.com/worldcoin/walletkit/blob/main/crates/walletkit-web/src/records.rs).
     The attribute generates the TypeScript type and both conversions. For a
     `walletkit-core` type, set `remote` and list every field of the core type;
     the compiler rejects a declaration that misses a field or declares a field
     with the wrong type. Take the argument as a `JsValue` with
     `unchecked_param_type`, and name the return type with `unchecked_return_type`.
   - Return a `Promise` from asynchronous methods with `js::promise`.
   - Convert errors with `error::to_js`, and reject invalid arguments with
     `error::invalid_argument`, which throws a `TypeError`.
1. For a class, add a `RemoteObject` type alias in
   [`remote.ts`](https://github.com/worldcoin/walletkit/blob/main/web/walletkit/src/remote.ts) and export it from
   [`index.ts`](https://github.com/worldcoin/walletkit/blob/main/web/walletkit/src/index.ts). For a record or an enum, export
   its generated type from `index.ts`.
1. Add compile-time checks to `tests/types/consumer.ts` and a browser test to
   `tests/browser.spec.ts`.
1. If the API appears in
   [Browser limitations](package.md#browser-limitations), remove it from that
   table in `web/walletkit/README.md`.
