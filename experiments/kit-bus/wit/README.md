# Kit bus IDL in WIT

A rewrite of [../proto/worldid/](../proto/worldid/) in [WIT](https://component-model.bytecodealliance.org/design/wit.html), to compare readability and expressiveness at the IDL level. No bindings generator or runtime changes are wired up here.

## Validate

```sh
nix shell nixpkgs#wasm-tools --command wasm-tools component wit experiments/kit-bus/wit
```

To inspect the resolved JSON AST that a custom bindings generator (or `wit-parser`) would consume:

```sh
nix shell nixpkgs#wasm-tools --command wasm-tools component wit experiments/kit-bus/wit --json
```

## File mapping

| Protobuf (`proto/worldid/`) | WIT (`wit/`) |
| --- | --- |
| `primitives/v1/primitives.proto` | [primitives.wit](primitives.wit) |
| `bus/v1/bus.proto` | [bus.wit](bus.wit) |
| `bus/v1/router.proto` | [router.wit](router.wit) |
| `host/v1/host.proto` | [host.wit](host.wit) |
| `issuer/v1/issuer.proto` | [issuer.wit](issuer.wit) |
| `authenticator/v1/{credentials,registration,vault}.proto` | [authenticator.wit](authenticator.wit) |
| `orb/v1/orb.proto` | [orb.wit](orb.wit) |
| `nfc/v1/nfc.proto` | [nfc.wit](nfc.wit) |
| `backup/v1/backup.proto` | [backup.wit](backup.wit) |
| *(manual `bus.register`/`bus.require` in Rust + README table)* | [worlds.wit](worlds.wit) |

## What changes at the IDL level

### Cleaner in WIT

- **System topology lives in the IDL ([worlds.wit](worlds.wit)).** Each kit's `import`s and `export`s are declared alongside the interfaces and validated by `wasm-tools`. A generator can emit `bus.register`, `bus.require`, and call-graph allowlists directly from `worlds.wit` instead of duplicating them in Rust setup code.
- **Capability boundaries become structural.** Splitting `recovery-signing` out of `credentials` means `world orb-kit` is the only world that imports `recovery-signing` — and `world backup-kit` is the only world that imports `vault`. A reviewer can see who can call privileged methods without reading handler code.
- **No `*Request` / `*Response` wrapper boilerplate.** Empty requests (`DescribeRequest {}`, `ExportVaultRequest {}`) and single-field wrappers disappear; functions take parameters and return `result<T, E>` directly.
- **Real sum types, `option`, and `enum`.** `frame-kind` is a non-nullable `variant`, `response` is `result<list<u8>, bus-error>`, `http-status` is `option<u16>` (instead of `0` meaning absent), `trace-event.direction` is an `enum` (instead of `bool is_response`), and enums drop proto3's `*_UNSPECIFIED = 0` sentinel.
- **Domain errors fit naturally.** This rewrite keeps `result<T, bus-error>` to stay 1:1 with the protobuf draft, but any method can instead return `result<T, domain-error>` as a typed `variant` while the bus layer handles transport errors separately.

### Tradeoffs vs Protobuf

- **No wire format or compatibility linter out of the box.** WIT only defines the interface; you pick a binary codec (e.g. CBOR or a custom framing) and emit both message serializers and service stubs in Rust, Swift, Kotlin, and TypeScript, plus write your own breaking-change check (`buf breaking` has no WIT equivalent).
- **Signature evolution.** Adding a parameter to `enroll(signup-id: string)` is a breaking change in WIT unless extensible inputs are wrapped in a `record` (which this draft does for `attachment-query`, `registration-selection`, and `new-credential`).
- **Still no fixed-size byte arrays.** Like protobuf `bytes`, `field-element` and `trace-id` remain `list<u8>` with length checked at runtime.
- **No built-in field numbers.** Schema evolution depends on whatever codec you choose (e.g. explicit numeric map keys in CBOR or a tagged wire format).
