# Kit bus prototype

A prototype of a request/response bus between "kits": the authenticator, issuer kits and a backup kit. The app and the platform's native code are parties on the same bus. Kit internals are stubs. The interfaces, the routing and the foreign boundary are real.

It shows two things:

1. **Reviewability.** The files under `proto/` describe every service in the system and every piece of data that moves between parties.
2. **Modularity.** A service is addressed by party and name. Whether it runs in Rust or in native code is invisible to its callers.

## Run it

Needs Nix and a Rust toolchain. `./dev` supplies `protoc` and a Python with the protobuf runtime.

```sh
./dev cargo test   # 13 flow tests against a host simulated in Rust, 6 router tests
./demo             # the same flows driven by a Python host through the C interface
```

`./demo` prints, for each flow, the result and every request and response that crossed the bus.

## Parties and services

| Party | Service | Runs in | Called by |
| --- | --- | --- | --- |
| `authenticator` | `CredentialsService` | Rust | issuer kits |
| `authenticator` | `RegistrationService` | Rust | app |
| `authenticator` | `VaultService` | Rust | backup kit |
| `issuer/orb` | `OrbService` | Rust | app |
| `issuer/orb` | `IssuerService` | Rust | authenticator, backup kit |
| `issuer/nfc` | `NfcService` | Rust | app |
| `issuer/nfc` | `IssuerService` | Rust | authenticator, backup kit |
| `issuer/nfc` | `ChipReaderService` | native | NFC kit's Rust part |
| `backup` | `BackupService` | Rust | app |
| `host` | `AttestationService` | native | issuer kits |
| `host` | `KeystoreService` | native | backup kit |
| `router` | `RouterService` | Rust | app |

The NFC kit is one party with services in two places. Its orchestration is Rust; its chip reader is native. Python stands in for Swift and Kotlin here, because it runs on Linux and crosses a real foreign boundary.

## Flows

| Flow | Entry point | What it exercises |
| --- | --- | --- |
| Orb enrollment | `OrbService/Enroll` | Kit calls a native service, then the authenticator twice |
| Recovery agent binding | `OrbService/BindRecoveryAgent` | One app call where the app otherwise shuttles a challenge between two libraries |
| Document enrollment | `NfcService/EnrollDocument` | A kit split between Rust and native code |
| Register a new authenticator | `RegistrationService/PreviewRegistration`, `ApproveRegistration`, `CompleteRegistration` | The authenticator asks each issuer kit what travels with a credential |
| Backup | `BackupService/CreateBackup` | A kit discovers every issuer kit through the router |
| Denied call | `CredentialsService/SignRecoveryAgentChallenge` from the app | Authorization by the sender the router stamps |

## Reading a change

Commit `b43f40f` adds a consent-screen preview to registration. Its proto diff is 23 added lines:

```sh
git show b43f40f -- experiments/kit-bus/proto
```

From those lines alone a reviewer can tell that the app gains one call, that issuer kits gain one call, and that the new responses carry a kind, a size and a biometric flag but no package data.

## Layout

| Path | Contents | Lines |
| --- | --- | --- |
| `proto/worldid/` | Every service and message | 445 |
| `crates/kit-bus-codegen` | Turns `service` blocks into a Rust trait, a handler and a typed client | 125 |
| `crates/kit-bus` | Router, deadlines, errors, trace, the host port | about 760 |
| `crates/kit-protocol` | Generated message types and stubs | generated |
| `crates/kit-authenticator`, `kit-orb`, `kit-nfc`, `kit-backup` | Stub kits | 110 to 415 each |
| `crates/kit-bundle` | Links the kits into one library; the C interface | 85 for the interface |
| `host/kitbus.py` | The host port: typed clients and handlers built from descriptors | 183 |
| `host/native_services.py` | Stub chip reader, attestation and keystore | 33 |

The foreign interface is two functions, `kitbus_start(sink)` and `kitbus_send(bytes)`. Everything else crosses as a serialized `Envelope`.

## Rules the prototype enforces

- **The router stamps the sender.** A `from` supplied by the host is overwritten. Services authorize against it.
- **Every request has a deadline.** A nested request gets what is left of its parent's budget. A service that does not answer fails the flow with `CODE_DEADLINE_EXCEEDED`.
- **Kits declare what they need.** `RouterService/CheckReady` lists required services that nobody registered, so a missing native service shows at startup.
- **Each request runs as its own task.** A panic in a handler becomes `CODE_INTERNAL` for its caller.
- **Failures are logged once, at the router,** with the trace id, the parties, the method and the code. Payloads are never logged.

## What is stubbed or missing

- Kit internals: cryptography, storage, backend calls, package verification and sealing are placeholders.
- Progress events and cancellation. Field numbers 12 and 13 of `Envelope` are reserved for them.
- A synchronous call path for pure functions.
- Swift, Kotlin and TypeScript stub generators. The Python port builds its clients from descriptors at runtime.
- A browser build, and a remote party such as a service in a TEE.
