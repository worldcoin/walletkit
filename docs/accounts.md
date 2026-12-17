# Accounts and credentials

This page explains how a WalletKit app registers a World ID account, opens it, and
stores credentials for later proofs. Method names on this page are the Rust names;
the Swift, Kotlin, and browser APIs use the same names in their own casing.

## The authenticator seed

An account's authenticator keys derive from a 32-byte seed. The host app is
responsible for the seed:

- Generate it with a cryptographically secure random number generator.
- Store it securely and back it up. WalletKit doesn't persist the seed.
- Never expose it to third parties.

## Native signup and restore

Use `Authenticator::init_for_signup` only when the host knows it is creating
a new user. This method waits for registration. Call `init_storage(now)` on
the returned handle before using it. Keep the original wallet seed for backup.

If someone else has already used the primary address with different enrollment
data, WalletKit tries one deterministic alternate key. A duplicate response
requires a fresh lookup confirming the conflict. A stale key slot, unavailable
history or transport failure stops the attempt. Retry the same flow later.
The registry can still accept registrations from other clients.

On startup and restore use `init_with_defaults` or `init_with_ohttp_defaults`.
These calls never create an account. Storage initialization seals the selected
index and leaf in `signup_path.bin` after the vault accepts the leaf. The file
is local to the device and is removed with credential storage. Without it,
WalletKit checks both candidate addresses and requires a unique verified match.
This adds a second address lookup on the first open and on restore. If the
primary address becomes available later, the alternate still resolves to the
same account. Recovery can install a replacement seed on that same leaf.

Use the active authenticator's public key for the device roster. Deriving it
from the original seed alone would identify the wrong key after a retry.
Browser hosts use single-seed verification.

## The credential store

`CredentialStore` keeps the account's credentials in an encrypted SQLite vault.
On iOS and Android, the app creates it from platform components that hold the
database key in the device keystore; for the types involved, see the
[`storage` module on docs.rs](https://docs.rs/walletkit-core/latest/walletkit_core/storage/index.html).
In the browser, the app supplies the key itself; see
[Protect the database key](web/package.md#protect-the-database-key).

## Transfer credentials to a new authenticator

In a WIP-109 registration, the approving device transfers credentials to the new
authenticator, per issuer schema. It shows the user which credentials will be
transferred and may let the user change the selection. The transfer has two
parts:

- **The vault.** `CredentialStore::export_vault_for_issuer_schemas` exports the
  credentials of the selected issuer schemas.
- **Attachments.** Data transferred outside the vault, such as a Personal Custody
  Package. An attachment has a `kind` and `data`. WalletKit carries the data as
  opaque bytes and never interprets it; the code that handles the kind produces
  and consumes it. An attachment can be tied to a credential, or to none.

The requesting device declares what it supports in `RegistrationRequester::start`:
the issuer schemas whose credentials it can use (`supported_issuer_schema_ids`)
and the attachment kinds it can handle (`supported_attachment_kinds`). Both are
self-reported and optional. A device that declares no attachment kinds receives
no attachments.

On the approving device:

1. Read `supported_issuer_schema_ids` and `supported_attachment_kinds` from
   `IncomingRegistration` or `CheckedRegistration`. If the list of issuer schemas
   is present, transfer only credentials of those issuer schemas.
1. After the user consents, build a `CredentialTransfer` and pass it
   to `CheckedRegistration::approve`:
   - `vault` is the `export_vault_for_issuer_schemas` output for the selected
     issuer schemas, or `None` if no credentials are transferred.
   - `attachments` holds only attachments of a supported kind. Include an
     attachment tied to a credential only if that credential is transferred.
     Attachments tied to no credential can be sent without a vault.

WalletKit doesn't parse the vault and doesn't know which attachment kinds are
tied to a credential. The app is responsible for exporting only supported issuer
schemas, and for sending a credential's attachments only together with that
credential.

`approve` checks the transfer before it submits `InsertAuthenticator`:

- `ApproverError::UnsupportedAttachment`: the kind of an attachment isn't in the
  request's `supported_attachment_kinds`, or the request declares none.
- `ApproverError::TransferTooLarge`: the vault and all attachment data together
  exceed `registration::MAX_TRANSFER_SIZE` (15 MiB).

After either error, nothing was submitted or sent, and the checked session stays
open. The app can call `approve` again with another transfer, or call `abort` to
notify the requesting device. Nothing is ever silently omitted from a transfer.

On the requesting device, `RegistrationRequester::verify` returns the transfer
only after it confirmed the registration on-chain:

1. Import `Registered::vault_backup`, if present, with
   `CredentialStore::merge_vault_from_backup` once storage is initialized.
1. Hand each of `Registered::attachments` to the code that handles its `kind`,
   which must treat the data as untrusted input. WalletKit ignores received
   attachments of a kind the device didn't declare, so only declared kinds
   arrive here.

A full transfer takes several minutes on a slow connection: the bridge client
allows up to five minutes for sending or receiving a response.

## From registration to stored credential

The following diagram shows the calls between the app, WalletKit, and the World ID
services, from registration to a stored credential.

```mermaid
sequenceDiagram
    participant App
    participant WK as WalletKit
    participant Store as CredentialStore
    participant OPRF as OPRF Nodes
    participant GW as Gateway
    participant Chain as WorldIDRegistry (on-chain)

    Note over App,Store: 1) Register account on-chain
    App->>WK: InitializingAuthenticator.register_with_defaults(seed, ...)
    WK->>GW: gateway_register (submit registration request)
    GW-->>WK: request_id / InitializingAuthenticator
    WK-->>App: InitializingAuthenticator

    loop until final state
        App->>WK: poll_status()
        WK->>GW: gateway_poll(request_id)
        GW-->>WK: Queued | Batching | Submitted | Finalized | Failed
        WK-->>App: RegistrationStatus
    end

    GW->>Chain: createAccount(...) transaction
    Chain-->>GW: tx finalized

    Note over App,Store: 2) Initialize Authenticator after registration
    App->>WK: Authenticator.init_with_defaults(seed, ..., artifacts, store)
    WK->>Chain: rpc_init (fetch account data by on-chain key)
    Chain-->>WK: packed_account_data + leaf_index context
    WK-->>App: Authenticator
    App->>WK: init_storage(now)
    WK->>Store: init(leaf_index, now)
    Store-->>WK: ok

    Note over App,Store: 3) Derive credential material
    App->>WK: generate_credential_blinding_factor_remote(issuer_schema_id)
    WK->>OPRF: OPRF request for issuer_schema_id
    OPRF-->>WK: blinding_factor
    WK-->>App: blinding_factor

    App->>WK: compute_credential_sub(blinding_factor)
    WK-->>App: sub = compute_sub(leaf_index, blinding_factor)

    Note over App,Store: 4) Store issued credential
    App->>Store: store_credential(credential, blinding_factor, ...)
    Store-->>App: credential_id
```

The steps in the diagram work as follows:

1. **Registration.** `InitializingAuthenticator::register_with_defaults` (or
   `register`) submits the account to the gateway. The app calls `poll_status`
   until the status is `Finalized` or `Failed`. A `Failed` status carries the
   gateway's `error` and, when available, an `error_code`.
1. **Authenticator creation.** After the account exists on-chain,
   `Authenticator::init_with_defaults` and `init_with_ohttp_defaults` check that
   the original enrollment contained only this seed's keys, their commitment and
   no recovery agent. They also check that the current key slot still belongs
   to the seed. Adding another device or changing the recovery agent later
   leaves the original enrollment intact. For a replacement seed, WalletKit
   checks that the latest recovery installed exactly its keys and commitment
   through the environment's pinned PoH recovery agent. For an account created with a recovery
   agent, pass its original address to `init_with_recovery_address`. For an
   authenticator added later, use the leaf index from the approved registration.
   Missing history or a mismatch must stop automatic startup. Only `AccountDoesNotExist`
   indicates that registration may be needed. After verification, `init_storage(now)`
   binds local storage to the account's leaf index. The custom-config `init`
   lookup requires independent verification of the account before use.
1. **Blinding factor.** `generate_credential_blinding_factor_remote` asks the OPRF
   nodes for the blinding factor of an issuer schema.
1. **Credential subject.** `compute_credential_sub` derives the credential's `sub`
   locally from the account's leaf index and the blinding factor.
1. **Storage.** `store_credential` saves the issued credential with its blinding
   factor in the `CredentialStore`, so that later proofs can use both.
