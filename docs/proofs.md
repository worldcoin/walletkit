# Generate a proof

A relying party asks for a World ID proof by sending a proof request. This page
shows how a WalletKit app answers it with a registered account. To register an
account and store credentials first, see
[Accounts and credentials](accounts.md).

## Before you begin

- Enable the `embed-zkeys` feature, which provides the proving keys. See
  [Install WalletKit](installation.md#rust).
- Open the account's `CredentialStore`. See
  [The credential store](accounts.md#the-credential-store).

## Answer a proof request

The following Rust function opens the account, binds its storage, and answers a
proof request. The Swift, Kotlin, and browser APIs take the same steps with the
same names in their own casing.

```rust
use std::sync::Arc;

use walletkit::authenticator::artifacts::embedded::EmbeddedZkArtifacts;
use walletkit::requests::ProofRequest;
use walletkit::storage::CredentialStore;
use walletkit::{Authenticator, Environment};

async fn prove(
    seed: Vec<u8>,
    store: Arc<CredentialStore>,
    request_json: &str,
    now: u64,
) -> Result<String, Box<dyn std::error::Error>> {
    let authenticator = Authenticator::init_with_defaults(
        seed,
        None, // rpc_url: use the default.
        &Environment::Staging,
        None, // region: use the default.
        Arc::new(EmbeddedZkArtifacts::new()),
        store,
    )
    .await?;
    authenticator.init_storage(now)?;

    let request = ProofRequest::from_json(request_json)?;
    let response = authenticator.generate_proof(&request, Some(now)).await?;
    Ok(response.to_json()?)
}
```

In this function, `now` is the current time in Unix seconds. Send the JSON that it
returns back to the relying party.

On iOS and Android, use `CachingZkArtifacts` instead of `EmbeddedZkArtifacts` when
the keys are compressed, so that WalletKit decompresses them only once.

## Proof of Embedding Similarity requests

WalletKit checks whether the RP is billed separately. For a billed RP, it can
reuse a witness from the same account, chain, proxy, RP and OPRF key while the
device clock is inside the registered UTC interval. Its start and exclusive end
are fixed, even during a short transition. Cache hits skip `/billing/periods`.
On a miss, WalletKit fetches and validates the current interval. It never uses a
prepaid next period to register early. Before each verifier attempt, WalletKit
checks the interval again. If it ended, WalletKit can register for the new
period only if the request still has its billing query. Otherwise the RP must
sign a fresh request. Persistent rejection evicts only the rejected witness.
A late registration or rejection cannot change another account’s cache.

`generate_proof` doesn't answer a Proof of Embedding Similarity request
([WIP-202](https://github.com/worldcoin/world-id-protocol/blob/main/docs/WIPs/wip-202.md)):
it returns an `InvalidInput` error for `proof_type`. Check `proof_type()` before
you call it. For an `EmbeddingSimilarity` request, `embedding_similarity()` returns
the RP's `challenge_hash` (`None` for a request without a challenge), whether it
asks for the live capture back (`return_live_capture`), and whether it requires an
Authenticator Assertion Token. The RP signs only the hash, so call
`matches_challenge` on the challenge image it sends before you use the image.

A request names one or two Credentials, the PoH Credential and the Selfie Check
Credential, in the RP's order of preference. The proof answers the first one the
holder has that meets the item's `genesis_issued_at_min` and `expires_at_min`:
call `embedding_similarity_credential` to learn which, then read
that Credential's image. `generate_embedding_similarity_proof` takes the image
as `credential_image` with the `binding` that ties the image to the
Credential. For the PoH Credential, pass the PCP thumbnail and
`CredentialImageBinding.Orb` with the PCP's `hashes.json`. For the Selfie Check
Credential, pass the face custody package's `face_image.png` and
`CredentialImageBinding.SelfieCheck` with the package's embeddings, capture ID,
capture time, and three AMPC shares. WalletKit returns an `InvalidInput` Flamingo
error, without sending anything, if the stored Credential doesn't commit to the
binding. A request for the Selfie Check Credential isn't billed, so WalletKit
ignores `billing_contract` for it.

`generate_embedding_similarity_proof` takes the compared capture as
`live_capture` and any further frames as `evidence`, each a `LabeledInput` with
the label of the pipeline input it fills and the image. Use `live_frame` for a
single frame. For a LightGuard capture, label the compared frame
`illuminated_frame` or `unilluminated_frame` and pass the other frame as
evidence. WalletKit runs the first pipeline of the attested release that takes
those labels at the strictness the RP's request sets, and returns a
`NoSupportedEngine` error, without sending anything, if there is none. When
`return_live_capture` is set, send the `live_capture` image to the RP with the
response: the proof commits to its hash. The browser package doesn't expose these
methods yet.

## Issuer ownership proofs (iOS and Android)

With the `issuers` feature, call `issuers::fetch_ownership_proof_challenge` with an
`Environment`, an explicit challenge type string (such as `"enrollment"` or
`"teedi_migration"`), a `RequestIntegrityProvider`, and a `UserAgentBuilder`.
The mobile app supplies the challenge type. WalletKit does not validate the input
or returned challenge type value.

The host configures the provider for the challenge service's audience and obtains
the attestation-gateway token. Each prepared `RequestIntegritySession` pairs that
token with its matching hardware signer. WalletKit constructs and signs the HTTP
request; private keys stay with the host. The callbacks live in
`request_integrity` and are also available through `flamingo`.

The result preserves the service's fields: `challenge_id`, hex `nonce`,
`challenge_type`, and RFC 3339 `expires_at`. Parse the nonce with
`FieldElement::try_from_hex_string` before passing it to
`Authenticator::prove_credential_sub`, using the context specified for the issuer
operation. Retain `challenge_id` for proof submission.

Fetching makes one attempt without redirects, with a 10-second HTTP timeout.
Signing uses the shared integrity deadline. Failures return `WalletKitError`.


## Legacy World ID 3.0 proofs

The `v3` feature adds the World ID 3.0 API in the `v3` module. The Swift and
Kotlin packages include it; the browser package doesn't. docs.rs builds the crate
without `v3`, so read its documentation in the
[`v3` module source](https://github.com/worldcoin/walletkit/tree/main/crates/walletkit-core/src/v3)
or with `cargo doc --features v3`.
