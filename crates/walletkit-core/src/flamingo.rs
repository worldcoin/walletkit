//! Attested `Flamingo` requests (WIP-201) in preparation for zero-knowledge proof generation.
//!
//! The shared builder selects a pipeline from signed provider metadata. The native matcher
//! verifies the session assignment, seals the request and verifies the returned token.
//! WASM prepares a local attempt only. A release hash alone does not attest an enclave.

mod engine;
#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) use engine::tests::provider as test_provider;
mod errors;
#[cfg(not(target_arch = "wasm32"))]
mod matcher;

pub use engine::FlamingoEngineProvider;
pub use errors::{
    FlamingoError, FlamingoInputFailureKind, FlamingoMatchRejection,
    FlamingoResponseStage,
};
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use matcher::EmbeddingSimilarityMatch;
#[cfg(not(target_arch = "wasm32"))]
pub use matcher::{
    FlamingoMatcher, RequestDigestSigner, RequestIntegrityError,
    RequestIntegrityPlatform, RequestIntegrityProvider, RequestIntegritySession,
};

use flamingo_verifier_api_types::{MAX_ENTRY_BYTES, MAX_TOTAL_ENTRY_BYTES};
use world_id_core::{
    primitives::{ProofRequest as CoreProofRequest, ProofType as CoreProofType},
    AuthenticatorError, Credential, CredentialBinding, EmbeddingSimilarityImages,
    FieldElement,
};

/// What a Proof of Embedding Similarity exchange sends, before the attested release is known.
pub(crate) struct EmbeddingSimilarityExchange<'a> {
    pub proof_request: &'a CoreProofRequest,
    /// The Credential the request asks for.
    pub credential: &'a Credential,
    /// What `credential` commits to, which binds it to `images.credential_image`.
    pub binding: &'a CredentialBinding,
    pub images: &'a EmbeddingSimilarityImages,
    /// The WIP-107 billing nullifier registered for the RP, or `0` for an RP that is not billed.
    pub billing_nullifier: FieldElement,
    /// The current Unix time in seconds.
    pub now: u64,
}

impl EmbeddingSimilarityExchange<'_> {
    pub(crate) fn validate(&self) -> Result<u8, FlamingoError> {
        let CoreProofType::EmbeddingSimilarity(params) = &self.proof_request.proof_type
        else {
            return Err(FlamingoError::invalid_shape(
                "proof_type",
                "must be embedding_similarity",
            ));
        };
        check_entry_budget(self.images)?;
        Ok(params.strictness)
    }

    pub(crate) fn build(
        &self,
        engine_provider: &FlamingoEngineProvider,
        release_hash: [u8; 32],
        strictness: u8,
    ) -> Result<world_id_core::FlamingoAttempt, FlamingoError> {
        let issuer_schema_id = self.credential.issuer_schema_id;
        let release = engine_provider
            .trusted_release(release_hash)
            .ok_or(FlamingoError::NoSupportedEngine)?;
        let pipeline = engine::embedding_similarity_pipelines(
            release,
            issuer_schema_id,
            strictness,
            self.images,
        )
        .next()
        .ok_or(FlamingoError::NoSupportedEngine)?;
        // Each request gets a fresh `nonce`, so the Verifier never sees one twice (WIP-201 §4.6).
        world_id_core::flamingo_request(
            self.proof_request,
            self.credential,
            self.binding,
            release,
            pipeline.pipeline_id,
            self.images.clone(),
            self.billing_nullifier,
            self.now,
        )
        .map_err(embedding_similarity_request_error)
    }
}

/// Rejects entries over the Verifier's per-entry or combined size limit before connecting.
fn check_entry_budget(images: &EmbeddingSimilarityImages) -> Result<(), FlamingoError> {
    let sizes = [
        images.credential_image.len(),
        images.live_capture.data.len(),
        images.challenge.as_ref().map_or(0, Vec::len),
    ]
    .into_iter()
    .chain(images.evidence.iter().map(|input| input.data.len()));
    let (largest, total) = sizes.fold((0, 0usize), |(largest, total), size| {
        (largest.max(size), total.saturating_add(size))
    });
    let exceeded = if largest > MAX_ENTRY_BYTES {
        Some((FlamingoInputFailureKind::TooLarge, MAX_ENTRY_BYTES))
    } else if total > MAX_TOTAL_ENTRY_BYTES {
        Some((
            FlamingoInputFailureKind::TotalTooLarge,
            MAX_TOTAL_ENTRY_BYTES,
        ))
    } else {
        None
    };
    exceeded.map_or(Ok(()), |(kind, limit)| {
        Err(FlamingoError::InvalidInput {
            attribute: "entries".to_string(),
            reason: format!("must not exceed {limit} bytes"),
            kind,
            limit_bytes: Some(limit as u64),
        })
    })
}

fn embedding_similarity_request_error(error: AuthenticatorError) -> FlamingoError {
    match error {
        AuthenticatorError::InvalidFlamingoPipeline { .. }
        | AuthenticatorError::StrictnessNotOffered(_) => {
            FlamingoError::NoSupportedEngine
        }
        error => FlamingoError::invalid_shape("request", &error.to_string()),
    }
}
