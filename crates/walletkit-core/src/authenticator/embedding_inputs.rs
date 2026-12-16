//! Credential selection and inputs for a WIP-202 match.
use super::{
    billing_registration::{requested_credential, Requested},
    resolve_now, Authenticator,
};
use crate::{
    error::WalletKitError,
    requests::{ProofRequest, ProofRequestType},
};
use world_id_core::{
    face_binding::{
        FaceAmpcShare as CoreFaceAmpcShare, FaceAssociatedData,
        FaceEmbedding as CoreFaceEmbedding,
    },
    CredentialBinding, CredentialInput, EmbeddingSimilarityImages,
    LabeledInput as CoreLabeledInput,
};

#[uniffi::export]
impl Authenticator {
    /// The `issuer_schema_id` of the Credential that
    /// the embedding similarity flow proves for `proof_request`: the first one the
    /// request names that the holder has within the item's `genesis_issued_at_min` and
    /// `expires_at_min`, as the request lists them in the RP's order of preference. Read that
    /// Credential's image and binding for the proof.
    ///
    /// # Errors
    /// - [`WalletKitError::InvalidInput`] if the request is not a Proof of Embedding Similarity
    ///   request.
    /// - [`WalletKitError::UnfulfillableRequest`] if the holder has none of the Credentials the
    ///   request names within their date bounds.
    pub fn embedding_similarity_credential(
        &self,
        proof_request: &ProofRequest,
        now: Option<u64>,
    ) -> Result<u64, WalletKitError> {
        Ok(self
            .embedding_credential(proof_request, now)?
            .0
            .credential
            .issuer_schema_id)
    }
}

impl Authenticator {
    pub(super) fn embedding_credential(
        &self,
        proof_request: &ProofRequest,
        now: Option<u64>,
    ) -> Result<(CredentialInput, u64), WalletKitError> {
        if proof_request.proof_type() != ProofRequestType::EmbeddingSimilarity {
            return Err(WalletKitError::InvalidInput {
                attribute: "proof_type".to_string(),
                reason: "must be embedding_similarity".to_string(),
            });
        }
        let now = resolve_now(now)?;
        let credential = requested_credential(
            self.stored_credentials(now)?,
            Requested::items(proof_request),
        )?;
        Ok((credential, now))
    }

    /// Builds one unsealed match attempt for a release attested by the caller's session.
    ///
    /// # Errors
    /// Rejects ineligible credentials, invalid inputs and untrusted or incompatible releases.
    #[cfg(any(test, target_arch = "wasm32"))]
    pub fn build_embedding_similarity_request(
        &self,
        proof_request: &ProofRequest,
        inputs: EmbeddingSimilarityInputs,
        provider: &crate::flamingo::FlamingoEngineProvider,
        release_hash: [u8; 32],
        billing_nullifier: &crate::FieldElement,
        now: u64,
    ) -> Result<world_id_core::FlamingoAttempt, WalletKitError> {
        let (credential, now) = self.embedding_credential(proof_request, Some(now))?;
        let (binding, images) = inputs.into_parts()?;
        let exchange = crate::flamingo::EmbeddingSimilarityExchange {
            proof_request: &proof_request.0,
            credential: &credential.credential,
            binding: &binding,
            images: &images,
            billing_nullifier: billing_nullifier.0,
            now,
        };
        let strictness = exchange.validate()?;
        Ok(exchange.build(provider, release_hash, strictness)?)
    }
}

/// What the app supplies for a Proof of Embedding Similarity, besides the request.
///
/// `WalletKit` keeps no custody package, so the app reads the Credential image and what binds it
/// to the Credential from it for each proof.
#[derive(uniffi::Record)]
pub struct EmbeddingSimilarityInputs {
    /// The Credential image: the PCP thumbnail that `hashes.json` lists for the `PoH` Credential,
    /// or the face custody package's `face_image.png` for the Selfie Check Credential.
    pub credential_image: Vec<u8>,
    /// What the requested Credential commits to, which binds `credential_image` to it.
    pub binding: CredentialImageBinding,
    /// The live capture the pipeline compares, labeled as the pipeline's `live_capture` input,
    /// e.g. `live_frame`. It is the one to send the RP when the request asks for it
    /// (`EmbeddingSimilarityRequest::return_live_capture`).
    pub live_capture: LabeledInput,
    /// Further captures that support the liveness of `live_capture`, labeled as the pipeline's
    /// `live_capture_evidence` inputs in any order, e.g. the `unilluminated_frame` of a
    /// `LightGuard` capture whose `live_capture` is the `illuminated_frame`. Empty for a
    /// single-frame capture.
    pub evidence: Vec<LabeledInput>,
    /// The RP's challenge image, which must hash to the request's `challenge_hash`, or `None`
    /// for a request without a challenge.
    pub challenge: Option<Vec<u8>>,
}

/// Omits the images, which are biometric data.
impl std::fmt::Debug for EmbeddingSimilarityInputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmbeddingSimilarityInputs")
            .finish_non_exhaustive()
    }
}

/// How the requested Credential commits to the Credential image (WIP-202 §4.1).
#[derive(uniffi::Enum)]
pub enum CredentialImageBinding {
    /// The `PoH` Credential, whose claim 0 commits to the PCP's `hashes.json`.
    Orb {
        /// The PCP's Orb-signed `hashes.json`, which lists the thumbnail.
        hashes_json: Vec<u8>,
    },
    /// The Selfie Check Credential, whose `associated_data_hash` commits to the face custody
    /// package.
    SelfieCheck {
        /// The face custody package, besides its face image.
        enrollment: SelfieCheckEnrollment,
    },
}

/// The face custody package of a Selfie Check Credential, besides its `face_image.png`, which is
/// the Credential image.
#[derive(uniffi::Record)]
pub struct SelfieCheckEnrollment {
    /// The face embeddings, in the Credential's order.
    pub embeddings: Vec<FaceEmbedding>,
    /// The enrollment capture's identifier.
    pub capture_id: String,
    /// The enrollment capture's time, in Unix seconds.
    pub captured_at: u64,
    /// The three AMPC shares of the face, in the Credential's order.
    pub shares: Vec<FaceAmpcShare>,
}

/// One face embedding of a Selfie Check enrollment, with its metadata.
#[derive(uniffi::Record)]
pub struct FaceEmbedding {
    /// The encoded embedding.
    pub embedding: String,
    /// The embedding type.
    pub embedding_type: String,
    /// The embedding version.
    pub embedding_version: String,
    /// The inference backend that computed the embedding.
    pub embedding_inference_backend: String,
}

/// One AMPC share of the face of a Selfie Check enrollment.
#[derive(uniffi::Record)]
pub struct FaceAmpcShare {
    /// The share format version.
    pub version: String,
    /// The encoded share.
    pub share_data: String,
}

impl CredentialImageBinding {
    /// The binding of the Credential that commits to `credential_image`.
    pub(super) fn into_core(
        self,
        credential_image: &[u8],
    ) -> Result<CredentialBinding, WalletKitError> {
        let enrollment = match self {
            Self::Orb { hashes_json } => {
                return Ok(CredentialBinding::Orb { hashes_json })
            }
            Self::SelfieCheck { enrollment } => enrollment,
        };
        let shares: [FaceAmpcShare; 3] =
            enrollment
                .shares
                .try_into()
                .map_err(|_| WalletKitError::InvalidInput {
                    attribute: "shares".to_string(),
                    reason: "must hold three AMPC shares".to_string(),
                })?;
        Ok(CredentialBinding::SelfieCheck(FaceAssociatedData {
            embeddings: enrollment
                .embeddings
                .into_iter()
                .map(|embedding| CoreFaceEmbedding {
                    embedding: embedding.embedding,
                    embedding_type: embedding.embedding_type,
                    embedding_version: embedding.embedding_version,
                    embedding_inference_backend: embedding.embedding_inference_backend,
                })
                .collect(),
            face_image_png: credential_image.to_vec(),
            capture_id: enrollment.capture_id,
            captured_at: enrollment.captured_at,
            shares: shares.map(|share| CoreFaceAmpcShare {
                version: share.version,
                share_data: share.share_data,
            }),
        }))
    }
}

/// One capture, labeled as the pipeline input it fills.
#[derive(Clone, uniffi::Record)]
pub struct LabeledInput {
    /// The `label` of the pipeline input, e.g. `live_frame` or `illuminated_frame`.
    pub label: String,
    /// The encoded image.
    pub data: Vec<u8>,
}

/// Omits the image, which is biometric data.
impl std::fmt::Debug for LabeledInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LabeledInput")
            .field("label", &self.label)
            .finish_non_exhaustive()
    }
}

impl From<LabeledInput> for CoreLabeledInput {
    fn from(input: LabeledInput) -> Self {
        Self {
            label: input.label,
            data: input.data,
        }
    }
}

impl EmbeddingSimilarityInputs {
    pub(super) fn into_parts(
        self,
    ) -> Result<(CredentialBinding, EmbeddingSimilarityImages), WalletKitError> {
        let binding = self.binding.into_core(&self.credential_image)?;
        let images = EmbeddingSimilarityImages {
            credential_image: self.credential_image,
            live_capture: self.live_capture.into(),
            challenge: self.challenge,
            evidence: self.evidence.into_iter().map(Into::into).collect(),
        };
        Ok((binding, images))
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::{
        authenticator::tests::test_authenticator,
        flamingo::{test_provider, FlamingoError},
        requests::tests::embedding_similarity_request,
        storage::tests_utils::cleanup_test_storage,
        FieldElement,
    };

    #[tokio::test]
    async fn builds_only_for_a_trusted_release_using_the_selected_credential() {
        let now = 1_700_000_000;
        let mut server = mockito::Server::new_async().await;
        let (auth, root) = test_authenticator(&mut server).await;
        auth.init_storage(now).unwrap();
        let hashes = br#"{"thumbnail.png":"00"}"#;
        let credential = world_id_core::Credential::new()
            .issuer_schema_id(1)
            .genesis_issued_at(now)
            .expires_at(now + 600)
            .claim(0, hashes)
            .unwrap();
        auth.store
            .store_credential(
                &credential.into(),
                &FieldElement::from_u64(1),
                now + 600,
                None,
                now,
            )
            .unwrap();
        let request = embedding_similarity_request(b"challenge", None);
        assert_eq!(
            auth.embedding_similarity_credential(&request, Some(now))
                .unwrap(),
            1
        );
        let (provider, hash) = test_provider();
        let build = |release| {
            auth.build_embedding_similarity_request(
                &request,
                EmbeddingSimilarityInputs {
                    credential_image: b"credential image".to_vec(),
                    binding: CredentialImageBinding::Orb {
                        hashes_json: hashes.to_vec(),
                    },
                    live_capture: LabeledInput {
                        label: "live_frame".into(),
                        data: b"capture".to_vec(),
                    },
                    evidence: vec![],
                    challenge: Some(b"challenge".to_vec()),
                },
                &provider,
                release,
                &FieldElement::from_u64(0),
                now,
            )
        };
        assert!(matches!(
            build([0; 32]),
            Err(WalletKitError::Flamingo {
                error: FlamingoError::NoSupportedEngine
            })
        ));
        let first = build(hash).unwrap();
        assert_eq!(first.request.payload().unwrap().pipeline_id, 1);
        assert_ne!(first.request.nonce, build(hash).unwrap().request.nonce);
        drop(auth);
        cleanup_test_storage(&root);
    }
}
