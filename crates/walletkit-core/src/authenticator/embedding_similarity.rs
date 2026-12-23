//! Proves a WIP-202 Proof of Embedding Similarity: billing, the Flamingo exchange and the proof.

use std::sync::Arc;

use alloy_core::primitives::Address;
use backon::BackoffBuilder as _;
use flamingo_verifier_client::VerifiedMatchResult;
use world_id_core::{
    face_binding::{
        FaceAmpcShare as CoreFaceAmpcShare, FaceAssociatedData,
        FaceEmbedding as CoreFaceEmbedding,
    },
    primitives::{billing::BillingWitness, POH_ISSUER_SCHEMA_ID},
    Credential, CredentialBinding, EmbeddingSimilarityImages, FieldElement,
    FlamingoResult, LabeledInput as CoreLabeledInput,
};
use world_id_flamingo::VerifierErrorCode;

use super::{
    billing_registration::{requested_credential, BillingRegistration, Requested},
    resolve_now, Authenticator,
};
use crate::error::WalletKitError;
use crate::flamingo::{
    EmbeddingSimilarityExchange, EmbeddingSimilarityMatch, FlamingoMatchRejection,
    FlamingoMatcher,
};
use crate::primitives::ParseFromForeignBinding;
use crate::registration::{polling_backoff, sleep};
use crate::requests::{ProofRequest, ProofRequestType, ProofResponse};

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
    fn into_core(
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

/// The outcome of a Proof of Embedding Similarity.
///
/// A `debug_report` holds Engine-defined bytes that may describe biometric data. It must not be
/// forwarded without the user's explicit consent, and then only to the Engine Provider.
#[derive(uniffi::Enum)]
pub enum EmbeddingSimilarityOutcome {
    /// The Engine passed and the proof was generated.
    Proven {
        /// The response for the RP.
        response: Arc<ProofResponse>,
        /// Engine diagnostics, if the Engine produced any. The proof does not cover them.
        debug_report: Option<Vec<u8>>,
    },
    /// The Verifier reported a rejection, so no proof was generated.
    Rejected {
        /// Why the Verifier or the Engine rejected the request.
        reason: FlamingoMatchRejection,
        /// Engine diagnostics, if the Engine ran and produced any.
        debug_report: Option<Vec<u8>>,
    },
}

/// Omits the debug report, which may describe biometric data.
impl std::fmt::Debug for EmbeddingSimilarityOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Proven {
                response,
                debug_report,
            } => f
                .debug_struct("Proven")
                .field("response", response)
                .field("has_debug_report", &debug_report.is_some())
                .finish(),
            Self::Rejected {
                reason,
                debug_report,
            } => f
                .debug_struct("Rejected")
                .field("reason", reason)
                .field("has_debug_report", &debug_report.is_some())
                .finish(),
        }
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl Authenticator {
    /// The `issuer_schema_id` of the Credential that
    /// [`Self::generate_embedding_similarity_proof`] proves for `proof_request`: the first one the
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
        if proof_request.proof_type() != ProofRequestType::EmbeddingSimilarity {
            return Err(WalletKitError::InvalidInput {
                attribute: "proof_type".to_string(),
                reason: "must be embedding_similarity".to_string(),
            });
        }
        let now = resolve_now(now)?;
        Ok(requested_credential(
            self.stored_credentials(now)?,
            Requested::items(proof_request),
        )?
        .credential
        .issuer_schema_id)
    }

    /// Generates a Proof of Embedding Similarity (WIP-202) for `proof_request`.
    ///
    /// If `billing_contract` bills the request's RP and the request asks for the `PoH` Credential,
    /// the World ID first registers with it (WIP-107), unless a registration is cached. A request
    /// for the Selfie Check Credential is not billed. `matcher` then compares the Credential image,
    /// the live capture and the challenge on an attested Flamingo Verifier, at the strictness the
    /// request sets and with the first pipeline of the attested release that takes the captures'
    /// labels, and the proof is generated from its token. The session's `r` seed is cached like
    /// [`Self::generate_proof`]'s.
    ///
    /// # Arguments
    /// * `proof_request` — the RP's Proof of Embedding Similarity request.
    /// * `matcher` — a Flamingo Verifier client with a trusted Engine Provider.
    /// * `inputs` — the Credential image and what binds it to the requested Credential, the
    ///   labeled live capture and evidence, and the challenge, if the request has one.
    /// * `billing_contract` — the environment's WIP-107 Billing Contract (see
    ///   `Environment::billing_contract_address`), or `None` to bill no RP.
    /// * `now` — the current Unix time in seconds; the system clock if `None`.
    ///
    /// # Errors
    /// - [`WalletKitError::InvalidInput`] if the request is not a Proof of Embedding Similarity
    ///   request, `billing_contract` is not an address or a Selfie Check binding does not hold
    ///   three AMPC shares.
    /// - [`WalletKitError::UnfulfillableRequest`] if no stored, unexpired credential is one the
    ///   request names within its date bounds. This is checked before any network call. The proof uses the first held,
    ///   as [`Self::embedding_similarity_credential`] returns.
    /// - [`WalletKitError::BillingCapacityExhausted`] and other errors of the billing registration.
    /// - [`WalletKitError::Flamingo`] if the Flamingo exchange fails.
    /// - Other errors if the inclusion proof, the OPRF Nodes or proof generation fail.
    pub async fn generate_embedding_similarity_proof(
        &self,
        proof_request: &ProofRequest,
        matcher: &FlamingoMatcher,
        inputs: EmbeddingSimilarityInputs,
        billing_contract: Option<String>,
        now: Option<u64>,
    ) -> Result<EmbeddingSimilarityOutcome, WalletKitError> {
        let fixed_now = now;
        if proof_request.proof_type() != ProofRequestType::EmbeddingSimilarity {
            return Err(WalletKitError::InvalidInput {
                attribute: "proof_type".to_string(),
                reason: "must be embedding_similarity".to_string(),
            });
        }
        let now = resolve_now(now)?;
        let request = &proof_request.0;
        let credential = requested_credential(
            self.stored_credentials(now)?,
            Requested::items(proof_request),
        )?;

        let binding = inputs.binding.into_core(&inputs.credential_image)?;
        // The Billing Contract registers only the PoH Credential (WIP-107), and the Flamingo
        // Verifier bills no other.
        let billing_contract = billing_contract
            .filter(|_| credential.credential.issuer_schema_id == POH_ISSUER_SCHEMA_ID)
            .map(|address| Address::parse_from_ffi(&address, "billing_contract"))
            .transpose()?;

        let billing = match billing_contract {
            Some(billing_contract) => {
                self.billed_registration(proof_request, billing_contract, fixed_now)
                    .await?
            }
            None => None,
        };

        let account_inclusion_proof =
            self.fetch_inclusion_proof_with_cache(now).await?;
        let images = EmbeddingSimilarityImages {
            credential_image: inputs.credential_image,
            live_capture: inputs.live_capture.into(),
            challenge: inputs.challenge,
            evidence: inputs.evidence.into_iter().map(Into::into).collect(),
        };
        let (exchanged, billing) = self
            .match_billed(
                &BilledExchange {
                    proof_request,
                    matcher,
                    credential: &credential.credential,
                    binding: &binding,
                    images: &images,
                    billing_contract,
                    fixed_now,
                },
                billing,
            )
            .await?;
        let (verified, debug_report) = match exchanged.result {
            VerifiedMatchResult::Success {
                verified,
                debug_report,
            } => (*verified, debug_report),
            VerifiedMatchResult::VerifierError(code) => {
                return Ok(EmbeddingSimilarityOutcome::Rejected {
                    reason: code.into(),
                    debug_report: None,
                })
            }
            VerifiedMatchResult::EngineError { code, debug_report } => {
                return Ok(EmbeddingSimilarityOutcome::Rejected {
                    reason: FlamingoMatchRejection::from_engine_error(code),
                    debug_report,
                })
            }
        };
        let flamingo = FlamingoResult {
            token: verified.token,
            verifier_key: verified.verifier_key,
            signing_key_attestation: verified.signing_key_attestation.into(),
            nonce_salt: exchanged.nonce_salt,
            commitments: exchanged.commitments,
        };

        let session_id_r_seed = self.cached_session_seed(request, now);
        // Box::pin keeps this future below clippy::large_futures, as in generate_proof.
        let result = Box::pin(self.inner.generate_embedding_similarity_proof(
            request,
            &flamingo,
            &credential,
            &binding,
            billing.as_ref(),
            Some(account_inclusion_proof),
            session_id_r_seed,
        ))
        .await?;
        self.cache_session_seed(request.rp_id.into_inner(), &result, now);

        Ok(EmbeddingSimilarityOutcome::Proven {
            response: Arc::new(result.proof_response.into()),
            debug_report,
        })
    }
}

/// How often a Verifier may report a fresh registration missing before the World ID registers
/// again. Its billing state follows the chain within about a block, so this covers the lag.
const UNREGISTERED_RETRIES: u32 = 2;

/// What every Flamingo request of one Proof of Embedding Similarity shares.
struct BilledExchange<'a> {
    proof_request: &'a ProofRequest,
    matcher: &'a FlamingoMatcher,
    credential: &'a Credential,
    binding: &'a CredentialBinding,
    images: &'a EmbeddingSimilarityImages,
    billing_contract: Option<Address>,
    fixed_now: Option<u64>,
}

impl Authenticator {
    /// Runs the Flamingo exchange, recovering from the Verifier's billing rejections
    /// (WIP-107 §4.6), and returns its last result with the billing witness it carried.
    ///
    /// Every request is new, with a fresh `nonce` (WIP-201 §4.6), and the Verifier rejects billing
    /// before the Engine runs, so a resent request costs no inference:
    /// - `billing_unregistered`: the Verifier has not seen the registration yet, so the request is
    ///   resent with backoff, up to [`UNREGISTERED_RETRIES`] times.
    /// - `billing_nullifier_required`, or a registration that stays missing: the billed-RP
    ///   snapshot was stale or a reorg dropped the registration, so the World ID registers again,
    ///   once, and resends. Only a request that has not registered the World ID yet can: its
    ///   single billing query is spent once it has (WIP-107 §4.6).
    ///
    /// Any other result, including a failed capture, is returned for the app to handle.
    async fn match_billed(
        &self,
        exchange: &BilledExchange<'_>,
        mut billing: Option<BillingRegistration>,
    ) -> Result<(EmbeddingSimilarityMatch, Option<BillingWitness>), WalletKitError>
    {
        let rp_id = exchange.proof_request.0.rp_id;
        let mut delays = polling_backoff().build();
        let mut recoveries = BillingRecoveries::new(
            billing
                .as_ref()
                .is_some_and(|registration| registration.spent_request),
        );
        let register = |contract| {
            self.billing_registration(
                exchange.proof_request,
                contract,
                exchange.fixed_now,
            )
        };
        let forget = |entry: &BillingRegistration| {
            self.store.remove_billing_witness_for_account(
                self.inner.leaf_index(),
                &entry.scope,
                exchange.proof_request.0.oprf_key_id,
            )
        };
        loop {
            let now = resolve_now(exchange.fixed_now)?;
            let billing_nullifier = if let Some(entry) = &billing {
                if entry.needs_refresh(now)? {
                    let current = register(entry.scope.billing_contract).await?;
                    recoveries = BillingRecoveries::new(current.spent_request);
                    billing = Some(current);
                    delays = polling_backoff().build();
                    continue;
                }
                entry.witness.billing_nullifier
            } else {
                FieldElement::ZERO
            };
            let matched = exchange
                .matcher
                .match_embedding_similarity(&EmbeddingSimilarityExchange {
                    proof_request: &exchange.proof_request.0,
                    credential: exchange.credential,
                    binding: exchange.binding,
                    images: exchange.images,
                    billing_nullifier,
                    now,
                })
                .await?;
            let (VerifiedMatchResult::VerifierError(reason), Some(billing_contract)) =
                (&matched.result, exchange.billing_contract)
            else {
                return Ok((matched, billing.map(|entry| entry.witness)));
            };
            match recoveries.next(*reason) {
                BillingRecovery::Resend => {
                    tracing::warn!(
                        %rp_id,
                        attempt = recoveries.unregistered,
                        "the Flamingo Verifier has not seen the billing registration yet; resending"
                    );
                    if let Some(delay) = delays.next() {
                        sleep(delay).await;
                    }
                }
                BillingRecovery::RegisterAgain => {
                    delays = polling_backoff().build();
                    tracing::warn!(
                        %rp_id,
                        ?reason,
                        "the Flamingo Verifier rejected the billing registration; registering again"
                    );
                    if let Some(entry) = &billing {
                        forget(entry)?;
                    }
                    billing = Some(register(billing_contract).await?);
                }
                BillingRecovery::Stop => {
                    if matches!(
                        reason,
                        VerifierErrorCode::BillingNullifierRequired
                            | VerifierErrorCode::BillingUnregistered
                    ) {
                        if let Some(entry) = &billing {
                            forget(entry)?;
                        }
                        tracing::warn!(
                            %rp_id,
                            ?reason,
                            "the Flamingo Verifier still rejects the billing registration; giving up"
                        );
                    }
                    return Ok((matched, billing.map(|entry| entry.witness)));
                }
            }
        }
    }

    /// The billing registration for the request's RP, registering first if needed, or `None` if
    /// `billing_contract` does not bill the RP.
    async fn billed_registration(
        &self,
        proof_request: &ProofRequest,
        billing_contract: Address,
        fixed_now: Option<u64>,
    ) -> Result<Option<BillingRegistration>, WalletKitError> {
        let rp_id = proof_request.0.rp_id.into_inner();
        let billed = self
            .fetch_billed_rps(billing_contract, resolve_now(fixed_now)?)
            .await?;
        if !billed.snapshot.is_billed(rp_id) {
            return Ok(None);
        }
        self.billing_registration(proof_request, billing_contract, fixed_now)
            .await
            .map(Some)
    }
}

/// What to do after the Verifier rejected a request of a billed exchange.
#[derive(Debug, PartialEq, Eq)]
enum BillingRecovery {
    /// Resend after a backoff: the Verifier has not seen a fresh registration yet.
    Resend,
    /// Drop the cached witness, register again and resend.
    RegisterAgain,
    /// Return the rejection.
    Stop,
}

/// The billing recoveries one exchange has taken.
#[derive(Debug)]
struct BillingRecoveries {
    /// Resends since the last registration.
    unregistered: u32,
    /// Whether the request has spent its single billing query on a registration.
    request_spent: bool,
}

impl BillingRecoveries {
    const fn new(request_spent: bool) -> Self {
        Self {
            unregistered: 0,
            request_spent,
        }
    }

    /// The recovery from `reason`, recorded as taken.
    const fn next(&mut self, reason: VerifierErrorCode) -> BillingRecovery {
        let recovery = match reason {
            VerifierErrorCode::BillingUnregistered
                if self.unregistered < UNREGISTERED_RETRIES =>
            {
                BillingRecovery::Resend
            }
            VerifierErrorCode::BillingNullifierRequired
            | VerifierErrorCode::BillingUnregistered
                if !self.request_spent =>
            {
                BillingRecovery::RegisterAgain
            }
            _ => BillingRecovery::Stop,
        };
        match recovery {
            BillingRecovery::Resend => self.unregistered += 1,
            BillingRecovery::RegisterAgain => {
                self.request_spent = true;
                self.unregistered = 0;
            }
            BillingRecovery::Stop => {}
        }
        recovery
    }
}

#[cfg(test)]
mod tests {
    use world_id_flamingo::VerifierErrorCode;

    use world_id_core::CredentialBinding;

    use super::{
        BillingRecoveries, BillingRecovery, CredentialImageBinding, FaceAmpcShare,
        FaceEmbedding, SelfieCheckEnrollment, UNREGISTERED_RETRIES,
    };
    use crate::error::WalletKitError;

    fn selfie_check(shares: usize) -> CredentialImageBinding {
        CredentialImageBinding::SelfieCheck {
            enrollment: SelfieCheckEnrollment {
                embeddings: vec![FaceEmbedding {
                    embedding: "AAECAw==".to_string(),
                    embedding_type: "facenet".to_string(),
                    embedding_version: "1.0".to_string(),
                    embedding_inference_backend: "onnx".to_string(),
                }],
                capture_id: "capture".to_string(),
                captured_at: 1_700_000_000,
                shares: (0..shares)
                    .map(|share| FaceAmpcShare {
                        version: "1.0".to_string(),
                        share_data: format!("share {share}"),
                    })
                    .collect(),
            },
        }
    }

    #[test]
    fn a_selfie_check_binding_commits_to_the_credential_image() {
        let CredentialBinding::SelfieCheck(face) =
            selfie_check(3).into_core(b"face image").unwrap()
        else {
            panic!("expected a Selfie Check binding");
        };
        assert_eq!(face.face_image_png, b"face image");
        assert_eq!(face.embeddings[0].embedding_type, "facenet");
        assert_eq!(face.capture_id, "capture");
        assert_eq!(face.captured_at, 1_700_000_000);
        assert_eq!(
            face.shares
                .each_ref()
                .map(|share| share.share_data.as_str()),
            ["share 0", "share 1", "share 2"]
        );
        face.associated_data_hash()
            .expect("the enrollment hashes to the Credential's commitment");
    }

    #[test]
    fn a_selfie_check_binding_needs_three_shares() {
        for shares in [0, 2, 4] {
            assert!(matches!(
                selfie_check(shares).into_core(b"face image"),
                Err(WalletKitError::InvalidInput { attribute, .. }) if attribute == "shares"
            ));
        }
    }

    #[test]
    fn an_orb_binding_keeps_the_hashes_json() {
        let binding = CredentialImageBinding::Orb {
            hashes_json: b"{}".to_vec(),
        };
        assert_eq!(
            binding.into_core(b"thumbnail").unwrap(),
            CredentialBinding::Orb {
                hashes_json: b"{}".to_vec()
            }
        );
    }

    /// Replays the recoveries `match_billed` takes for a Verifier that rejects every request with
    /// `reason`, starting from a request that has not registered, returning them in order.
    fn recoveries(reason: VerifierErrorCode) -> Vec<BillingRecovery> {
        recoveries_from(BillingRecoveries::new(false), reason)
    }

    fn recoveries_from(
        mut recoveries: BillingRecoveries,
        reason: VerifierErrorCode,
    ) -> Vec<BillingRecovery> {
        std::iter::from_fn(|| match recoveries.next(reason) {
            BillingRecovery::Stop => None,
            recovery => Some(recovery),
        })
        .collect()
    }

    #[test]
    fn resends_an_unregistered_request_then_registers_again_once() {
        use BillingRecovery::{RegisterAgain, Resend};

        assert_eq!(UNREGISTERED_RETRIES, 2);
        assert_eq!(
            recoveries(VerifierErrorCode::BillingUnregistered),
            [Resend, Resend, RegisterAgain, Resend, Resend],
            "at most six requests, with one registration"
        );
    }

    #[test]
    fn never_registers_again_with_a_request_that_already_registered() {
        assert_eq!(
            recoveries_from(
                BillingRecoveries::new(true),
                VerifierErrorCode::BillingUnregistered
            ),
            [BillingRecovery::Resend, BillingRecovery::Resend],
            "registering again would reuse the request's nonce"
        );
        assert!(recoveries_from(
            BillingRecoveries::new(true),
            VerifierErrorCode::BillingNullifierRequired
        )
        .is_empty());
    }

    #[test]
    fn registers_once_when_the_verifier_bills_an_rp_the_snapshot_did_not() {
        assert_eq!(
            recoveries(VerifierErrorCode::BillingNullifierRequired),
            [BillingRecovery::RegisterAgain]
        );
    }

    #[test]
    fn returns_every_other_rejection_to_the_app() {
        for reason in [
            VerifierErrorCode::MalformedRequest,
            VerifierErrorCode::Replay,
            VerifierErrorCode::Expired,
        ] {
            assert!(recoveries(reason).is_empty(), "{reason:?}");
        }
    }
}
