//! Engine Provider trust and pipeline selection (WIP-201 §4.4.3 and §4.7).

#[cfg(not(target_arch = "wasm32"))]
use std::time::Duration;

use world_id_core::{
    EmbeddingSimilarityImages, ROLE_LIVE_CAPTURE, ROLE_LIVE_CAPTURE_EVIDENCE,
};
use world_id_flamingo::{
    release_manifest::Pipeline, EngineProviderMetadata, ReleaseManifest,
};

use super::FlamingoError;

/// The release manifests of one Engine Provider that `WalletKit` trusts.
///
/// Built from the provider's metadata file (`<iss>/.well-known/world-id-engine.json`). The host
/// decides which provider to trust and how to obtain its metadata, for example by fetching it from
/// the pinned `iss` or bundling it with the app. Only listed manifests that name `iss` and whose
/// signature verifies under an `active` release key of the same metadata are kept. Removing a
/// manifest or retiring or revoking its key takes effect with the next metadata the host supplies.
#[derive(Debug, uniffi::Object)]
pub struct FlamingoEngineProvider {
    iss: String,
    manifests: Vec<ReleaseManifest>,
}

#[uniffi::export]
impl FlamingoEngineProvider {
    /// Parses the metadata file of the Engine Provider `iss`, the `https` URL it was fetched for,
    /// and verifies its listed release manifests.
    ///
    /// # Errors
    ///
    /// Returns [`FlamingoError::Configuration`] if the metadata is not a version 1 metadata file,
    /// or if none of its listed manifests names `iss` and verifies under one of its active release
    /// keys.
    #[uniffi::constructor]
    pub fn from_metadata(
        iss: &str,
        metadata_json: &[u8],
    ) -> Result<Self, FlamingoError> {
        let metadata =
            EngineProviderMetadata::parse(metadata_json).map_err(|error| {
                FlamingoError::Configuration(format!(
                    "Engine Provider metadata: {error}"
                ))
            })?;
        let manifests = metadata.verified_manifests(iss);
        if manifests.is_empty() {
            return Err(FlamingoError::Configuration(format!(
                "Engine Provider {iss} has no release manifest that verifies under an active key"
            )));
        }
        Ok(Self {
            iss: iss.to_string(),
            manifests,
        })
    }

    /// The Engine Provider's issuer URL.
    #[must_use]
    pub fn iss(&self) -> String {
        self.iss.clone()
    }
}

impl FlamingoEngineProvider {
    /// Bounds a Proof of Embedding Similarity exchange (WIP-202) using the latest response slot
    /// among the trusted pipelines that [`embedding_similarity_pipelines`] would choose from.
    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn embedding_similarity_timeout(
        &self,
        issuer_schema_id: u64,
        strictness: u8,
        images: &EmbeddingSimilarityImages,
    ) -> Duration {
        let latest_slot = self
            .manifests
            .iter()
            .flat_map(|manifest| {
                embedding_similarity_pipelines(
                    manifest,
                    issuer_schema_id,
                    strictness,
                    images,
                )
            })
            .filter_map(|pipeline| pipeline.response_slots.last())
            .max()
            .unwrap_or_default();
        exchange_timeout(latest_slot)
    }

    /// The verified release manifest with `release_hash`, if this provider signed it.
    pub(super) fn trusted_release(
        &self,
        release_hash: [u8; 32],
    ) -> Option<&ReleaseManifest> {
        self.manifests
            .iter()
            .find(|manifest| manifest.release_hash() == release_hash)
    }
}

/// The WIP-202 pipelines of `release` for the Credential `issuer_schema_id` that offer
/// `strictness`, have at most 8 response slots (WIP-201 §4.7) and take `images`: their
/// `live_capture` input has the label of `images.live_capture`, and their
/// `live_capture_evidence` inputs the labels of `images.evidence`, in any order.
pub(super) fn embedding_similarity_pipelines<'a>(
    release: &'a ReleaseManifest,
    issuer_schema_id: u64,
    strictness: u8,
    images: &'a EmbeddingSimilarityImages,
) -> impl Iterator<Item = &'a Pipeline> {
    world_id_core::flamingo_pipelines(release, issuer_schema_id, strictness)
        .filter(move |pipeline| takes_captures(pipeline, images))
}

fn takes_captures(pipeline: &Pipeline, images: &EmbeddingSimilarityImages) -> bool {
    let labels = |role: &'static str| {
        pipeline
            .inputs
            .iter()
            .filter(move |input| input.role == role)
            .map(|input| input.label.as_str())
    };
    let mut evidence: Vec<_> = labels(ROLE_LIVE_CAPTURE_EVIDENCE).collect();
    let mut supplied: Vec<_> = images
        .evidence
        .iter()
        .map(|input| input.label.as_str())
        .collect();
    evidence.sort_unstable();
    supplied.sort_unstable();
    labels(ROLE_LIVE_CAPTURE).eq([images.live_capture.label.as_str()])
        && evidence == supplied
}

/// Bounds an exchange whose latest response slot is `latest_slot` milliseconds. The client fixes
/// its timeout when connecting, before the host assigns a release.
#[cfg(not(target_arch = "wasm32"))]
fn exchange_timeout(latest_slot: u64) -> Duration {
    // Cover the host's five-second margin plus client-to-host transport.
    Duration::from_millis(latest_slot.saturating_add(10_000).max(60_000))
}

#[cfg(all(test, not(target_arch = "wasm32")))]
pub(super) mod tests {
    use std::time::Duration;

    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use p256::ecdsa::{signature::Signer as _, Signature, SigningKey};
    use serde_json::json;
    use sha2::{Digest as _, Sha256};
    use world_id_core::{
        primitives::{POH_ISSUER_SCHEMA_ID, SELFIE_CHECK_ISSUER_SCHEMA_ID},
        EmbeddingSimilarityImages, LabeledInput,
    };
    use world_id_proof::embedding_similarity_proof::PIPELINE_TYPE;

    use super::{
        embedding_similarity_pipelines, FlamingoEngineProvider, FlamingoError,
    };

    pub const ISS: &str = "https://engines.example.com";
    pub const ENGINE_HASH: [u8; 48] = [0x11; 48];
    const OTHER_ENGINE_HASH: [u8; 48] = [0x22; 48];

    /// The live inputs of a single-frame pipeline.
    pub const LIVE_FRAME: &[(&str, &str)] = &[("live_capture", "live_frame")];
    /// The live inputs of a `LightGuard` pipeline that matches the illuminated frame.
    pub const ILLUMINATED: &[(&str, &str)] = &[
        ("live_capture", "illuminated_frame"),
        ("live_capture_evidence", "unilluminated_frame"),
    ];
    /// The live inputs of a `LightGuard` pipeline that matches the unilluminated frame.
    const UNILLUMINATED: &[(&str, &str)] = &[
        ("live_capture", "unilluminated_frame"),
        ("live_capture_evidence", "illuminated_frame"),
    ];

    fn signing_key() -> SigningKey {
        SigningKey::from_bytes(&[7; 32].into()).unwrap()
    }

    pub fn jwk(kid: &str, status: &str) -> serde_json::Value {
        let point = signing_key().verifying_key().to_sec1_point(false);
        json!({
            "jwk": {
                "kty": "EC",
                "crv": "P-256",
                "x": URL_SAFE_NO_PAD.encode(point.x().unwrap()),
                "y": URL_SAFE_NO_PAD.encode(point.y().unwrap()),
                "kid": kid,
            },
            "status": status,
        })
    }

    /// A WIP-202 pipeline offering strictness levels 1 and 2, whose `live` inputs sit between the
    /// thumbnail and the challenge.
    pub fn pipeline(
        pipeline_id: u16,
        live: &[(&str, &str)],
        response_slots: &[u64],
    ) -> serde_json::Value {
        let input = |role: &str, label: &str| json!({ "role": role, "label": label, "media_types": ["image/jpeg"] });
        let mut inputs = vec![input("credential_thumbnail", "thumbnail")];
        inputs.extend(live.iter().map(|(role, label)| input(role, label)));
        inputs.push(input("challenge", "challenge"));
        json!({
            "pipeline_id": pipeline_id,
            "type": PIPELINE_TYPE,
            "strictness_levels": [1, 2],
            "inputs": inputs,
            "response_slots": response_slots,
        })
    }

    /// A manifest of [`ISS`] for `engine_hash` with single-frame pipeline 1, signed as `kid`, and
    /// its `release_hash`.
    pub fn manifest(
        engine_hash: [u8; 48],
        slots: usize,
        kid: &str,
    ) -> (String, [u8; 32]) {
        manifest_with_last_slot(ISS, engine_hash, slots, kid, 800)
    }

    pub fn manifest_with_last_slot(
        iss: &str,
        engine_hash: [u8; 48],
        slots: usize,
        kid: &str,
        last_slot: u64,
    ) -> (String, [u8; 32]) {
        let response_slots: Vec<u64> = (1..=slots)
            .map(|slot| {
                last_slot * u64::try_from(slot).unwrap() / u64::try_from(slots).unwrap()
            })
            .collect();
        manifest_with_pipelines(
            iss,
            engine_hash,
            kid,
            &json!([pipeline(1, LIVE_FRAME, &response_slots)]),
        )
    }

    pub fn manifest_with_pipelines(
        iss: &str,
        engine_hash: [u8; 48],
        kid: &str,
        pipelines: &serde_json::Value,
    ) -> (String, [u8; 32]) {
        let header =
            json!({ "alg": "ES256", "kid": kid, "typ": "world-id-engine-manifest" });
        let payload = json!({
            "iss": iss,
            "engine_hash": hex::encode(engine_hash),
            "version": 1,
            "pipelines": pipelines,
            "errors": {},
        })
        .to_string();
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(&payload)
        );
        let signature: Signature = signing_key().sign(signing_input.as_bytes());
        let compact = format!(
            "{signing_input}.{}",
            URL_SAFE_NO_PAD.encode(signature.to_bytes())
        );
        (compact, Sha256::digest(payload).into())
    }

    pub fn metadata(manifests: &[&str], keys: &[serde_json::Value]) -> Vec<u8> {
        json!({
            "version": 1,
            "release_keys": keys,
            "manifests": manifests,
        })
        .to_string()
        .into_bytes()
    }

    /// A provider with one verified manifest for [`ENGINE_HASH`], and its `release_hash`.
    pub fn provider() -> (FlamingoEngineProvider, [u8; 32]) {
        let (manifest, release_hash) = manifest(ENGINE_HASH, 4, "release-1");
        (provider_of(&[&manifest]), release_hash)
    }

    pub fn provider_of(manifests: &[&str]) -> FlamingoEngineProvider {
        FlamingoEngineProvider::from_metadata(
            ISS,
            &metadata(manifests, &[jwk("release-1", "active")]),
        )
        .unwrap()
    }

    /// Images whose live capture has the label `live` and whose evidence has the labels
    /// `evidence`.
    pub fn images(live: &str, evidence: &[&str]) -> EmbeddingSimilarityImages {
        let input = |label: &str| LabeledInput {
            label: label.to_string(),
            data: format!("{label} image").into_bytes(),
        };
        EmbeddingSimilarityImages {
            credential_image: b"credential image".to_vec(),
            live_capture: input(live),
            challenge: Some(b"challenge image".to_vec()),
            evidence: evidence.iter().map(|label| input(label)).collect(),
        }
    }

    #[test]
    fn chooses_pipelines_offering_the_strictness_and_taking_the_labels() {
        let slots = [200, 400, 800];
        let mut strict = pipeline(4, LIVE_FRAME, &slots);
        strict["strictness_levels"] = json!([3]);
        let (manifest, release_hash) = manifest_with_pipelines(
            ISS,
            ENGINE_HASH,
            "release-1",
            &json!([
                pipeline(1, LIVE_FRAME, &slots),
                pipeline(2, ILLUMINATED, &slots),
                pipeline(3, UNILLUMINATED, &slots),
                strict,
            ]),
        );
        let provider = provider_of(&[&manifest]);
        let release = provider.trusted_release(release_hash).unwrap();
        let chosen = |strictness, images: &EmbeddingSimilarityImages| {
            embedding_similarity_pipelines(
                release,
                POH_ISSUER_SCHEMA_ID,
                strictness,
                images,
            )
            .map(|pipeline| pipeline.pipeline_id)
            .collect::<Vec<_>>()
        };

        assert_eq!(chosen(2, &images("live_frame", &[])), [1]);
        assert_eq!(chosen(3, &images("live_frame", &[])), [4]);
        assert_eq!(
            chosen(2, &images("illuminated_frame", &["unilluminated_frame"])),
            [2]
        );
        assert_eq!(
            chosen(1, &images("unilluminated_frame", &["illuminated_frame"])),
            [3]
        );
        for images in [
            images("illuminated_frame", &[]),
            images("live_frame", &["unilluminated_frame"]),
            images(
                "illuminated_frame",
                &["unilluminated_frame", "unilluminated_frame"],
            ),
            images("thumbnail", &[]),
        ] {
            assert!(chosen(2, &images).is_empty(), "{images:?}");
        }
        assert_eq!(
            embedding_similarity_pipelines(
                release,
                SELFIE_CHECK_ISSUER_SCHEMA_ID,
                2,
                &images("live_frame", &[]),
            )
            .count(),
            0,
            "a pipeline of the PoH type does not take the Selfie Check Credential"
        );
    }

    #[test]
    fn distinguishes_releases_of_the_same_engine() {
        let (a, release_a) = manifest(ENGINE_HASH, 4, "release-1");
        let (b, release_b) = manifest(ENGINE_HASH, 2, "release-1");
        let provider = provider_of(&[&a, &b]);
        assert_ne!(release_a, release_b);
        for release_hash in [release_a, release_b] {
            assert_eq!(
                provider
                    .trusted_release(release_hash)
                    .unwrap()
                    .release_hash(),
                release_hash
            );
        }
        assert!(provider.trusted_release([0x33; 32]).is_none());
    }

    #[test]
    fn deadline_covers_trusted_pipelines_taking_the_captures_and_transport() {
        let (short, _) = manifest(ENGINE_HASH, 4, "release-1");
        let (long, _) =
            manifest_with_last_slot(ISS, ENGINE_HASH, 4, "release-1", 120_000);
        let (too_many_slots, _) =
            manifest_with_last_slot(ISS, ENGINE_HASH, 9, "release-1", 240_000);
        let (pair, _) = manifest_with_pipelines(
            ISS,
            OTHER_ENGINE_HASH,
            "release-1",
            &json!([pipeline(1, ILLUMINATED, &[60_000, 180_000])]),
        );
        let frame = images("live_frame", &[]);
        let lightguard = images("illuminated_frame", &["unilluminated_frame"]);

        assert_eq!(
            provider_of(&[&short]).embedding_similarity_timeout(
                POH_ISSUER_SCHEMA_ID,
                2,
                &frame
            ),
            Duration::from_secs(60)
        );
        let provider = provider_of(&[&short, &long, &too_many_slots, &pair]);
        assert_eq!(
            provider.embedding_similarity_timeout(POH_ISSUER_SCHEMA_ID, 2, &frame),
            Duration::from_secs(130)
        );
        assert_eq!(
            provider.embedding_similarity_timeout(POH_ISSUER_SCHEMA_ID, 2, &lightguard),
            Duration::from_secs(190)
        );
        for (strictness, images) in [
            (3, frame),
            (2, images("unilluminated_frame", &["illuminated_frame"])),
        ] {
            assert_eq!(
                provider.embedding_similarity_timeout(
                    POH_ISSUER_SCHEMA_ID,
                    strictness,
                    &images
                ),
                Duration::from_secs(60)
            );
        }
    }

    #[test]
    fn keeps_only_listed_manifests_of_the_issuer_signed_by_an_active_key() {
        let (active, release_active) = manifest(ENGINE_HASH, 4, "release-1");
        let (_, release_removed) = manifest(OTHER_ENGINE_HASH, 4, "release-1");
        let (retired_key, release_retired_key) =
            manifest(OTHER_ENGINE_HASH, 2, "release-0");
        let (revoked_key, release_revoked_key) =
            manifest(OTHER_ENGINE_HASH, 3, "release-revoked");
        let (other_issuer, release_other_issuer) = manifest_with_last_slot(
            "https://other.example.com",
            OTHER_ENGINE_HASH,
            4,
            "release-1",
            800,
        );
        let provider = FlamingoEngineProvider::from_metadata(
            ISS,
            &metadata(
                &[&active, &retired_key, &revoked_key, &other_issuer],
                &[
                    jwk("release-1", "active"),
                    jwk("release-0", "retired"),
                    jwk("release-revoked", "revoked"),
                ],
            ),
        )
        .unwrap();
        assert_eq!(provider.iss(), ISS);

        assert!(provider.trusted_release(release_active).is_some());
        for release_hash in [
            release_removed,
            release_retired_key,
            release_revoked_key,
            release_other_issuer,
        ] {
            assert!(provider.trusted_release(release_hash).is_none());
        }
    }

    #[test]
    fn rejects_metadata_without_a_verified_manifest_of_the_issuer() {
        let (manifest, _) = manifest(ENGINE_HASH, 4, "release-1");
        for (iss, metadata) in [
            (ISS, b"not json".to_vec()),
            (ISS, metadata(&[&manifest], &[])),
            (ISS, metadata(&[], &[jwk("release-1", "active")])),
            (ISS, metadata(&[&manifest], &[jwk("release-2", "active")])),
            (
                "https://other.example.com",
                metadata(&[&manifest], &[jwk("release-1", "active")]),
            ),
        ] {
            assert!(matches!(
                FlamingoEngineProvider::from_metadata(iss, &metadata),
                Err(FlamingoError::Configuration(_))
            ));
        }
    }
}
