//! Registers the World ID with a WIP-107 Billing Contract before a billed Proof of Embedding
//! Similarity (§4.6).

use std::time::Duration;

use alloy_core::primitives::{Address, U256};
use backon::BackoffBuilder as _;
use web_time::Instant;
use world_id_core::{
    api_types::{
        GatewayErrorCode, GatewayRequestId, GatewayRequestState, ServiceApiError,
    },
    primitives::{
        billing::{active_periods, BillingContext, BillingWitness},
        POH_ISSUER_SCHEMA_ID,
    },
    AuthenticatorError, CredentialInput,
};

use super::Authenticator;
use crate::error::WalletKitError;
use crate::registration::{before, polling_backoff, sleep};
use crate::requests::{ProofRequest, ProofRequestType};

/// How long to wait for the gateway to finalize a registration on-chain.
const FINALIZATION_TIMEOUT: Duration = Duration::from_secs(120);

impl Authenticator {
    /// Makes sure this World ID is registered with the Billing Contract at `billing_contract` for
    /// the RP of `proof_request`, a Proof of Embedding Similarity request, and returns the billing
    /// witness its proof needs (WIP-107 §4.6). Call it only for an RP the contract bills.
    ///
    /// A witness cached for either active period answers without a network call. Otherwise the
    /// World ID registers, through the OPRF Nodes and the gateway, for the next period while it is
    /// active and the indexer reports capacity left in it, or for the current one. The period is
    /// chosen before the billing query, since one RP request authorizes only one. A nullifier the
    /// gateway reports as already registered counts as registered. The witness is cached until
    /// its period ends.
    ///
    /// # Errors
    ///
    /// - [`WalletKitError::InvalidInput`] if `proof_request` is not a Proof of Embedding Similarity
    ///   request.
    /// - [`WalletKitError::UnfulfillableRequest`] if no stored, unexpired credential is the one the
    ///   request asks for. This is checked before any network call.
    /// - [`WalletKitError::BillingCapacityExhausted`] if the chosen period has no capacity left,
    ///   including when the next period filled up after the indexer read it.
    /// - Other errors if the indexer, the OPRF Nodes, the proof, the gateway or the cache fail, or
    ///   the registration does not finalize within two minutes.
    pub async fn ensure_billing_registration(
        &self,
        proof_request: &ProofRequest,
        billing_contract: Address,
        now: u64,
    ) -> Result<BillingWitness, WalletKitError> {
        self.billing_registration(proof_request, billing_contract, now)
            .await
            .map(|registration| registration.witness)
    }

    /// [`Self::ensure_billing_registration`], reporting whether it spent the request's billing
    /// query.
    pub(super) async fn billing_registration(
        &self,
        proof_request: &ProofRequest,
        billing_contract: Address,
        now: u64,
    ) -> Result<BillingRegistration, WalletKitError> {
        if proof_request.proof_type() != ProofRequestType::EmbeddingSimilarity {
            return Err(WalletKitError::InvalidInput {
                attribute: "proof_type".to_string(),
                reason: "billing registration needs an embedding_similarity request"
                    .to_string(),
            });
        }
        let request = &proof_request.0;
        let scopes = self.billing_scopes(proof_request, billing_contract, now)?;

        for scope in scopes.iter() {
            if let Some(witness) =
                self.store
                    .get_billing_witness(scope, request.oprf_key_id, now)?
            {
                return Ok(BillingRegistration {
                    witness,
                    spent_request: false,
                });
            }
        }

        let credential = requested_credential(
            self.stored_credentials(now)?,
            [Requested::schema(POH_ISSUER_SCHEMA_ID)],
        )?;
        let scope = self.registration_scope(scopes).await?;
        let account_inclusion_proof = self
            .fetch_inclusion_proof_with_cache(Some(request.rp_id.into_inner()), now)
            .await?;

        // Box::pin keeps this future below clippy::large_futures, as in generate_proof.
        let billing_query = Box::pin(self.inner.generate_billing_nullifier(
            request,
            &scope,
            now,
            Some(account_inclusion_proof),
        ))
        .await?;
        let witness = billing_query.billing_witness();
        let registration = self.inner.generate_billing_registration(
            request,
            &scope,
            billing_query,
            &credential,
        )?;

        let outcome = match self.inner.submit_billing_registration(&registration).await
        {
            Ok(request_id) => self.await_finalization(&request_id).await?,
            Err(error) => submission_outcome(error)?,
        };
        match outcome {
            Outcome::Registered => {
                self.store.store_billing_witness(
                    &scope,
                    request.oprf_key_id,
                    &witness,
                    now,
                )?;
                Ok(BillingRegistration {
                    witness,
                    spent_request: true,
                })
            }
            Outcome::CapacityExhausted => Err(WalletKitError::BillingCapacityExhausted),
        }
    }

    /// Drops the billing witnesses cached for the RP of `proof_request` in both active periods,
    /// so the next [`Self::ensure_billing_registration`] registers again (WIP-107 §4.6).
    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn forget_billing_registration(
        &self,
        proof_request: &ProofRequest,
        billing_contract: Address,
        now: u64,
    ) -> Result<(), WalletKitError> {
        let scopes = self.billing_scopes(proof_request, billing_contract, now)?;
        for scope in scopes.iter() {
            self.store
                .remove_billing_witness(scope, proof_request.0.oprf_key_id)?;
        }
        Ok(())
    }

    /// The billing contexts of the RP of `proof_request` in the active periods.
    fn billing_scopes(
        &self,
        proof_request: &ProofRequest,
        billing_contract: Address,
        now: u64,
    ) -> Result<BillingScopes, WalletKitError> {
        let scope = |period_start| BillingContext {
            chain_id: U256::from(self.inner.config.chain_id()),
            billing_contract,
            rp_id: proof_request.0.rp_id,
            period_start,
        };
        let active = active_periods(now)?;
        Ok(BillingScopes {
            current: scope(active.current),
            next: active.next.map(scope),
        })
    }

    /// The period to register in: the next one while it is active and the indexer reports
    /// capacity left in it, otherwise the current one (WIP-107 §4.6).
    async fn registration_scope(
        &self,
        scopes: BillingScopes,
    ) -> Result<BillingContext, WalletKitError> {
        let Some(next) = scopes.next else {
            return Ok(scopes.current);
        };
        let capacity = self.inner.fetch_billing_capacity(&next).await?;
        if capacity.has_capacity_left() {
            return Ok(next);
        }
        tracing::debug!(
            rp_id = %next.rp_id,
            period_start = next.period_start,
            capacity = capacity.capacity,
            "the next billing period has no capacity left; registering for the current one"
        );
        Ok(scopes.current)
    }

    /// Polls the gateway until it finalizes `request_id`, or reports why it did not, within
    /// [`FINALIZATION_TIMEOUT`]. A poll still in flight at the deadline is abandoned.
    async fn await_finalization(
        &self,
        request_id: &GatewayRequestId,
    ) -> Result<Outcome, WalletKitError> {
        let deadline = Instant::now() + FINALIZATION_TIMEOUT;
        let timed_out = || WalletKitError::Generic {
            error: format!(
                "billing registration {request_id} did not finalize within {}s",
                FINALIZATION_TIMEOUT.as_secs()
            ),
        };
        for delay in polling_backoff().build() {
            let state = before(deadline, self.inner.poll_status(request_id))
                .await
                .ok_or_else(timed_out)??;
            if let Some(outcome) = status_outcome(state)? {
                return Ok(outcome);
            }
            if before(deadline, sleep(delay)).await.is_none() {
                break;
            }
        }
        Err(timed_out())
    }
}

/// A billing witness and how it was obtained.
pub(super) struct BillingRegistration {
    pub(super) witness: BillingWitness,
    /// Whether the request's single billing query (WIP-107 §4.6) registered the World ID, so the
    /// request cannot register it again.
    #[cfg_attr(
        target_arch = "wasm32",
        expect(dead_code, reason = "only the Proof of Embedding Similarity reads it")
    )]
    pub(super) spent_request: bool,
}

/// How a registration attempt for one period ended.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// The nullifier is registered, now or before.
    Registered,
    /// The period has no capacity left.
    CapacityExhausted,
}

/// The billing contexts of an RP in the active periods.
struct BillingScopes {
    current: BillingContext,
    /// The next period's, during the overlap at the end of the current one.
    next: Option<BillingContext>,
}

impl BillingScopes {
    fn iter(&self) -> impl Iterator<Item = &BillingContext> {
        self.next.iter().chain([&self.current])
    }
}

/// What a request asks of one Credential: its schema and the bounds on its dates.
pub(super) struct Requested {
    issuer_schema_id: u64,
    genesis_issued_at_min: u64,
    expires_at_min: u64,
}

impl Requested {
    /// The Credential of a schema, with no bounds on its dates.
    pub(super) const fn schema(issuer_schema_id: u64) -> Self {
        Self {
            issuer_schema_id,
            genesis_issued_at_min: 0,
            expires_at_min: 0,
        }
    }

    /// The items of `request`, in its order, with the bounds
    /// `check_credentials_against_proof_request` applies: a Credential must outlive the request's
    /// creation unless the item sets another `expires_at_min`.
    #[cfg_attr(
        target_arch = "wasm32",
        expect(dead_code, reason = "only the Proof of Embedding Similarity reads it")
    )]
    pub(super) fn items(request: &ProofRequest) -> impl Iterator<Item = Self> + '_ {
        request.0.requests.iter().map(|item| Self {
            issuer_schema_id: item.issuer_schema_id,
            genesis_issued_at_min: item.genesis_issued_at_min.unwrap_or(0),
            expires_at_min: item.expires_at_min.unwrap_or(request.0.created_at),
        })
    }

    const fn accepts(&self, input: &CredentialInput) -> bool {
        input.credential.issuer_schema_id == self.issuer_schema_id
            && input.credential.genesis_issued_at >= self.genesis_issued_at_min
            && input.credential.expires_at > self.expires_at_min
    }
}

/// The first of the `requested` Credentials, in order, that the holder has within its bounds. A
/// Proof of Embedding Similarity request lists them in the RP's order of preference, so the proof
/// answers the best one held. The Billing Contract accepts only the `PoH` Credential, so only it
/// registers.
pub(super) fn requested_credential(
    mut credentials: Vec<CredentialInput>,
    requested: impl IntoIterator<Item = Requested>,
) -> Result<CredentialInput, WalletKitError> {
    requested
        .into_iter()
        .find_map(|requested| {
            credentials
                .iter()
                .position(|input| requested.accepts(input))
        })
        .map(|index| credentials.swap_remove(index))
        .ok_or(WalletKitError::UnfulfillableRequest)
}

/// Reads a rejected submission: the gateway checks registration and simulates it before sending.
fn submission_outcome(error: AuthenticatorError) -> Result<Outcome, WalletKitError> {
    let code = match &error {
        AuthenticatorError::GatewayError { body, .. } => {
            serde_json::from_str::<ServiceApiError<GatewayErrorCode>>(body)
                .ok()
                .map(|error| error.code)
        }
        _ => None,
    };
    match code {
        Some(GatewayErrorCode::BillingNullifierAlreadyRegistered) => {
            Ok(Outcome::Registered)
        }
        Some(GatewayErrorCode::BillingCapacityExhausted) => {
            Ok(Outcome::CapacityExhausted)
        }
        _ => Err(error.into()),
    }
}

/// Reads a polled status: `None` while the registration is still pending.
fn status_outcome(
    state: GatewayRequestState,
) -> Result<Option<Outcome>, WalletKitError> {
    match state {
        GatewayRequestState::Queued
        | GatewayRequestState::Batching
        | GatewayRequestState::Submitted { .. } => Ok(None),
        GatewayRequestState::Finalized { .. } => Ok(Some(Outcome::Registered)),
        GatewayRequestState::Failed { error_code, error } => match error_code {
            Some(GatewayErrorCode::BillingNullifierAlreadyRegistered) => {
                Ok(Some(Outcome::Registered))
            }
            Some(GatewayErrorCode::BillingCapacityExhausted) => {
                Ok(Some(Outcome::CapacityExhausted))
            }
            _ => Err(WalletKitError::NetworkError {
                url: "gateway".to_string(),
                error: format!("billing registration failed: {error}"),
                status: None,
            }),
        },
    }
}

#[cfg(test)]
mod tests {
    use alloy_core::primitives::{address, U256};
    use reqwest::StatusCode;
    use world_id_core::{
        api_types::{GatewayErrorCode, GatewayRequestState},
        primitives::{billing::BillingContext, rp::RpId},
        AuthenticatorError, Credential as CoreCredential, CredentialInput,
        FieldElement,
    };

    use super::{
        requested_credential, status_outcome, submission_outcome, BillingScopes,
        Outcome, Requested,
    };
    use crate::authenticator::tests::test_authenticator;
    use crate::error::WalletKitError;
    use crate::storage::tests_utils::cleanup_test_storage;

    fn gateway_error(code: &str) -> AuthenticatorError {
        AuthenticatorError::GatewayError {
            status: StatusCode::BAD_REQUEST,
            body: serde_json::json!({ "code": code, "message": "msg" }).to_string(),
        }
    }

    const CURRENT_PERIOD: u64 = 1_796_126_400;
    const NEXT_PERIOD: u64 = 1_798_804_800;

    fn scopes(next: bool) -> BillingScopes {
        let scope = |period_start| BillingContext {
            chain_id: U256::from(480),
            billing_contract: address!("0x7e275a4d03bc482258e552f2a0af47ce06ed6de6"),
            rp_id: RpId::new(0x2a),
            period_start,
        };
        BillingScopes {
            current: scope(CURRENT_PERIOD),
            next: next.then(|| scope(NEXT_PERIOD)),
        }
    }

    async fn mock_next_period_capacity(
        server: &mut mockito::Server,
        capacity: u64,
        registered_count: u64,
    ) -> mockito::Mock {
        server
            .mock("GET", "/billing/capacity")
            .match_query(mockito::Matcher::AllOf(vec![
                mockito::Matcher::UrlEncoded(
                    "rp_id".into(),
                    "rp_000000000000002a".into(),
                ),
                mockito::Matcher::UrlEncoded(
                    "period_start".into(),
                    NEXT_PERIOD.to_string(),
                ),
            ]))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                serde_json::json!({
                    "chain_id": 480,
                    "billing_contract": "0x7e275a4d03bc482258e552f2a0af47ce06ed6de6",
                    "block_number": 1,
                    "rp_id": "rp_000000000000002a",
                    "period_start": NEXT_PERIOD,
                    "capacity": capacity,
                    "registered_count": registered_count,
                })
                .to_string(),
            )
            .expect(1)
            .create_async()
            .await
    }

    #[tokio::test]
    async fn registers_for_the_next_period_while_it_has_capacity_left() {
        let mut server = mockito::Server::new_async().await;
        let (authenticator, root) = test_authenticator(&mut server).await;
        let capacity = mock_next_period_capacity(&mut server, 3, 2).await;

        let scope = authenticator
            .registration_scope(scopes(true))
            .await
            .unwrap();

        assert_eq!(scope.period_start, NEXT_PERIOD);
        capacity.assert_async().await;
        drop(server);
        cleanup_test_storage(&root);
    }

    #[tokio::test]
    async fn registers_for_the_current_period_once_the_next_is_full() {
        let mut server = mockito::Server::new_async().await;
        let (authenticator, root) = test_authenticator(&mut server).await;
        let capacity = mock_next_period_capacity(&mut server, 1, 1).await;

        let scope = authenticator
            .registration_scope(scopes(true))
            .await
            .unwrap();

        assert_eq!(scope.period_start, CURRENT_PERIOD);
        capacity.assert_async().await;
        drop(server);
        cleanup_test_storage(&root);
    }

    #[tokio::test]
    async fn registers_for_the_current_period_outside_the_overlap() {
        let mut server = mockito::Server::new_async().await;
        let (authenticator, root) = test_authenticator(&mut server).await;
        let capacity = server
            .mock("GET", "/billing/capacity")
            .match_query(mockito::Matcher::Any)
            .expect(0)
            .create_async()
            .await;

        let scope = authenticator
            .registration_scope(scopes(false))
            .await
            .unwrap();

        assert_eq!(scope.period_start, CURRENT_PERIOD);
        capacity.assert_async().await;
        drop(server);
        cleanup_test_storage(&root);
    }

    #[tokio::test]
    async fn fails_when_the_indexer_cannot_read_the_next_period() {
        let mut server = mockito::Server::new_async().await;
        let (authenticator, root) = test_authenticator(&mut server).await;
        let capacity = server
            .mock("GET", "/billing/capacity")
            .match_query(mockito::Matcher::Any)
            .with_status(500)
            .with_body(r#"{"code":"internal_server_error","message":"msg"}"#)
            .create_async()
            .await;

        assert!(authenticator
            .registration_scope(scopes(true))
            .await
            .is_err());
        capacity.assert_async().await;
        drop(server);
        cleanup_test_storage(&root);
    }

    /// A Credential issued at 50 that expires at 100.
    fn credential(issuer_schema_id: u64) -> CredentialInput {
        CredentialInput {
            credential: CoreCredential::new()
                .issuer_schema_id(issuer_schema_id)
                .genesis_issued_at(50)
                .expires_at(100),
            blinding_factor: FieldElement::ZERO,
        }
    }

    fn choose(
        credentials: &[u64],
        requested: Vec<Requested>,
    ) -> Result<u64, WalletKitError> {
        requested_credential(
            credentials.iter().copied().map(credential).collect(),
            requested,
        )
        .map(|input| input.credential.issuer_schema_id)
    }

    fn schemas(requested: &[u64]) -> Vec<Requested> {
        requested.iter().copied().map(Requested::schema).collect()
    }

    #[test]
    fn registers_only_with_the_requested_credential() {
        assert_eq!(choose(&[1, 2, 3], schemas(&[2])).unwrap(), 2);
        // The first requested Credential held wins, in the request's order.
        assert_eq!(choose(&[1, 11], schemas(&[1, 11])).unwrap(), 1);
        assert_eq!(choose(&[1, 11], schemas(&[11, 1])).unwrap(), 11);
        assert_eq!(choose(&[11], schemas(&[1, 11])).unwrap(), 11);
        for (credentials, requested) in [
            (vec![1, 2, 3], vec![9]),
            (vec![1, 2, 3], Vec::new()),
            (Vec::new(), vec![1]),
        ] {
            assert!(matches!(
                choose(&credentials, schemas(&requested)),
                Err(WalletKitError::UnfulfillableRequest)
            ));
        }
    }

    #[test]
    fn skips_a_held_credential_outside_the_requested_dates() {
        let bounded = |genesis_issued_at_min, expires_at_min| Requested {
            issuer_schema_id: 1,
            genesis_issued_at_min,
            expires_at_min,
        };
        // Issued at the bound and expiring after it: taken.
        assert_eq!(
            choose(&[1, 11], vec![bounded(50, 99), Requested::schema(11)]).unwrap(),
            1
        );
        // Issued too early, or expiring no later than the bound: the next item is taken.
        for first in [bounded(51, 0), bounded(0, 100)] {
            assert_eq!(
                choose(&[1, 11], vec![first, Requested::schema(11)]).unwrap(),
                11
            );
        }
        assert!(matches!(
            choose(&[1], vec![bounded(51, 0)]),
            Err(WalletKitError::UnfulfillableRequest)
        ));
    }

    #[test]
    fn reads_rejected_submissions() {
        assert_eq!(
            submission_outcome(gateway_error("billing_nullifier_already_registered"))
                .unwrap(),
            Outcome::Registered
        );
        assert_eq!(
            submission_outcome(gateway_error("billing_capacity_exhausted")).unwrap(),
            Outcome::CapacityExhausted
        );
        for error in [
            gateway_error("bad_request"),
            AuthenticatorError::GatewayError {
                status: StatusCode::BAD_GATEWAY,
                body: "not json".to_string(),
            },
            AuthenticatorError::Generic("offline".to_string()),
        ] {
            assert!(submission_outcome(error).is_err());
        }
    }

    #[test]
    fn reads_polled_statuses() {
        for pending in [
            GatewayRequestState::Queued,
            GatewayRequestState::Batching,
            GatewayRequestState::Submitted {
                tx_hash: "0x1".to_string(),
            },
        ] {
            assert_eq!(status_outcome(pending).unwrap(), None);
        }
        assert_eq!(
            status_outcome(GatewayRequestState::Finalized {
                tx_hash: "0x1".to_string()
            })
            .unwrap(),
            Some(Outcome::Registered)
        );
        assert_eq!(
            status_outcome(GatewayRequestState::failed_from_code(
                GatewayErrorCode::BillingCapacityExhausted
            ))
            .unwrap(),
            Some(Outcome::CapacityExhausted)
        );
        assert!(matches!(
            status_outcome(GatewayRequestState::failed_from_code(
                GatewayErrorCode::TransactionReverted
            )),
            Err(WalletKitError::NetworkError { .. })
        ));
    }
}
