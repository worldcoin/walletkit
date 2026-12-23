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
        billing::{BillingContext, BillingPeriod, BillingWitness},
        POH_ISSUER_SCHEMA_ID,
    },
    AuthenticatorError, CredentialInput,
};

use super::{resolve_now, Authenticator};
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
    /// Current bounds are immutable. Reuse an unexpired registration locally and
    /// fetch the current interval only on a miss. Never promote a pending period.
    ///
    /// # Errors
    ///
    /// - [`WalletKitError::InvalidInput`] if `proof_request` is not a Proof of Embedding Similarity
    ///   request.
    /// - [`WalletKitError::UnfulfillableRequest`] if no stored, unexpired credential is the one the
    ///   request asks for. On a cache miss, this is checked before any network call.
    /// - [`WalletKitError::BillingCapacityExhausted`] if the current period has no capacity left.
    /// - Other errors if the indexer, the OPRF Nodes, the proof, the gateway or the cache fail, or
    ///   the registration does not finalize within two minutes.
    pub async fn ensure_billing_registration(
        &self,
        proof_request: &ProofRequest,
        billing_contract: Address,
        now: u64,
    ) -> Result<BillingWitness, WalletKitError> {
        self.billing_registration(proof_request, billing_contract, Some(now))
            .await
            .map(|registration| registration.witness)
    }

    /// [`Self::ensure_billing_registration`], reporting whether it spent the request's billing
    /// query.
    pub(super) async fn billing_registration(
        &self,
        proof_request: &ProofRequest,
        billing_contract: Address,
        fixed_now: Option<u64>,
    ) -> Result<BillingRegistration, WalletKitError> {
        if proof_request.proof_type() != ProofRequestType::EmbeddingSimilarity {
            return Err(WalletKitError::InvalidInput {
                attribute: "proof_type".to_string(),
                reason: "billing registration needs an embedding_similarity request"
                    .to_string(),
            });
        }
        let request = &proof_request.0;
        let now = resolve_now(fixed_now)?;
        if let Some((scope, period, witness)) = self.store.current_billing_witness(
            self.inner.leaf_index(),
            self.inner.config.chain_id(),
            billing_contract,
            request.rp_id,
            request.oprf_key_id,
            now,
        )? {
            return Ok(BillingRegistration {
                scope,
                period,
                witness,
                spent_request: false,
            });
        }

        let credential = requested_credential(
            self.stored_credentials(now)?,
            [Requested::schema(POH_ISSUER_SCHEMA_ID)],
        )?;
        let (mut scope, mut period) = self
            .registration_scope(request.rp_id, billing_contract, fixed_now)
            .await?;
        let account_inclusion_proof = self
            .fetch_inclusion_proof_with_cache(resolve_now(fixed_now)?)
            .await?;
        // The inclusion proof can arrive across a rollover. The billing query is still unused.
        if !period.contains(resolve_now(fixed_now)?) {
            (scope, period) = self
                .registration_scope(request.rp_id, billing_contract, fixed_now)
                .await?;
        }

        // Box::pin keeps this future below clippy::large_futures, as in generate_proof.
        let billing_query = Box::pin(self.inner.generate_billing_nullifier(
            request,
            &scope,
            period,
            resolve_now(fixed_now)?,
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

        check_queried_period(period, resolve_now(fixed_now)?)?;
        let outcome = match self.inner.submit_billing_registration(&registration).await
        {
            Ok(request_id) => self.await_finalization(&request_id).await?,
            Err(error) => submission_outcome(error)?,
        };
        match outcome {
            Outcome::Registered => {
                let now = resolve_now(fixed_now)?;
                check_queried_period(period, now)?;
                self.store.store_billing_witness(
                    self.inner.leaf_index(),
                    &scope,
                    request.oprf_key_id,
                    &witness,
                    period,
                    now,
                )?;
                Ok(BillingRegistration {
                    scope,
                    period,
                    witness,
                    spent_request: true,
                })
            }
            Outcome::CapacityExhausted => Err(WalletKitError::BillingCapacityExhausted),
        }
    }

    async fn registration_scope(
        &self,
        rp_id: world_id_core::primitives::rp::RpId,
        billing_contract: Address,
        fixed_now: Option<u64>,
    ) -> Result<(BillingContext, BillingPeriod), WalletKitError> {
        let response = self
            .inner
            .fetch_billing_periods(billing_contract, rp_id)
            .await
            .map_err(|error| match error {
                AuthenticatorError::InvalidServiceResponse(reason) => {
                    WalletKitError::ResponseValidation(reason)
                }
                other => other.into(),
            })?;
        let schedule =
            response
                .schedule
                .ok_or_else(|| WalletKitError::AuthenticatorError {
                    error: "the billed RP has no anniversary".into(),
                })?;
        if !schedule.current.contains(resolve_now(fixed_now)?) {
            return Err(WalletKitError::ResponseValidation(
                "the billing schedule is stale or the device clock is incorrect".into(),
            ));
        }
        let scope = BillingContext {
            chain_id: U256::from(response.chain_id),
            billing_contract,
            rp_id,
            period_start: schedule.current.start,
        };
        Ok((scope, schedule.current))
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

fn check_queried_period(period: BillingPeriod, now: u64) -> Result<(), WalletKitError> {
    if !period.contains(now) {
        return Err(WalletKitError::AuthenticatorError {
            error: "the billing period changed after registration began. A fresh signed request is required".into(),
        });
    }
    Ok(())
}

/// A billing witness and how it was obtained.
pub(super) struct BillingRegistration {
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub(super) scope: BillingContext,
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub(super) period: BillingPeriod,
    pub(super) witness: BillingWitness,
    /// Whether the request's single billing query (WIP-107 §4.6) registered the World ID, so the
    /// request cannot register it again.
    #[cfg_attr(
        all(not(test), target_arch = "wasm32"),
        expect(dead_code, reason = "only the Proof of Embedding Similarity reads it")
    )]
    pub(super) spent_request: bool,
}

#[cfg(any(test, not(target_arch = "wasm32")))]
impl BillingRegistration {
    /// A cache hit leaves the billing query available for the new interval.
    pub(super) fn needs_refresh(&self, now: u64) -> Result<bool, WalletKitError> {
        if self.spent_request {
            check_queried_period(self.period, now)?;
        }
        Ok(!self.period.contains(now))
    }
}

/// How a registration attempt for one period ended.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// The nullifier is registered, now or before.
    Registered,
    /// The period has no capacity left.
    CapacityExhausted,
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
        all(not(test), target_arch = "wasm32"),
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
    use alloy_core::primitives::Address;
    use reqwest::StatusCode;
    use world_id_core::{
        api_types::{GatewayErrorCode, GatewayRequestState},
        primitives::rp::RpId,
        AuthenticatorError, Credential as CoreCredential, CredentialInput,
        FieldElement,
    };

    use super::{
        requested_credential, status_outcome, submission_outcome, Outcome, Requested,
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

    #[tokio::test]
    async fn cache_hits_and_missing_credentials_skip_the_periods_request() {
        use super::{BillingContext, BillingPeriod, BillingWitness, U256};
        let mut server = mockito::Server::new_async().await;
        let (auth, root) = test_authenticator(&mut server).await;
        let contract = Address::repeat_byte(0x42);
        let request =
            crate::requests::tests::embedding_similarity_request(b"test", None);
        let scope = BillingContext {
            chain_id: U256::from(480),
            billing_contract: contract,
            rp_id: request.0.rp_id,
            period_start: 100,
        };
        let witness = BillingWitness {
            billing_action: scope.billing_action(),
            billing_nullifier: FieldElement::from(7u64),
            billing_oprf_output: [FieldElement::ZERO; 2],
        };
        let key = request.0.oprf_key_id;
        let leaf = auth.inner.leaf_index();
        auth.store.init(leaf, 100).unwrap();
        auth.store
            .store_billing_witness(
                leaf,
                &scope,
                key,
                &witness,
                BillingPeriod {
                    start: 100,
                    end: 121,
                },
                100,
            )
            .unwrap();
        let periods = server
            .mock("GET", "/billing/periods")
            .match_query(mockito::Matcher::Any)
            .with_status(503)
            .expect(0)
            .create_async()
            .await;
        assert!(auth
            .store
            .current_billing_witness(leaf + 1, 480, contract, scope.rp_id, key, 120)
            .is_err());
        let mut hit = auth
            .billing_registration(&request, contract, Some(120))
            .await
            .unwrap();
        assert_eq!(hit.scope, scope);
        assert_eq!(hit.witness, witness);
        assert!(!hit.spent_request);
        assert!(!hit.needs_refresh(120).unwrap());
        assert!(hit.needs_refresh(121).unwrap());
        hit.spent_request = true;
        assert!(!hit.needs_refresh(120).unwrap());
        assert!(matches!(
            hit.needs_refresh(121),
            Err(WalletKitError::AuthenticatorError { .. })
        ));
        assert!(matches!(
            auth.billing_registration(&request, contract, Some(121))
                .await,
            Err(WalletKitError::UnfulfillableRequest)
        ));
        auth.store.remove_billing_witness(&scope, key).unwrap();
        assert!(matches!(
            auth.billing_registration(&request, contract, Some(120))
                .await,
            Err(WalletKitError::UnfulfillableRequest)
        ));
        periods.assert_async().await;
        drop(server);
        drop(auth);
        cleanup_test_storage(&root);
    }

    #[tokio::test]
    async fn a_cache_miss_needs_the_rp_schedule_before_registration() {
        let mut server = mockito::Server::new_async().await;
        let (auth, root) = test_authenticator(&mut server).await;
        let request =
            crate::requests::tests::embedding_similarity_request(b"test", None);
        let contract = Address::repeat_byte(0x42);
        let input = credential(super::POH_ISSUER_SCHEMA_ID);
        auth.store.init(auth.inner.leaf_index(), 60).unwrap();
        auth.store
            .store_credential(
                &input.credential.into(),
                &input.blinding_factor.into(),
                100,
                None,
                60,
            )
            .unwrap();
        let periods = server
            .mock("GET", "/billing/periods")
            .match_query(mockito::Matcher::UrlEncoded(
                "rp_id".into(),
                request.0.rp_id.to_string(),
            ))
            .with_status(503)
            .expect(1)
            .create_async()
            .await;
        assert!(matches!(
            auth.billing_registration(&request, contract, Some(60))
                .await,
            Err(WalletKitError::NetworkError {
                status: Some(503),
                ..
            })
        ));
        periods.assert_async().await;
        drop(server);
        drop(auth);
        cleanup_test_storage(&root);
    }

    #[tokio::test]
    async fn only_the_current_period_can_be_selected() {
        let mut server = mockito::Server::new_async().await;
        let (authenticator, root) = test_authenticator(&mut server).await;
        let contract = Address::repeat_byte(0x42);
        let rp = RpId::new(42);
        let mut response = serde_json::json!({
            "chain_id": 480,
            "billing_contract": contract,
            "block_number": 7,
            "block_timestamp": 1_896_962_401,
            "rp_id": rp,
            "schedule": {
                "active": {"day": 20, "seconds_utc": 3600},
                "pending": null,
                "current": {"start": 1_896_962_400, "end": 1_897_779_600},
                "next": {"start": 1_897_779_600, "end": 1_900_198_800}
            }
        });
        let periods = server
            .mock("GET", "/billing/periods")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(response.to_string())
            .expect(5)
            .create_async()
            .await;
        assert!(authenticator
            .registration_scope(rp, contract, Some(1_896_962_399))
            .await
            .is_err());
        let (scope, period) = authenticator
            .registration_scope(rp, contract, Some(1_896_962_400))
            .await
            .unwrap();
        assert_eq!(scope.period_start, 1_896_962_400);
        assert_eq!(period.end, 1_897_779_600);
        for (requested_rp, proxy, now) in [
            (rp, contract, 1_897_779_600),
            (RpId::new(43), contract, 1_896_962_401),
            (rp, Address::ZERO, 1_896_962_401),
        ] {
            assert!(matches!(
                authenticator
                    .registration_scope(requested_rp, proxy, Some(now))
                    .await,
                Err(WalletKitError::ResponseValidation(_))
            ));
        }
        periods.assert_async().await;
        periods.remove_async().await;

        response["schedule"] = serde_json::Value::Null;
        let unset = server
            .mock("GET", "/billing/periods")
            .match_query(mockito::Matcher::Any)
            .with_header("content-type", "application/json")
            .with_body(response.to_string())
            .create_async()
            .await;
        assert!(matches!(
            authenticator
                .registration_scope(rp, contract, Some(1_896_962_401))
                .await,
            Err(WalletKitError::AuthenticatorError { .. })
        ));
        unset.assert_async().await;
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
