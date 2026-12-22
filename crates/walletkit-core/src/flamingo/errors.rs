use thiserror::Error;
use world_id_flamingo::VerifierErrorCode;

#[cfg(not(target_arch = "wasm32"))]
use super::RequestIntegrityError;

/// Why the Verifier answered without a Flamingo Token (WIP-201 §4.5.1). A rejection is reported
/// inside encryption; it is not a signed statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FlamingoMatchRejection {
    /// The request does not meet the WIP-201 request formats or does not fit the Verifier's
    /// release.
    MalformedRequest,
    /// The request expired before the Verifier received it.
    Expired,
    /// The Verifier has already seen this audience and nonce.
    Replayed,
    /// The RP is billed and the request carried no billing nullifier (WIP-107 §4.7). The
    /// World ID has already registered again and resent, so retrying at once will not help.
    BillingNullifierRequired,
    /// The RP is billed and the Verifier holds no registration of the request's billing nullifier
    /// in an active period (WIP-107 §4.7). The World ID has already resent and registered again, so
    /// retrying at once will not help.
    BillingUnregistered,
    /// The Engine missed its final response slot; this is an infrastructure failure.
    EngineTimeout,
    /// The Engine ran and did not pass.
    EngineRejected {
        /// The Engine's error code, which the errors of the attested release manifest describe,
        /// or `0xFFFF` for a code that the release does not list.
        code: u16,
    },
}

impl FlamingoMatchRejection {
    /// The rejection of an Engine that answered with `code`.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) const fn from_engine_error(code: u16) -> Self {
        match code {
            world_id_flamingo::ENGINE_TIMEOUT => Self::EngineTimeout,
            code => Self::EngineRejected { code },
        }
    }
}

impl From<VerifierErrorCode> for FlamingoMatchRejection {
    fn from(code: VerifierErrorCode) -> Self {
        match code {
            VerifierErrorCode::MalformedRequest => Self::MalformedRequest,
            VerifierErrorCode::Expired => Self::Expired,
            VerifierErrorCode::Replay => Self::Replayed,
            VerifierErrorCode::BillingNullifierRequired => {
                Self::BillingNullifierRequired
            }
            VerifierErrorCode::BillingUnregistered => Self::BillingUnregistered,
        }
    }
}

/// Failures while configuring or performing a match request.
#[derive(Debug, Error, uniffi::Error)]
pub enum FlamingoError {
    /// A caller-supplied value cannot form a valid WIP-201 request.
    #[error("invalid {attribute}: {reason}")]
    InvalidInput {
        /// Name of the invalid field.
        attribute: String,
        /// Why the value was rejected.
        reason: String,
        /// Stable constraint code; applications need not parse the message.
        kind: FlamingoInputFailureKind,
        /// Byte limit when applicable.
        limit_bytes: Option<u64>,
    },
    /// The verifier or Engine Provider configuration was not valid.
    #[error("invalid Flamingo verifier configuration: {0}")]
    Configuration(String),
    /// The assigned Verifier's release is not signed by the trusted Engine Provider, or has no
    /// WIP-202 pipeline that offers the request's strictness, has at most 8 response slots and
    /// takes the supplied captures. Nothing was sent.
    #[error("no trusted Flamingo pipeline is available")]
    NoSupportedEngine,
    /// Preparing the integrity token or signing the request failed.
    #[cfg(not(target_arch = "wasm32"))]
    #[error("Flamingo request integrity failed: {0}")]
    RequestIntegrity(RequestIntegrityError),
    /// The host returned a machine-readable service error.
    #[error("Flamingo service error ({code})")]
    Service {
        /// Exact host code.
        code: String,
        /// Host retry hint, not an automatic retry policy.
        allow_retry: bool,
    },
    /// Configured exchange deadline expired.
    #[error("Flamingo request timed out")]
    Timeout,
    /// Connection closed, handshake or network I/O failed.
    #[error("Flamingo transport failed: {details}")]
    Transport {
        /// Supplementary diagnostic text.
        details: String,
    },
    /// Assignment, host message or decrypted result was malformed.
    #[error("invalid Flamingo response at {stage:?}")]
    InvalidResponse {
        /// Protocol stage.
        stage: FlamingoResponseStage,
    },
    /// Signing-key attestation did not verify.
    #[error("Flamingo attestation failed: {details}")]
    Attestation {
        /// Supplementary diagnostic text.
        details: String,
    },
    /// Channel attestation, binding, sealing or opening failed.
    #[error("Flamingo channel failed: {details}")]
    Channel {
        /// Supplementary diagnostic text.
        details: String,
    },
    /// Attested signing key was invalid.
    #[error("invalid Flamingo signing key")]
    InvalidSigningKey,
    /// The Flamingo Token's signature did not verify, or its claims differ from the request.
    #[error("invalid Flamingo Token")]
    StatementInvalid,
    /// The one internal reassignment retry was exhausted.
    #[error("Flamingo reassignment retry exhausted")]
    ReassignmentRequired,
}

impl FlamingoError {
    pub(super) fn invalid_shape(attribute: &str, reason: &str) -> Self {
        Self::InvalidInput {
            attribute: attribute.to_string(),
            reason: reason.to_string(),
            kind: FlamingoInputFailureKind::InvalidShape,
            limit_bytes: None,
        }
    }
}

/// Local input constraints exported to mobile callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FlamingoInputFailureKind {
    /// The field breaks a WIP-201 shape or bound other than an entry budget.
    InvalidShape,
    /// An entry exceeded its size limit.
    TooLarge,
    /// The entries exceeded the combined limit.
    TotalTooLarge,
}

/// Response stages exported to mobile callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FlamingoResponseStage {
    /// The assignment document or public key.
    Assignment,
    /// A host protocol message.
    HostMessage,
    /// The decrypted match response.
    MatchResult,
}
