//! Account selection for native single-seed signup and startup.
use super::{
    Authenticator, Config, CoreAuthenticator, CredentialStore, WalletKitError,
    WalletKitZkArtifactSource,
};
use alloy_core::primitives::Address;
use hkdf::Hkdf;
use sha2::Sha256;
use std::sync::{Arc, RwLock};
use world_id_core::{
    api_types::{GatewayErrorCode, ServiceApiError},
    AuthenticatorError,
};
use zeroize::Zeroizing;

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Intent {
    Open,
    Signup,
}

pub(super) struct Onboarding {
    pub config: Config,
    pub artifacts: Arc<dyn WalletKitZkArtifactSource>,
    pub store: Arc<CredentialStore>,
    pub trusted_agent: Option<Address>,
}

enum Candidate {
    Free,
    Conflict,
    Verified(Box<CoreAuthenticator>),
}

impl Onboarding {
    pub(super) async fn run(
        &self,
        seed: &[u8],
        intent: Intent,
    ) -> Result<Authenticator, WalletKitError> {
        if !self.store.has_device_keystore()? {
            return Authenticator::init_verified(
                seed,
                self.config.clone(),
                self.artifacts.clone(),
                self.store.clone(),
                None,
                self.trusted_agent,
            )
            .await;
        }
        let mut context = b"walletkit/signup-path/v1".to_vec();
        context.extend(self.config.chain_id().to_be_bytes());
        context.extend(self.config.registry_address().as_slice());
        let alternate = alternate_seed(seed)?;
        let (index, inner) = match self.store.signup_path(&context, None)? {
            Some((index, leaf)) => {
                let key = if index == 0 {
                    seed
                } else {
                    alternate.as_slice()
                };
                match self.lookup(key).await? {
                    Candidate::Verified(auth) if auth.leaf_index() == leaf => {
                        (index, *auth)
                    }
                    // Recovery installs the replacement seed directly, even when the
                    // original signup used the alternate key.
                    _ if index == 1 => match self.lookup(seed).await? {
                        Candidate::Verified(auth)
                            if auth.leaf_index() == leaf
                                && !auth.recovery_counter().is_zero() =>
                        {
                            (0, *auth)
                        }
                        _ => return Err(WalletKitError::UnauthorizedAuthenticator),
                    },
                    _ => return Err(WalletKitError::UnauthorizedAuthenticator),
                }
            }
            None => self.select(seed, alternate.as_slice(), intent).await?,
        };
        Ok(Authenticator {
            inner,
            store: self.store.clone(),
            signup_path: Some((context, index)),
            nullifier_reuse_whitelist: RwLock::default(),
        })
    }

    async fn select(
        &self,
        seed: &[u8],
        alternate: &[u8],
        intent: Intent,
    ) -> Result<(u8, CoreAuthenticator), WalletKitError> {
        use Candidate::{Conflict, Free, Verified};
        // Restore must find the alternate even after the original address was released.
        let primary = self.lookup(seed).await?;
        let other = self.lookup(alternate).await?;
        match (primary, other) {
            (Verified(_), Verified(_)) | (Free | Conflict, Conflict) => {
                Err(WalletKitError::UnauthorizedAuthenticator)
            }
            (Verified(auth), _) => Ok((0, *auth)),
            (_, Verified(auth)) => Ok((1, *auth)),
            (Free, Free) if intent == Intent::Open => {
                Err(WalletKitError::AccountDoesNotExist)
            }
            (Conflict, Free) if intent == Intent::Open => {
                Err(WalletKitError::UnauthorizedAuthenticator)
            }
            (Free, Free) => match self.register(seed).await {
                Ok(auth) => Ok((0, auth)),
                Err(error) if collision(&error) => match self.lookup(seed).await? {
                    Verified(auth) => Ok((0, *auth)),
                    Conflict => Ok((1, self.register(alternate).await?)),
                    Free => Err(error.into()),
                },
                Err(error) => Err(error.into()),
            },
            (Conflict, Free) => Ok((1, self.register(alternate).await?)),
        }
    }

    async fn lookup(&self, seed: &[u8]) -> Result<Candidate, WalletKitError> {
        let auth = match CoreAuthenticator::init(
            seed,
            self.config.clone(),
            self.artifacts.clone(),
        )
        .await
        {
            Ok(auth) => auth,
            Err(AuthenticatorError::AccountDoesNotExist) => return Ok(Candidate::Free),
            Err(error) => return Err(error.into()),
        };
        match auth
            .verify_enrollment_or_recovery(None, self.trusted_agent)
            .await
        {
            Ok(()) => Ok(Candidate::Verified(Box::new(auth))),
            Err(AuthenticatorError::EnrollmentMismatch) => Ok(Candidate::Conflict),
            Err(error) => Err(error.into()),
        }
    }

    async fn register(
        &self,
        seed: &[u8],
    ) -> Result<CoreAuthenticator, AuthenticatorError> {
        let auth = CoreAuthenticator::init_or_register(
            seed,
            self.config.clone(),
            None,
            self.artifacts.clone(),
        )
        .await?;
        auth.verify_enrollment(None).await?;
        Ok(auth)
    }
}

fn collision(error: &AuthenticatorError) -> bool {
    match error {
        AuthenticatorError::EnrollmentMismatch => true,
        AuthenticatorError::RegistrationError { error_code, .. } => {
            error_code == &GatewayErrorCode::AuthenticatorAlreadyExists.to_string()
        }
        AuthenticatorError::GatewayError { status, body }
            if status.is_client_error() =>
        {
            serde_json::from_str::<ServiceApiError<GatewayErrorCode>>(body).is_ok_and(
                |error| {
                    matches!(error.code, GatewayErrorCode::AuthenticatorAlreadyExists)
                },
            )
        }
        _ => false,
    }
}

fn alternate_seed(seed: &[u8]) -> Result<Zeroizing<[u8; 32]>, WalletKitError> {
    let mut bytes = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(None, seed)
        .expand(b"world-id/walletkit/signup/v1/1", bytes.as_mut())
        .map_err(|_| WalletKitError::UnauthorizedAuthenticator)?;
    Ok(bytes)
}
