//! The authenticator: holds the account's keys and credential vault.
//! Stands in for WalletKit. Storage and cryptography are stubbed.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use kit_bus::{Bus, BusError, BusHandle, Context};
use kit_protocol::authenticator::v1::{
    ApproveRegistrationRequest, ApproveRegistrationResponse,
    CompleteRegistrationRequest, CompleteRegistrationResponse, CredentialRecord,
    CredentialsService, CredentialsServiceServer, ExportVaultRequest,
    ExportVaultResponse, GenerateCredentialSubRequest, GenerateCredentialSubResponse,
    ListCredentialsRequest, ListCredentialsResponse, PreviewRegistrationResponse,
    RegistrationService, RegistrationServiceServer, SignRecoveryAgentChallengeRequest,
    SignRecoveryAgentChallengeResponse, StoreCredentialRequest,
    StoreCredentialResponse, VaultService, VaultServiceServer,
};
use kit_protocol::issuer::v1::{
    Attachment, DescribeRequest, ExportAttachmentsRequest, ImportAttachmentsRequest,
    ImportStatus, IssuerServiceClient,
};
use kit_protocol::parties;
use kit_protocol::primitives::v1::FieldElement;

const FIELD_ELEMENT_BYTES: usize = 32;

/// Which issuer schema ids each issuer kit may use. Set where the bundle is
/// assembled, never taken from what a kit says about itself.
pub type IssuerBindings = HashMap<String, Vec<u64>>;

pub struct Authenticator {
    bus: BusHandle,
    bindings: IssuerBindings,
    vault: Mutex<Vault>,
}

#[derive(Default)]
struct Vault {
    credentials: Vec<StoredCredential>,
    next_credential_id: u64,
}

#[derive(Clone, PartialEq, prost::Message)]
struct StoredCredential {
    #[prost(uint64, tag = "1")]
    credential_id: u64,
    #[prost(uint64, tag = "2")]
    issuer_schema_id: u64,
    #[prost(bytes = "vec", tag = "3")]
    credential: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    blinding_factor: Vec<u8>,
    #[prost(uint64, tag = "5")]
    expires_at: u64,
}

/// What travels to a new authenticator. A real implementation seals this to
/// the requester's key; here it is only serialized.
#[derive(Clone, PartialEq, prost::Message)]
struct Transfer {
    #[prost(message, repeated, tag = "1")]
    credentials: Vec<StoredCredential>,
    #[prost(message, repeated, tag = "2")]
    attachments: Vec<Attachment>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct VaultExport {
    #[prost(message, repeated, tag = "1")]
    credentials: Vec<StoredCredential>,
}

impl Authenticator {
    /// Creates the authenticator and serves it at [`parties::AUTHENTICATOR`].
    pub fn install(bus: &Bus, bindings: IssuerBindings) -> Arc<Self> {
        let authenticator = Arc::new(Self {
            bus: bus.handle(parties::AUTHENTICATOR),
            bindings,
            vault: Mutex::default(),
        });
        bus.register(
            parties::AUTHENTICATOR,
            Arc::new(CredentialsServiceServer(authenticator.clone())),
        );
        bus.register(
            parties::AUTHENTICATOR,
            Arc::new(RegistrationServiceServer(authenticator.clone())),
        );
        bus.register(
            parties::AUTHENTICATOR,
            Arc::new(VaultServiceServer(authenticator.clone())),
        );
        authenticator
    }

    fn authorize_issuer(
        &self,
        ctx: &Context,
        issuer_schema_id: u64,
    ) -> Result<(), BusError> {
        let bound = self
            .bindings
            .get(&ctx.from)
            .is_some_and(|ids| ids.contains(&issuer_schema_id));
        if bound {
            Ok(())
        } else {
            Err(BusError::permission_denied(format!(
                "{} is not the issuer of schema {issuer_schema_id}",
                ctx.from
            )))
        }
    }

    fn vault(&self) -> std::sync::MutexGuard<'_, Vault> {
        self.vault.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Issuer kits bound to at least one of `issuer_schema_ids`, with the
    /// ids each of them owns.
    fn issuers_of(&self, issuer_schema_ids: &[u64]) -> Vec<(String, Vec<u64>)> {
        let mut issuers: Vec<(String, Vec<u64>)> = self
            .bindings
            .iter()
            .map(|(party, bound)| {
                let owned = bound
                    .iter()
                    .copied()
                    .filter(|id| issuer_schema_ids.contains(id))
                    .collect::<Vec<_>>();
                (party.clone(), owned)
            })
            .filter(|(_, owned)| !owned.is_empty())
            .collect();
        issuers.sort();
        issuers
    }
}

#[kit_bus::async_trait]
impl CredentialsService for Authenticator {
    async fn generate_credential_sub(
        &self,
        ctx: &Context,
        request: GenerateCredentialSubRequest,
    ) -> Result<GenerateCredentialSubResponse, BusError> {
        self.authorize_issuer(ctx, request.issuer_schema_id)?;
        // Stands in for the OPRF round that derives the blinding factor.
        let blinding_factor = stub_field_element(0xb1, request.issuer_schema_id);
        let sub = stub_field_element(0x5b, request.issuer_schema_id);
        Ok(GenerateCredentialSubResponse {
            sub: Some(sub),
            blinding_factor: Some(blinding_factor),
        })
    }

    async fn store_credential(
        &self,
        ctx: &Context,
        request: StoreCredentialRequest,
    ) -> Result<StoreCredentialResponse, BusError> {
        self.authorize_issuer(ctx, request.issuer_schema_id)?;
        let blinding_factor = request
            .blinding_factor
            .map(|element| element.value)
            .filter(|value| value.len() == FIELD_ELEMENT_BYTES)
            .ok_or_else(|| {
                BusError::invalid_argument("blinding_factor must be 32 bytes")
            })?;
        if request.credential.is_empty() {
            return Err(BusError::invalid_argument("credential is empty"));
        }
        let mut vault = self.vault();
        vault.next_credential_id += 1;
        let credential_id = vault.next_credential_id;
        vault.credentials.push(StoredCredential {
            credential_id,
            issuer_schema_id: request.issuer_schema_id,
            credential: request.credential,
            blinding_factor,
            expires_at: request.expires_at,
        });
        Ok(StoreCredentialResponse { credential_id })
    }

    async fn list_credentials(
        &self,
        ctx: &Context,
        request: ListCredentialsRequest,
    ) -> Result<ListCredentialsResponse, BusError> {
        self.authorize_issuer(ctx, request.issuer_schema_id)?;
        let credentials = self
            .vault()
            .credentials
            .iter()
            .filter(|stored| stored.issuer_schema_id == request.issuer_schema_id)
            .map(|stored| CredentialRecord {
                credential_id: stored.credential_id,
                issuer_schema_id: stored.issuer_schema_id,
                expires_at: stored.expires_at,
            })
            .collect();
        Ok(ListCredentialsResponse { credentials })
    }

    async fn sign_recovery_agent_challenge(
        &self,
        ctx: &Context,
        request: SignRecoveryAgentChallengeRequest,
    ) -> Result<SignRecoveryAgentChallengeResponse, BusError> {
        if ctx.from != parties::ISSUER_ORB {
            return Err(BusError::permission_denied(format!(
                "{} may not sign with the on-chain key",
                ctx.from
            )));
        }
        if request.challenge.is_empty() {
            return Err(BusError::invalid_argument("challenge is empty"));
        }
        // Stands in for the EdDSA signature over the challenge.
        let mut signature = b"stub-signature:".to_vec();
        signature.extend_from_slice(&request.challenge);
        Ok(SignRecoveryAgentChallengeResponse { signature })
    }
}

#[kit_bus::async_trait]
impl RegistrationService for Authenticator {
    async fn preview_registration(
        &self,
        ctx: &Context,
        request: ApproveRegistrationRequest,
    ) -> Result<PreviewRegistrationResponse, BusError> {
        require_app(ctx)?;
        let credential_count = self
            .vault()
            .credentials
            .iter()
            .filter(|stored| {
                request.issuer_schema_ids.contains(&stored.issuer_schema_id)
            })
            .count();
        let mut attachments = Vec::new();
        for (issuer, issuer_schema_ids) in self.issuers_of(&request.issuer_schema_ids) {
            let described = IssuerServiceClient::new(self.bus.clone(), issuer)
                .describe_attachments(
                    ctx,
                    ExportAttachmentsRequest {
                        issuer_schema_ids,
                        accepted_kinds: request.supported_attachment_kinds.clone(),
                    },
                )
                .await?;
            attachments.extend(described.attachments);
        }
        Ok(PreviewRegistrationResponse {
            credential_count: u32::try_from(credential_count).unwrap_or(u32::MAX),
            attachments,
        })
    }

    async fn approve_registration(
        &self,
        ctx: &Context,
        request: ApproveRegistrationRequest,
    ) -> Result<ApproveRegistrationResponse, BusError> {
        require_app(ctx)?;
        let credentials = self
            .vault()
            .credentials
            .iter()
            .filter(|stored| {
                request.issuer_schema_ids.contains(&stored.issuer_schema_id)
            })
            .cloned()
            .collect();
        let mut attachments = Vec::new();
        for (issuer, issuer_schema_ids) in self.issuers_of(&request.issuer_schema_ids) {
            let exported = IssuerServiceClient::new(self.bus.clone(), issuer)
                .export_attachments(
                    ctx,
                    ExportAttachmentsRequest {
                        issuer_schema_ids,
                        accepted_kinds: request.supported_attachment_kinds.clone(),
                    },
                )
                .await?;
            attachments.extend(exported.attachments);
        }
        let transfer = Transfer {
            credentials,
            attachments,
        };
        Ok(ApproveRegistrationResponse {
            sealed_response: kit_bus::encode(&transfer),
        })
    }

    async fn complete_registration(
        &self,
        ctx: &Context,
        request: CompleteRegistrationRequest,
    ) -> Result<CompleteRegistrationResponse, BusError> {
        require_app(ctx)?;
        let transfer: Transfer = kit_bus::decode(&request.sealed_response)?;
        let imported_credentials = self.import_credentials(transfer.credentials);

        let mut remaining = transfer.attachments;
        let mut imported_attachments = 0;
        let mut issuers: Vec<&String> = self.bindings.keys().collect();
        issuers.sort();
        for issuer in issuers {
            let client = IssuerServiceClient::new(self.bus.clone(), issuer.clone());
            let kinds = client
                .describe(ctx, DescribeRequest {})
                .await?
                .attachment_kinds;
            let (accepted, rest): (Vec<_>, Vec<_>) = remaining
                .into_iter()
                .partition(|attachment| kinds.contains(&attachment.kind));
            remaining = rest;
            if accepted.is_empty() {
                continue;
            }
            let statuses = client
                .import_attachments(
                    ctx,
                    ImportAttachmentsRequest {
                        attachments: accepted,
                    },
                )
                .await?
                .statuses;
            imported_attachments += statuses
                .into_iter()
                .filter(|status| {
                    *status == ImportStatus::Stored as i32
                        || *status == ImportStatus::AlreadyPresent as i32
                })
                .count();
        }
        let mut ignored_attachment_kinds: Vec<String> = remaining
            .into_iter()
            .map(|attachment| attachment.kind)
            .collect();
        ignored_attachment_kinds.sort();
        ignored_attachment_kinds.dedup();
        Ok(CompleteRegistrationResponse {
            imported_credentials,
            imported_attachments: u32::try_from(imported_attachments)
                .unwrap_or(u32::MAX),
            ignored_attachment_kinds,
        })
    }
}

impl Authenticator {
    fn import_credentials(&self, incoming: Vec<StoredCredential>) -> u32 {
        let mut vault = self.vault();
        let mut imported = 0;
        for mut credential in incoming {
            let known = vault
                .credentials
                .iter()
                .any(|stored| stored.credential == credential.credential);
            if !known {
                vault.next_credential_id += 1;
                credential.credential_id = vault.next_credential_id;
                vault.credentials.push(credential);
            }
            imported += 1;
        }
        imported
    }
}

#[kit_bus::async_trait]
impl VaultService for Authenticator {
    async fn export_vault(
        &self,
        ctx: &Context,
        _request: ExportVaultRequest,
    ) -> Result<ExportVaultResponse, BusError> {
        if ctx.from != parties::BACKUP {
            return Err(BusError::permission_denied(format!(
                "{} may not export the vault",
                ctx.from
            )));
        }
        let export = VaultExport {
            credentials: self.vault().credentials.clone(),
        };
        Ok(ExportVaultResponse {
            vault: kit_bus::encode(&export),
        })
    }
}

fn require_app(ctx: &Context) -> Result<(), BusError> {
    if ctx.from == parties::APP {
        Ok(())
    } else {
        Err(BusError::permission_denied(format!(
            "{} may not manage registrations",
            ctx.from
        )))
    }
}

fn stub_field_element(tag: u8, issuer_schema_id: u64) -> FieldElement {
    let mut value = vec![0; FIELD_ELEMENT_BYTES];
    value[FIELD_ELEMENT_BYTES - 9] = tag;
    value[FIELD_ELEMENT_BYTES - 8..].copy_from_slice(&issuer_schema_id.to_be_bytes());
    FieldElement { value }
}
