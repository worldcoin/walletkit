//! The Proof of Humanity issuer kit. Stands in for the Orb logic that lives
//! in the issuer library today. Backend calls and package handling are
//! stubbed.

use std::sync::{Arc, Mutex, PoisonError};

use kit_bus::{Bus, BusError, BusHandle, Context};
use kit_protocol::authenticator::v1::{
    CredentialsServiceClient, GenerateCredentialSubRequest,
    SignRecoveryAgentChallengeRequest, StoreCredentialRequest,
};
use kit_protocol::host::v1::{AttestRequest, AttestationServiceClient};
use kit_protocol::issuer::v1::{
    Attachment, AttachmentSummary, BackupFile, DescribeAttachmentsResponse,
    DescribeRequest, DescribeResponse, ExportAttachmentsRequest,
    ExportAttachmentsResponse, ExportBackupFilesRequest, ExportBackupFilesResponse,
    ImportAttachmentsRequest, ImportAttachmentsResponse, ImportStatus, IssuerService,
    IssuerServiceServer,
};
use kit_protocol::orb::v1::{
    BindRecoveryAgentRequest, BindRecoveryAgentResponse, EnrollRequest, EnrollResponse,
    OrbService, OrbServiceServer,
};
use kit_protocol::{issuer_schema_ids::PROOF_OF_HUMANITY, parties};

pub const ATTACHMENT_KIND: &str = "poh_ad_v1";
const BACKUP_DESIGNATOR: &str = "orb_pkg";
const STUB_EXPIRES_AT: u64 = 1_900_000_000;

pub struct OrbKit {
    credentials: CredentialsServiceClient,
    attestation: AttestationServiceClient,
    /// Personal custody packages, device seal removed.
    packages: Mutex<Vec<Vec<u8>>>,
}

impl OrbKit {
    /// Creates the kit and serves it at [`parties::ISSUER_ORB`].
    pub fn install(bus: &Bus) -> Arc<Self> {
        let handle: BusHandle = bus.handle(parties::ISSUER_ORB);
        let kit = Arc::new(Self {
            credentials: CredentialsServiceClient::new(
                handle.clone(),
                parties::AUTHENTICATOR,
            ),
            attestation: AttestationServiceClient::new(handle, parties::HOST),
            packages: Mutex::default(),
        });
        bus.register(parties::ISSUER_ORB, Arc::new(OrbServiceServer(kit.clone())));
        bus.register(
            parties::ISSUER_ORB,
            Arc::new(IssuerServiceServer(kit.clone())),
        );
        bus.require(
            parties::ISSUER_ORB,
            parties::AUTHENTICATOR,
            CredentialsServiceClient::SERVICE,
        );
        bus.require(
            parties::ISSUER_ORB,
            parties::HOST,
            AttestationServiceClient::SERVICE,
        );
        kit
    }

    fn packages(&self) -> std::sync::MutexGuard<'_, Vec<Vec<u8>>> {
        self.packages.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The packages a transfer with this selection carries.
    fn attachments_for(&self, request: &ExportAttachmentsRequest) -> Vec<Attachment> {
        let wanted = request.issuer_schema_ids.contains(&PROOF_OF_HUMANITY)
            && request
                .accepted_kinds
                .iter()
                .any(|kind| kind == ATTACHMENT_KIND);
        if !wanted {
            return Vec::new();
        }
        self.packages()
            .iter()
            .map(|package| Attachment {
                kind: ATTACHMENT_KIND.to_owned(),
                data: package.clone(),
            })
            .collect()
    }

    /// Stores `package` unless an identical one is already held.
    fn keep_package(&self, package: Vec<u8>) -> ImportStatus {
        let mut packages = self.packages();
        if packages.contains(&package) {
            ImportStatus::AlreadyPresent
        } else {
            packages.push(package);
            ImportStatus::Stored
        }
    }
}

#[kit_bus::async_trait]
impl OrbService for OrbKit {
    async fn enroll(
        &self,
        ctx: &Context,
        request: EnrollRequest,
    ) -> Result<EnrollResponse, BusError> {
        require_app(ctx)?;
        if request.signup_id.is_empty() {
            return Err(BusError::invalid_argument("signup_id is empty"));
        }
        // Stands in for downloading, decrypting and verifying the package.
        let package = format!("stub-orb-package:{}", request.signup_id).into_bytes();

        let attestation = self
            .attestation
            .attest(
                ctx,
                AttestRequest {
                    request_digest: stub_digest(&package),
                },
            )
            .await?;
        let subject = self
            .credentials
            .generate_credential_sub(
                ctx,
                GenerateCredentialSubRequest {
                    issuer_schema_id: PROOF_OF_HUMANITY,
                },
            )
            .await?;
        // Stands in for the signup service issuing the credential for `sub`.
        let credential = format!(
            "stub-poh-credential:{}:{}",
            request.signup_id, attestation.token
        )
        .into_bytes();

        let stored = self
            .credentials
            .store_credential(
                ctx,
                StoreCredentialRequest {
                    issuer_schema_id: PROOF_OF_HUMANITY,
                    credential,
                    blinding_factor: subject.blinding_factor,
                    expires_at: STUB_EXPIRES_AT,
                },
            )
            .await?;
        self.keep_package(package);
        Ok(EnrollResponse {
            credential_id: stored.credential_id,
            expires_at: STUB_EXPIRES_AT,
        })
    }

    async fn bind_recovery_agent(
        &self,
        ctx: &Context,
        _request: BindRecoveryAgentRequest,
    ) -> Result<BindRecoveryAgentResponse, BusError> {
        require_app(ctx)?;
        // Stands in for fetching the challenge from the issuer's backend.
        let challenge = b"stub-recovery-challenge".to_vec();
        let signed = self
            .credentials
            .sign_recovery_agent_challenge(
                ctx,
                SignRecoveryAgentChallengeRequest { challenge },
            )
            .await?;
        if signed.signature.is_empty() {
            return Err(BusError::internal(
                "the authenticator returned an empty signature",
            ));
        }
        // Stands in for submitting the signed challenge to the backend.
        Ok(BindRecoveryAgentResponse {})
    }
}

#[kit_bus::async_trait]
impl IssuerService for OrbKit {
    async fn describe(
        &self,
        _ctx: &Context,
        _request: DescribeRequest,
    ) -> Result<DescribeResponse, BusError> {
        Ok(DescribeResponse {
            issuer_schema_ids: vec![PROOF_OF_HUMANITY],
            attachment_kinds: vec![ATTACHMENT_KIND.to_owned()],
        })
    }

    async fn export_attachments(
        &self,
        _ctx: &Context,
        request: ExportAttachmentsRequest,
    ) -> Result<ExportAttachmentsResponse, BusError> {
        Ok(ExportAttachmentsResponse {
            attachments: self.attachments_for(&request),
        })
    }

    async fn describe_attachments(
        &self,
        _ctx: &Context,
        request: ExportAttachmentsRequest,
    ) -> Result<DescribeAttachmentsResponse, BusError> {
        let attachments = self
            .attachments_for(&request)
            .into_iter()
            .map(|attachment| AttachmentSummary {
                kind: attachment.kind,
                size_bytes: u32::try_from(attachment.data.len()).unwrap_or(u32::MAX),
                contains_biometric_data: true,
            })
            .collect();
        Ok(DescribeAttachmentsResponse { attachments })
    }

    async fn import_attachments(
        &self,
        _ctx: &Context,
        request: ImportAttachmentsRequest,
    ) -> Result<ImportAttachmentsResponse, BusError> {
        let statuses = request
            .attachments
            .into_iter()
            .map(|attachment| {
                if attachment.kind != ATTACHMENT_KIND {
                    ImportStatus::UnsupportedKind
                } else if attachment.data.is_empty() {
                    ImportStatus::Invalid
                } else {
                    self.keep_package(attachment.data)
                }
            })
            .map(|status| status as i32)
            .collect();
        Ok(ImportAttachmentsResponse { statuses })
    }

    async fn export_backup_files(
        &self,
        _ctx: &Context,
        _request: ExportBackupFilesRequest,
    ) -> Result<ExportBackupFilesResponse, BusError> {
        let files = self
            .packages()
            .iter()
            .enumerate()
            .map(|(index, package)| BackupFile {
                designator: BACKUP_DESIGNATOR.to_owned(),
                path: format!("orb/package-{index}.pcp"),
                data: package.clone(),
            })
            .collect();
        Ok(ExportBackupFilesResponse { files })
    }
}

fn require_app(ctx: &Context) -> Result<(), BusError> {
    if ctx.from == parties::APP {
        Ok(())
    } else {
        Err(BusError::permission_denied(format!(
            "{} may not start Orb flows",
            ctx.from
        )))
    }
}

/// Stands in for SHA-256 of the backend request.
fn stub_digest(data: &[u8]) -> Vec<u8> {
    let mut digest = vec![0; 32];
    for (index, byte) in data.iter().enumerate() {
        digest[index % 32] ^= byte;
    }
    digest
}
