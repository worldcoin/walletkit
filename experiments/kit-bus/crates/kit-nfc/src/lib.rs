//! The document issuer kit. Its orchestration runs here in Rust; reading
//! the chip is a service of the same party that runs in native code.

use std::sync::{Arc, Mutex, PoisonError};

use kit_bus::{Bus, BusError, Context};
use kit_protocol::authenticator::v1::{
    CredentialsServiceClient, GenerateCredentialSubRequest, StoreCredentialRequest,
};
use kit_protocol::host::v1::{AttestRequest, AttestationServiceClient};
use kit_protocol::issuer::v1::{
    Attachment, AttachmentSummary, BackupFile, DescribeAttachmentsResponse,
    DescribeRequest, DescribeResponse, ExportAttachmentsRequest,
    ExportAttachmentsResponse, ExportBackupFilesRequest, ExportBackupFilesResponse,
    ImportAttachmentsRequest, ImportAttachmentsResponse, ImportStatus, IssuerService,
    IssuerServiceServer,
};
use kit_protocol::nfc::v1::{
    ChipReaderServiceClient, DocumentType, EnrollDocumentRequest,
    EnrollDocumentResponse, NfcService, NfcServiceServer, ReadDocumentRequest,
};
use kit_protocol::{issuer_schema_ids, parties};

pub const ATTACHMENT_KIND: &str = "document_pcp_v2";
const BACKUP_DESIGNATOR: &str = "document_pkg";
const STUB_EXPIRES_AT: u64 = 1_900_000_000;

pub struct NfcKit {
    credentials: CredentialsServiceClient,
    attestation: AttestationServiceClient,
    chip_reader: ChipReaderServiceClient,
    packages: Mutex<Vec<DocumentPackage>>,
}

#[derive(Clone, PartialEq)]
struct DocumentPackage {
    issuer_schema_id: u64,
    data: Vec<u8>,
}

impl NfcKit {
    /// Creates the kit and serves its Rust services at
    /// [`parties::ISSUER_NFC`]. The chip reader must be registered at the
    /// same party by the host.
    pub fn install(bus: &Bus) -> Arc<Self> {
        let handle = bus.handle(parties::ISSUER_NFC);
        let kit = Arc::new(Self {
            credentials: CredentialsServiceClient::new(
                handle.clone(),
                parties::AUTHENTICATOR,
            ),
            attestation: AttestationServiceClient::new(handle.clone(), parties::HOST),
            chip_reader: ChipReaderServiceClient::new(handle, parties::ISSUER_NFC),
            packages: Mutex::default(),
        });
        bus.register(parties::ISSUER_NFC, Arc::new(NfcServiceServer(kit.clone())));
        bus.register(
            parties::ISSUER_NFC,
            Arc::new(IssuerServiceServer(kit.clone())),
        );
        bus.require(
            parties::ISSUER_NFC,
            parties::ISSUER_NFC,
            ChipReaderServiceClient::SERVICE,
        );
        bus.require(
            parties::ISSUER_NFC,
            parties::AUTHENTICATOR,
            CredentialsServiceClient::SERVICE,
        );
        bus.require(
            parties::ISSUER_NFC,
            parties::HOST,
            AttestationServiceClient::SERVICE,
        );
        kit
    }

    fn packages(&self) -> std::sync::MutexGuard<'_, Vec<DocumentPackage>> {
        self.packages.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The packages a transfer with this selection carries.
    fn attachments_for(&self, request: &ExportAttachmentsRequest) -> Vec<Attachment> {
        if !request
            .accepted_kinds
            .iter()
            .any(|kind| kind == ATTACHMENT_KIND)
        {
            return Vec::new();
        }
        self.packages()
            .iter()
            .filter(|package| {
                request
                    .issuer_schema_ids
                    .contains(&package.issuer_schema_id)
            })
            .map(|package| Attachment {
                kind: ATTACHMENT_KIND.to_owned(),
                data: encode_package(package),
            })
            .collect()
    }

    fn keep_package(&self, package: DocumentPackage) -> ImportStatus {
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
impl NfcService for NfcKit {
    async fn enroll_document(
        &self,
        ctx: &Context,
        request: EnrollDocumentRequest,
    ) -> Result<EnrollDocumentResponse, BusError> {
        if ctx.from != parties::APP {
            return Err(BusError::permission_denied(format!(
                "{} may not start document flows",
                ctx.from
            )));
        }
        let issuer_schema_id = match request.document_type() {
            DocumentType::Passport => issuer_schema_ids::PASSPORT,
            DocumentType::MyNumberCard => issuer_schema_ids::MY_NUMBER_CARD,
            DocumentType::Unspecified => {
                return Err(BusError::invalid_argument("document_type is required"))
            }
        };

        let chip = self
            .chip_reader
            .read_document(
                ctx,
                ReadDocumentRequest {
                    document_type: request.document_type,
                },
            )
            .await?;
        if chip.data_groups.is_empty()
            || chip.active_authentication_signature.is_empty()
        {
            return Err(BusError::failed_precondition(
                "the chip returned no signed data",
            ));
        }
        let package: Vec<u8> = chip
            .data_groups
            .iter()
            .flat_map(|group| group.data.iter().copied())
            .collect();

        let attestation = self
            .attestation
            .attest(
                ctx,
                AttestRequest {
                    request_digest: chip.active_authentication_signature,
                },
            )
            .await?;
        let subject = self
            .credentials
            .generate_credential_sub(
                ctx,
                GenerateCredentialSubRequest { issuer_schema_id },
            )
            .await?;
        // Stands in for the document issuer's backend issuing the credential.
        let credential = format!(
            "stub-document-credential:{issuer_schema_id}:{}",
            attestation.token
        )
        .into_bytes();

        let stored = self
            .credentials
            .store_credential(
                ctx,
                StoreCredentialRequest {
                    issuer_schema_id,
                    credential,
                    blinding_factor: subject.blinding_factor,
                    expires_at: STUB_EXPIRES_AT,
                },
            )
            .await?;
        self.keep_package(DocumentPackage {
            issuer_schema_id,
            data: package,
        });
        Ok(EnrollDocumentResponse {
            credential_id: stored.credential_id,
        })
    }
}

#[kit_bus::async_trait]
impl IssuerService for NfcKit {
    async fn describe(
        &self,
        _ctx: &Context,
        _request: DescribeRequest,
    ) -> Result<DescribeResponse, BusError> {
        Ok(DescribeResponse {
            issuer_schema_ids: vec![
                issuer_schema_ids::PASSPORT,
                issuer_schema_ids::MY_NUMBER_CARD,
            ],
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
                    return ImportStatus::UnsupportedKind;
                }
                match decode_package(&attachment.data) {
                    Some(package) => self.keep_package(package),
                    None => ImportStatus::Invalid,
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
            .map(|package| BackupFile {
                designator: BACKUP_DESIGNATOR.to_owned(),
                path: format!("document/{}.pcp", package.issuer_schema_id),
                data: package.data.clone(),
            })
            .collect();
        Ok(ExportBackupFilesResponse { files })
    }
}

fn encode_package(package: &DocumentPackage) -> Vec<u8> {
    let mut encoded = package.issuer_schema_id.to_be_bytes().to_vec();
    encoded.extend_from_slice(&package.data);
    encoded
}

fn decode_package(encoded: &[u8]) -> Option<DocumentPackage> {
    let (issuer_schema_id, data) = encoded.split_first_chunk::<8>()?;
    if data.is_empty() {
        return None;
    }
    Some(DocumentPackage {
        issuer_schema_id: u64::from_be_bytes(*issuer_schema_id),
        data: data.to_vec(),
    })
}
