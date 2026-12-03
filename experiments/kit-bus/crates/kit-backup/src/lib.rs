//! The backup kit. Stands in for the backup logic that lives in the wallet
//! library today. Sealing is delegated to the host; upload is stubbed.

use std::sync::Arc;

use kit_bus::{Bus, BusError, BusHandle, Context};
use kit_protocol::authenticator::v1::{ExportVaultRequest, VaultServiceClient};
use kit_protocol::backup::v1::{
    BackupService, BackupServiceServer, CreateBackupRequest, CreateBackupResponse,
    ManifestEntry,
};
use kit_protocol::host::v1::{KeystoreServiceClient, SealRequest};
use kit_protocol::issuer::v1::{
    BackupFile, ExportBackupFilesRequest, IssuerServiceClient,
};
use kit_protocol::parties;

const VAULT_DESIGNATOR: &str = "credential_vault";
const VAULT_PATH: &str = "account.vault";
const BACKUP_KEY_LABEL: &str = "backup";

pub struct BackupKit {
    bus: BusHandle,
    vault: VaultServiceClient,
    keystore: KeystoreServiceClient,
}

impl BackupKit {
    /// Creates the kit and serves it at [`parties::BACKUP`].
    pub fn install(bus: &Bus) -> Arc<Self> {
        let handle = bus.handle(parties::BACKUP);
        let kit = Arc::new(Self {
            vault: VaultServiceClient::new(handle.clone(), parties::AUTHENTICATOR),
            keystore: KeystoreServiceClient::new(handle.clone(), parties::HOST),
            bus: handle,
        });
        bus.register(parties::BACKUP, Arc::new(BackupServiceServer(kit.clone())));
        bus.require(
            parties::BACKUP,
            parties::AUTHENTICATOR,
            VaultServiceClient::SERVICE,
        );
        bus.require(
            parties::BACKUP,
            parties::HOST,
            KeystoreServiceClient::SERVICE,
        );
        kit
    }
}

#[kit_bus::async_trait]
impl BackupService for BackupKit {
    async fn create_backup(
        &self,
        ctx: &Context,
        _request: CreateBackupRequest,
    ) -> Result<CreateBackupResponse, BusError> {
        if ctx.from != parties::APP {
            return Err(BusError::permission_denied(format!(
                "{} may not create backups",
                ctx.from
            )));
        }
        let vault = self
            .vault
            .export_vault(ctx, ExportVaultRequest {})
            .await?
            .vault;
        let mut files = vec![BackupFile {
            designator: VAULT_DESIGNATOR.to_owned(),
            path: VAULT_PATH.to_owned(),
            data: vault,
        }];
        for issuer in self.bus.bus().parties_serving(IssuerServiceClient::SERVICE) {
            let exported = IssuerServiceClient::new(self.bus.clone(), issuer)
                .export_backup_files(ctx, ExportBackupFilesRequest {})
                .await?;
            files.extend(exported.files);
        }

        let manifest = files
            .iter()
            .map(|file| ManifestEntry {
                designator: file.designator.clone(),
                path: file.path.clone(),
                size_bytes: u32::try_from(file.data.len()).unwrap_or(u32::MAX),
            })
            .collect();
        let archive: Vec<u8> = files.into_iter().flat_map(|file| file.data).collect();
        let sealed = self
            .keystore
            .seal(
                ctx,
                SealRequest {
                    key_label: BACKUP_KEY_LABEL.to_owned(),
                    plaintext: archive,
                },
            )
            .await?
            .sealed;
        if sealed.is_empty() {
            return Err(BusError::internal(
                "the keystore returned an empty sealed backup",
            ));
        }
        // Stands in for uploading the sealed backup to the backup service.
        Ok(CreateBackupResponse { manifest })
    }
}
