//! Storage facade implementing the credential storage API.

#[cfg(not(target_arch = "wasm32"))]
use std::sync::mpsc;
use std::sync::{Arc, Mutex};

use world_id_core::FieldElement as CoreFieldElement;

use super::cache::{BillingWitnessKey, BILLING_WITNESS_LEN};
use super::error::{StorageError, StorageResult};
use super::keys::StorageKeys;
use super::paths::StoragePaths;
use super::traits::StorageProvider;
#[cfg(not(target_arch = "wasm32"))]
use super::traits::{ActivityChangedListener, VaultChangedListener};
use super::traits::{AtomicBlobStore, DeviceKeystore};
use super::types::{
    ActivityEntry, ActivityMetadata, ActivityQuery, BilledRpsSnapshot, CredentialRecord,
};
use super::ACCOUNT_KEYS_FILENAME;
use super::{CacheDb, CredentialVault};
use super::{StorageLock, StorageLockGuard};
use crate::{Credential, FieldElement};
use alloy_core::primitives::{Address, U256};
use world_id_core::primitives::billing::{
    BillingContext, BillingPeriod, BillingWitness,
};
use world_id_core::primitives::merkle::AccountInclusionProof;
use world_id_core::primitives::OprfKeyId;
use world_id_core::primitives::TREE_DEPTH;

/// Session seed TTL: ~6 months (182 days).
const SESSION_SEED_TTL_SECONDS: u64 = 182 * 86_400;

/// Filename prefix for temporary plaintext vault exports used during
/// backup export and import. A UUID is appended to avoid collisions.
#[cfg(not(target_arch = "wasm32"))]
const VAULT_BACKUP_TEMP_PREFIX: &str = "vault_backup_plaintext_";

/// RAII guard that deletes a sensitive plaintext file on drop — regardless
/// of whether we exit normally, return early, or panic.
#[cfg(not(target_arch = "wasm32"))]
struct CleanupFile(String);

#[cfg(not(target_arch = "wasm32"))]
impl Drop for CleanupFile {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_file(&self.0) {
            tracing::error!(
                "Failed to delete plaintext vault temp file {}: {e}",
                self.0
            );
        }
    }
}

/// Concrete storage implementation backed by `SQLCipher` databases.
#[derive(uniffi::Object)]
pub struct CredentialStore {
    inner: Mutex<CredentialStoreInner>,
    /// Channel sender for the vault-changed notification thread.
    /// Kept outside `inner` so we can notify after releasing the storage mutex.
    #[cfg(not(target_arch = "wasm32"))]
    vault_changed_tx: Mutex<Option<mpsc::SyncSender<()>>>,
    #[cfg(not(target_arch = "wasm32"))]
    activity_changed_tx: Mutex<Option<mpsc::SyncSender<()>>>,
}

impl std::fmt::Debug for CredentialStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialStore").finish()
    }
}

struct CredentialStoreInner {
    lock: StorageLock,
    key_source: KeySource,
    paths: StoragePaths,
    state: Option<StorageState>,
}

/// Where the database key comes from.
enum KeySource {
    /// Opened (or created) from the account key envelope on first `init`.
    Envelope {
        keystore: Arc<dyn DeviceKeystore>,
        blob_store: Arc<dyn AtomicBlobStore>,
    },
    /// Resolved by the host, for example derived from a passkey in the browser.
    /// The host owns the key; the store keeps no envelope. `None` once destroyed.
    Supplied(Option<Arc<StorageKeys>>),
}

struct StorageState {
    #[allow(dead_code)]
    keys: Arc<StorageKeys>,
    vault: CredentialVault,
    cache: CacheDb,
    leaf_index: u64,
}

impl CredentialStoreInner {
    /// Creates a new storage handle from a platform provider.
    ///
    /// # Errors
    ///
    /// Returns an error if the storage lock cannot be opened.
    pub fn from_provider(provider: &dyn StorageProvider) -> StorageResult<Self> {
        let paths = provider.paths();
        Self::new(
            paths.as_ref().clone(),
            provider.keystore(),
            provider.blob_store(),
        )
    }

    /// Creates a new storage handle from explicit components.
    ///
    /// # Errors
    ///
    /// Returns an error if the storage lock cannot be opened.
    pub fn new(
        paths: StoragePaths,
        keystore: Arc<dyn DeviceKeystore>,
        blob_store: Arc<dyn AtomicBlobStore>,
    ) -> StorageResult<Self> {
        Self::with_key_source(
            paths,
            KeySource::Envelope {
                keystore,
                blob_store,
            },
        )
    }

    fn with_key_source(
        paths: StoragePaths,
        key_source: KeySource,
    ) -> StorageResult<Self> {
        let lock = StorageLock::open(&paths.lock_path())?;
        Ok(Self {
            lock,
            key_source,
            paths,
            state: None,
        })
    }

    fn guard(&self) -> StorageResult<StorageLockGuard> {
        self.lock.lock().map_err(Into::into)
    }

    fn state(&self) -> StorageResult<&StorageState> {
        self.state.as_ref().ok_or(StorageError::NotInitialized)
    }

    fn state_mut(&mut self) -> StorageResult<&mut StorageState> {
        self.state.as_mut().ok_or(StorageError::NotInitialized)
    }
}

#[uniffi::export]
impl CredentialStore {
    /// Creates a new storage handle from explicit components.
    ///
    /// # Errors
    ///
    /// Returns an error if the storage lock cannot be opened.
    #[uniffi::constructor]
    pub fn new_with_components(
        paths: Arc<StoragePaths>,
        keystore: Arc<dyn DeviceKeystore>,
        blob_store: Arc<dyn AtomicBlobStore>,
    ) -> StorageResult<Self> {
        let paths = Arc::try_unwrap(paths).unwrap_or_else(|arc| (*arc).clone());
        let inner = CredentialStoreInner::new(paths, keystore, blob_store)?;
        Ok(Self {
            inner: Mutex::new(inner),
            #[cfg(not(target_arch = "wasm32"))]
            vault_changed_tx: Mutex::new(None),
            #[cfg(not(target_arch = "wasm32"))]
            activity_changed_tx: Mutex::new(None),
        })
    }

    /// Creates a new storage handle from a platform provider.
    ///
    /// # Errors
    ///
    /// Returns an error if the storage lock cannot be opened.
    #[uniffi::constructor]
    #[allow(clippy::needless_pass_by_value)]
    pub fn from_provider_arc(
        provider: Arc<dyn StorageProvider>,
    ) -> StorageResult<Self> {
        let inner = CredentialStoreInner::from_provider(provider.as_ref())?;
        Ok(Self {
            inner: Mutex::new(inner),
            #[cfg(not(target_arch = "wasm32"))]
            vault_changed_tx: Mutex::new(None),
            #[cfg(not(target_arch = "wasm32"))]
            activity_changed_tx: Mutex::new(None),
        })
    }

    /// Returns the storage paths used by this handle.
    ///
    /// # Errors
    ///
    /// Returns an error if the storage mutex is poisoned.
    pub fn storage_paths(&self) -> StorageResult<StoragePaths> {
        self.lock_inner().map(|inner| inner.paths.clone())
    }

    /// Initializes storage and validates the account leaf index.
    ///
    /// Opening the store also deletes activity entries that cannot be read; see
    /// [`Self::prune_corrupted_activities`].
    ///
    /// # Errors
    ///
    /// Returns an error if initialization fails or the leaf index mismatches.
    pub fn init(&self, leaf_index: u64, now: u64) -> StorageResult<()> {
        let pruned = self.lock_inner()?.init(leaf_index, now)?;

        if pruned > 0 {
            self.notify_activity_changed();
        }

        Ok(())
    }

    /// Lists credential metadata, optionally filtered by issuer schema ID.
    ///
    /// Results include both active and expired credentials. Expiry status is
    /// reported via [`CredentialRecord::is_expired`].
    ///
    /// # Errors
    ///
    /// Returns an error if the credential query fails.
    pub fn list_credentials(
        &self,
        issuer_schema_id: Option<u64>,
        now: u64,
    ) -> StorageResult<Vec<CredentialRecord>> {
        self.lock_inner()?.list_credentials(issuer_schema_id, now)
    }

    /// Retrieves the most recent non-expired credential matching the issuer
    /// schema ID, or `None` when the store holds no usable match.
    ///
    /// This is the same selection `generate_proof` uses when building its
    /// credential inputs, so fields read from the returned credential (e.g.
    /// [`Credential::claims_hex`]) describe the credential a proof for that
    /// schema is generated against.
    ///
    /// # Errors
    ///
    /// Returns an error if the credential query fails.
    pub fn fetch_credential(
        &self,
        issuer_schema_id: u64,
        now: u64,
    ) -> StorageResult<Option<std::sync::Arc<Credential>>> {
        Ok(self
            .get_credential(issuer_schema_id, now)?
            .map(|(credential, _blinding_factor)| std::sync::Arc::new(credential)))
    }

    /// Deletes a credential by ID.
    ///
    /// # Errors
    ///
    /// Returns an error if the delete operation fails or the credential ID does
    /// not exist.
    pub fn delete_credential(&self, credential_id: u64) -> StorageResult<()> {
        let result = self.lock_inner()?.delete_credential(credential_id);
        if result.is_ok() {
            self.notify_vault_changed();
        }
        result
    }

    /// Stores a credential and optional associated data.
    ///
    /// # Errors
    ///
    /// Returns an error if the credential cannot be stored.
    pub fn store_credential(
        &self,
        credential: &Credential,
        blinding_factor: &FieldElement,
        expires_at: u64,
        associated_data: Option<Vec<u8>>,
        now: u64,
    ) -> StorageResult<u64> {
        let result = self.lock_inner()?.store_credential(
            credential,
            blinding_factor,
            expires_at,
            associated_data,
            now,
        );
        if result.is_ok() {
            self.notify_vault_changed();
        }
        result
    }

    /// **Development only.** Permanently deletes all stored credentials and their
    /// associated blob data from the vault.
    ///
    /// This is a destructive, unrecoverable operation intended for use in
    /// development and testing environments only. Do not call this in production.
    ///
    /// Preserves storage metadata (leaf index, schema version), so the store
    /// remains initialized and ready to accept new credentials after the call.
    ///
    /// # Returns
    ///
    /// The number of credentials deleted.
    ///
    /// # Errors
    ///
    /// Returns an error if the delete operation fails.
    pub fn danger_delete_all_credentials(&self) -> StorageResult<u64> {
        self.lock_inner()?.danger_delete_all_credentials()
    }

    /// Records a new activity entry.
    ///
    /// # Errors
    ///
    /// Returns an error if the store is not initialized or the query fails.
    pub fn record_activity(
        &self,
        entry: &ActivityEntry,
        now: u64,
    ) -> StorageResult<u64> {
        let result = self.lock_inner()?.record_activity(entry, now);

        if result.is_ok() {
            self.notify_activity_changed();
        }

        result
    }

    /// Lists activity entries, most recent first.
    ///
    /// # Errors
    ///
    /// Returns an error if the store is not initialized or the query fails.
    pub fn list_activities(
        &self,
        query: &ActivityQuery,
        limit: u32,
        offset: u32,
    ) -> StorageResult<Vec<ActivityEntry>> {
        self.lock_inner()?.list_activities(query, limit, offset)
    }

    /// Returns aggregate credential-activity metadata.
    ///
    /// # Errors
    ///
    /// Returns an error if the store is not initialized or the query fails.
    pub fn activity_metadata(&self) -> StorageResult<ActivityMetadata> {
        self.lock_inner()?.activity_metadata()
    }

    /// Deletes the activities identified by `entry_ids`, returning the
    /// number of activities that were removed.
    ///
    /// # Errors
    ///
    /// Returns an error if the store is not initialized or the query fails.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "uniffi requires an owned Vec to lift a foreign sequence"
    )]
    pub fn delete_activities(&self, entry_ids: Vec<u64>) -> StorageResult<u64> {
        let deleted = self.lock_inner()?.delete_activities(&entry_ids)?;

        if deleted > 0 {
            self.notify_activity_changed();
        }

        Ok(deleted)
    }

    /// Deletes all activity entries. Returns the number of entries deleted.
    ///
    /// # Errors
    ///
    /// Returns an error if the store is not initialized or the delete fails.
    pub fn clear_activities(&self) -> StorageResult<u64> {
        let result = self.lock_inner()?.clear_activities();

        if result.is_ok() {
            self.notify_activity_changed();
        }

        result
    }

    /// Deletes every activity entry that cannot be read and returns how many
    /// were deleted.
    ///
    /// This includes entries written by a newer version with values this
    /// version does not recognize. The store also runs this when it opens.
    ///
    /// # Errors
    ///
    /// Returns an error if the store is not initialized or the query fails.
    pub fn prune_corrupted_activities(&self) -> StorageResult<u64> {
        let pruned = self.lock_inner()?.prune_corrupted_activities()?;

        if pruned > 0 {
            self.notify_activity_changed();
        }

        Ok(pruned)
    }
}

#[uniffi::export]
impl CredentialStore {
    /// Adds credentials from a backup to an initialized vault, atomically and idempotently.
    /// Preserves local-only credentials and local record IDs. Returns the number of newly added credentials.
    /// The host must authenticate the backup as belonging to this account before calling.
    ///
    /// # Errors
    /// Returns an error on an invalid backup, uninitialized store, or database failure.
    pub fn merge_vault_from_backup(&self, backup_bytes: &[u8]) -> StorageResult<u64> {
        let added = {
            let inner = self.lock_inner()?;
            let _guard = inner.guard()?;
            // TODO: Move stale-file cleanup to storage initialization. Merges now
            // stay in memory, but files left by crashed file-based backup
            // operations still need removal, even for apps that only merge.
            #[cfg(not(target_arch = "wasm32"))]
            inner.cleanup_stale_backup_files();
            inner.state()?.vault.merge_plaintext_bytes(backup_bytes)?
        };
        if added != 0 {
            self.notify_vault_changed();
        }
        Ok(added)
    }

    /// Permanently destroys all credential storage data.
    ///
    /// Intended for use when the user logs out or deletes their account.
    ///
    /// For a store opened from a keystore and blob store, this removes the
    /// encryption key envelope, then the vault and cache databases on a best-effort
    /// basis (deleting the envelope already makes them unreadable). The store is
    /// left uninitialized: any later operation other than re-initialization
    /// returns [`StorageError::NotInitialized`].
    ///
    /// For a store opened with a supplied key ([`Self::with_keys`]) there is no
    /// envelope, so the databases must actually be deleted. The store also drops its
    /// key reference: this handle can no longer be initialized, and reopening needs
    /// a new store. Discarding the host's own copy of the key is up to the host.
    ///
    /// # Errors
    ///
    /// Returns an error if the storage lock cannot be acquired or the key envelope
    /// cannot be deleted from the blob store. For a supplied-key store, also
    /// returns [`StorageError::VaultDb`] or [`StorageError::CacheDb`] if a database
    /// file cannot be deleted.
    pub fn destroy_storage(&self) -> StorageResult<()> {
        self.lock_inner()?.destroy_storage()
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[uniffi::export]
impl CredentialStore {
    /// Exports the current vault as an in-memory plaintext (unencrypted)
    /// `SQLite` database for backup.
    ///
    /// The host app is responsible for persisting or uploading the returned
    /// bytes
    ///
    /// # Errors
    ///
    /// Returns an error if the store is not initialized or the export fails.
    #[expect(
        clippy::significant_drop_tightening,
        reason = "lock held intentionally for the full operation to prevent concurrent cleanup from deleting in-use temp files"
    )]
    pub fn export_vault_for_backup(&self) -> StorageResult<Vec<u8>> {
        let inner = self.lock_inner()?;
        let _guard = inner.guard()?;
        inner.cleanup_stale_backup_files();
        let path = inner.export_vault_for_backup_to_file()?;
        let _cleanup = CleanupFile(path.clone());

        std::fs::read(&path).map_err(|e| {
            StorageError::VaultDb(format!("failed to read exported vault: {e}"))
        })
    }

    /// Exports the credentials of `issuer_schema_ids` as an in-memory plaintext
    /// (unencrypted) `SQLite` database, in the format of
    /// [`export_vault_for_backup`](Self::export_vault_for_backup). Every version of
    /// a selected credential is included; an ID without credentials adds nothing.
    ///
    /// Intended for transferring the credentials a user selected to another
    /// authenticator of the same account.
    ///
    /// # Errors
    ///
    /// Returns an error if the store is not initialized or the export fails.
    #[expect(
        clippy::significant_drop_tightening,
        reason = "lock held intentionally for the full operation to prevent concurrent cleanup from deleting in-use temp files"
    )]
    #[expect(
        clippy::needless_pass_by_value,
        reason = "uniffi exports take sequences by value"
    )]
    pub fn export_vault_for_issuer_schemas(
        &self,
        issuer_schema_ids: Vec<u64>,
    ) -> StorageResult<Vec<u8>> {
        let inner = self.lock_inner()?;
        let _guard = inner.guard()?;
        inner.cleanup_stale_backup_files();
        let path = inner.temp_backup_path();
        let _cleanup = CleanupFile(path.to_string_lossy().to_string());
        inner
            .state()?
            .vault
            .export_plaintext_for_issuer_schemas(&path, &issuer_schema_ids)?;

        std::fs::read(&path).map_err(|e| {
            StorageError::VaultDb(format!("failed to read exported vault: {e}"))
        })
    }

    /// Imports credentials from an in-memory plaintext vault backup.
    ///
    /// The store must already be initialized via [`init`](Self::init).
    /// Intended for restore on a fresh install where the vault is empty.
    ///
    /// # Errors
    ///
    /// Returns an error if the store is not initialized or the import fails.
    pub fn import_vault_from_backup(&self, backup_bytes: &[u8]) -> StorageResult<()> {
        let inner = self.lock_inner()?;
        let _guard = inner.guard()?;
        inner.cleanup_stale_backup_files();
        let path = inner.write_temp_backup_file(backup_bytes)?;
        let _cleanup = CleanupFile(path.clone());

        inner.import_vault_from_file(&path)
    }

    /// Registers a listener that is called after every successful vault
    /// mutation (store, delete, purge).
    ///
    /// Only one listener can be active at a time — calling this replaces any
    /// previously registered listener. The previous delivery thread shuts down
    /// automatically when the old sender is dropped.
    ///
    /// Delivery happens on a dedicated background thread to avoid re-entering
    /// the `UniFFI` call stack (see `logger.rs` for rationale).
    ///
    /// **Warning:** the listener **must not** call back into this
    /// `CredentialStore` — doing so will deadlock.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn set_vault_changed_listener(&self, listener: Arc<dyn VaultChangedListener>) {
        let (tx, rx) = mpsc::sync_channel(1);

        match std::thread::Builder::new()
            .name("walletkit-vault-notify".into())
            .spawn(move || {
                for () in rx {
                    listener.on_vault_changed();
                }
            }) {
            Ok(_) => {
                if let Ok(mut guard) = self.vault_changed_tx.lock() {
                    *guard = Some(tx);
                }
            }
            Err(e) => {
                tracing::error!("failed to spawn vault notification thread: {e}");
            }
        }
    }

    /// Registers a listener that is called after activity history changes.
    /// Listeners must not call back into the store or a deadlock will occur.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn set_activity_changed_listener(
        &self,
        listener: Arc<dyn ActivityChangedListener>,
    ) {
        let (tx, rx) = mpsc::sync_channel(1);

        let spawn_result = std::thread::Builder::new()
            .name("walletkit-activity-notify".into())
            .spawn(move || {
                for () in rx {
                    listener.on_activity_changed();
                }
            });

        match spawn_result {
            Ok(_) => {
                if let Ok(mut guard) = self.activity_changed_tx.lock() {
                    *guard = Some(tx);
                }
            }
            Err(e) => {
                tracing::error!("failed to spawn activity notification thread: {e}");
            }
        }
    }
}

/// Implementation not exposed to foreign bindings
impl CredentialStore {
    /// Stores a `session_id_r_seed` into the cache.
    ///
    /// # Errors
    ///
    /// Returns an error if the store is not initialized or the insert fails.
    pub fn store_session_seed(
        &self,
        rp_id: u64,
        oprf_seed: CoreFieldElement,
        session_id_r_seed: CoreFieldElement,
        now: u64,
    ) -> StorageResult<()> {
        self.lock_inner()?
            .store_session_seed(rp_id, oprf_seed, session_id_r_seed, now)
    }

    /// Retrieves the `session_id_r_seed` for a given RP and `oprf_seed`, if not expired.
    ///
    /// # Errors
    ///
    /// Returns an error if the store is not initialized or the query fails.
    pub fn get_session_seed(
        &self,
        rp_id: u64,
        oprf_seed: CoreFieldElement,
        now: u64,
    ) -> StorageResult<Option<CoreFieldElement>> {
        self.lock_inner()?.get_session_seed(rp_id, oprf_seed, now)
    }

    /// Caches the billing witness of `context` under the RP's OPRF key until the end of the
    /// current billing period (WIP-107 §4.6).
    ///
    /// # Errors
    ///
    /// Returns an error if the store is uninitialized or belongs to another account, the
    /// period or witness does not match the context, the period does not cover `now`, or
    /// the insert fails.
    pub fn store_billing_witness(
        &self,
        leaf_index: u64,
        context: &BillingContext,
        oprf_key_id: OprfKeyId,
        witness: &BillingWitness,
        period: BillingPeriod,
        now: u64,
    ) -> StorageResult<()> {
        self.lock_billing_account(leaf_index)?
            .store_billing_witness(context, oprf_key_id, witness, period, now)
    }

    /// Reuse only a witness for this account and an interval covering the device clock.
    pub(crate) fn current_billing_witness(
        &self,
        leaf_index: u64,
        chain_id: u64,
        billing_contract: Address,
        rp_id: world_id_core::primitives::rp::RpId,
        oprf_key_id: OprfKeyId,
        now: u64,
    ) -> StorageResult<Option<(BillingContext, BillingPeriod, BillingWitness)>> {
        let mut context = BillingContext {
            chain_id: U256::from(chain_id),
            billing_contract,
            rp_id,
            period_start: 0,
        };
        let key = BillingWitnessKey::new(&context, oprf_key_id);
        let cached = self
            .lock_billing_account(leaf_index)?
            .state()?
            .cache
            .current_billing_witness(&key, now)?;
        let Some((period, bytes)) = cached else {
            return Ok(None);
        };
        context.period_start = period.start;
        let witness = decode_billing_witness(&bytes)?;
        Ok((witness.billing_action == context.billing_action())
            .then_some((context, period, witness)))
    }

    /// Retrieves the billing witness cached for `context` under the RP's OPRF key, while
    /// its billing period covers `now`.
    ///
    /// # Errors
    ///
    /// Returns an error if the store is not initialized, the query fails or the cached entry is
    /// malformed.
    pub fn get_billing_witness(
        &self,
        context: &BillingContext,
        oprf_key_id: OprfKeyId,
        now: u64,
    ) -> StorageResult<Option<BillingWitness>> {
        self.lock_inner()?
            .get_billing_witness(context, oprf_key_id, now)
    }

    /// Drops the billing witness cached for `context` under the RP's OPRF key, e.g. once a
    /// Verifier reports its registration missing (WIP-107 §4.6).
    ///
    /// # Errors
    ///
    /// Returns an error if the store is not initialized or the delete fails.
    pub fn remove_billing_witness(
        &self,
        context: &BillingContext,
        oprf_key_id: OprfKeyId,
    ) -> StorageResult<()> {
        self.lock_inner()?
            .remove_billing_witness(context, oprf_key_id)
    }

    #[cfg(any(test, not(target_arch = "wasm32")))]
    pub(crate) fn remove_billing_witness_for_account(
        &self,
        leaf_index: u64,
        context: &BillingContext,
        oprf_key_id: OprfKeyId,
    ) -> StorageResult<()> {
        self.lock_billing_account(leaf_index)?
            .remove_billing_witness(context, oprf_key_id)
    }

    // The store can be reopened for another account during a network wait.
    // Keep this guard until the cache operation completes.
    fn lock_billing_account(
        &self,
        leaf_index: u64,
    ) -> StorageResult<std::sync::MutexGuard<'_, CredentialStoreInner>> {
        let inner = self.lock_inner()?;
        if inner.state()?.leaf_index != leaf_index {
            return Err(StorageError::InvalidInput(
                "billing account mismatch".into(),
            ));
        }
        Ok(inner)
    }

    /// Caches `snapshot`, the billed RPs of the Billing Contract `billing_contract` on chain
    /// `chain_id`, until `expires_at`, exclusive, replacing the previous snapshot. Nothing is stored
    /// once `expires_at` has passed.
    ///
    /// # Errors
    ///
    /// Returns an error if the store is not initialized or the insert fails.
    pub fn store_billed_rps(
        &self,
        chain_id: u64,
        billing_contract: Address,
        snapshot: &BilledRpsSnapshot,
        now: u64,
        expires_at: u64,
    ) -> StorageResult<()> {
        self.lock_inner()?.state()?.cache.billed_rps_put(
            U256::from(chain_id).to_be_bytes(),
            billing_contract.into_array(),
            &snapshot.encode(),
            now,
            expires_at,
        )
    }

    /// Retrieves the billed RP snapshot cached for the Billing Contract `billing_contract` on
    /// chain `chain_id`, if it has not expired.
    ///
    /// # Errors
    ///
    /// Returns an error if the store is not initialized, the query fails or the cached snapshot is
    /// malformed.
    pub fn get_billed_rps(
        &self,
        chain_id: u64,
        billing_contract: Address,
        now: u64,
    ) -> StorageResult<Option<BilledRpsSnapshot>> {
        self.lock_inner()?
            .state()?
            .cache
            .billed_rps_get(
                U256::from(chain_id).to_be_bytes(),
                billing_contract.into_array(),
                now,
            )?
            .map(|bytes| BilledRpsSnapshot::decode(&bytes))
            .transpose()
    }

    /// Fetches a cached Merkle proof if it remains valid beyond `valid_before`.
    ///
    /// # Errors
    ///
    /// Returns an error if the cache lookup fails.
    pub fn merkle_cache_get(
        &self,
        valid_until: u64,
    ) -> StorageResult<Option<AccountInclusionProof<TREE_DEPTH>>> {
        self.lock_inner()?.merkle_cache_get(valid_until)
    }

    /// Inserts a cached Merkle proof with a TTL.
    ///
    /// # Errors
    ///
    /// Returns an error if the cache insert fails.
    pub fn merkle_cache_put(
        &self,
        account_inclusion_proof: &AccountInclusionProof<TREE_DEPTH>,
        now: u64,
        ttl_seconds: u64,
    ) -> StorageResult<()> {
        self.lock_inner()?
            .merkle_cache_put(account_inclusion_proof, now, ttl_seconds)
    }

    /// Best-effort notification to the registered vault-changed listener.
    /// No-op on wasm32 where the listener cannot be registered.
    ///
    /// Only call this when vault contents change in a way that warrants a new
    /// backup (i.e. credential added or removed). Do **not** call it for
    /// destructive operations like vault deletion or purge.
    fn notify_vault_changed(&self) {
        #[cfg(not(target_arch = "wasm32"))]
        if let Ok(guard) = self.vault_changed_tx.lock() {
            if let Some(tx) = guard.as_ref() {
                match tx.try_send(()) {
                    Ok(()) | Err(mpsc::TrySendError::Full(())) => {}
                    Err(mpsc::TrySendError::Disconnected(())) => {
                        tracing::warn!("vault-changed listener disconnected");
                    }
                }
            }
        }
    }

    /// Notify to the registered activity-changed listener there has been changes.
    fn notify_activity_changed(&self) {
        #[cfg(not(target_arch = "wasm32"))]
        match self.activity_changed_tx.lock() {
            Ok(guard) => {
                if let Some(tx) = guard.as_ref() {
                    match tx.try_send(()) {
                        Ok(()) | Err(mpsc::TrySendError::Full(())) => {}
                        Err(mpsc::TrySendError::Disconnected(())) => {
                            tracing::warn!("activity-changed listener disconnected");
                        }
                    }
                }
            }
            Err(_) => {
                tracing::warn!(
                    "activity-changed-tx mutex poisoned; dropping notification"
                );
            }
        }
    }

    fn lock_inner(
        &self,
    ) -> StorageResult<std::sync::MutexGuard<'_, CredentialStoreInner>> {
        self.inner
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))
    }

    /// Retrieves a full credential including raw bytes by issuer schema ID.
    ///
    /// Returns the most recent non-expired credential matching the issuer schema ID.
    ///
    /// # Errors
    ///
    /// Returns an error if the credential query fails.
    pub fn get_credential(
        &self,
        issuer_schema_id: u64,
        now: u64,
    ) -> StorageResult<Option<(Credential, FieldElement)>> {
        self.lock_inner()?.get_credential(issuer_schema_id, now)
    }

    /// Checks whether a replay guard entry exists for the given nullifier.
    ///
    /// # Returns
    /// - bool: true if a replay guard entry exists (hence signalling a nullifier replay), false otherwise.
    ///
    /// # Errors
    ///
    /// Returns an error if the query to the cache unexpectedly fails.
    pub fn is_nullifier_replay(
        &self,
        nullifier: CoreFieldElement,
        now: u64,
    ) -> StorageResult<bool> {
        self.lock_inner()?.is_nullifier_replay(nullifier, now)
    }

    /// After a proof has been successfully generated, creates a replay guard entry
    /// locally to avoid future replays of the same nullifier.
    ///
    /// # Errors
    ///
    /// Returns an error if the query to the cache unexpectedly fails.
    pub fn replay_guard_set(
        &self,
        nullifier: CoreFieldElement,
        now: u64,
    ) -> StorageResult<()> {
        self.lock_inner()?.replay_guard_set(nullifier, now)
    }
}

impl CredentialStoreInner {
    /// Returns the number of unreadable activity entries pruned when the store
    /// is opened.
    fn init(&mut self, leaf_index: u64, now: u64) -> StorageResult<u64> {
        if let Some(state) = &mut self.state {
            state.vault.init_leaf_index(leaf_index, now)?;
            state.leaf_index = leaf_index;
            return Ok(0);
        }

        let keys = match &self.key_source {
            KeySource::Envelope {
                keystore,
                blob_store,
            } => Arc::new(StorageKeys::init(
                keystore.as_ref(),
                blob_store.as_ref(),
                &self.lock,
                now,
            )?),
            KeySource::Supplied(Some(keys)) => Arc::clone(keys),
            KeySource::Supplied(None) => return Err(StorageError::InvalidInput(
                "credential storage was destroyed; open a new store to use it again"
                    .to_string(),
            )),
        };
        let k_intermediate = keys.intermediate_key();
        let vault = CredentialVault::new(&self.paths.vault_db_path(), k_intermediate)?;
        let cache = CacheDb::new(&self.paths.cache_db_path(), k_intermediate)?;
        let state = StorageState {
            keys,
            vault,
            cache,
            leaf_index,
        };
        state.vault.init_leaf_index(leaf_index, now)?;
        let pruned = prune_corrupted_activities_on_open(&state.cache);
        self.state = Some(state);
        Ok(pruned)
    }

    fn list_credentials(
        &self,
        issuer_schema_id: Option<u64>,
        now: u64,
    ) -> StorageResult<Vec<CredentialRecord>> {
        let state = self.state()?;
        state.vault.list_credentials(issuer_schema_id, now)
    }

    fn delete_credential(&mut self, credential_id: u64) -> StorageResult<()> {
        let state = self.state_mut()?;
        state.vault.delete_credential(credential_id)
    }

    fn get_credential(
        &self,
        issuer_schema_id: u64,
        now: u64,
    ) -> StorageResult<Option<(Credential, FieldElement)>> {
        let state = self.state()?;
        if let Some((credential_bytes, blinding_factor_bytes)) = state
            .vault
            .fetch_credential_and_blinding_factor(issuer_schema_id, now)?
        {
            let credential = Credential::from_bytes(credential_bytes).map_err(|e| {
                StorageError::Serialization(format!(
                    "Critical. Failed to deserialize credential: {e}"
                ))
            })?;

            let blinding_factor = CoreFieldElement::from_be_bytes(
                &blinding_factor_bytes.try_into().map_err(|_| {
                    StorageError::Serialization(
                        "Critical. Blinding factor has invalid length".to_string(),
                    )
                })?,
            )
            .map_err(|e| {
                StorageError::Serialization(format!(
                    "Critical. Failed to deserialize blinding factor: {e}"
                ))
            })?;
            return Ok(Some((credential, blinding_factor.into())));
        }
        Ok(None)
    }

    fn store_credential(
        &mut self,
        credential: &Credential,
        blinding_factor: &FieldElement,
        expires_at: u64,
        associated_data: Option<Vec<u8>>,
        now: u64,
    ) -> StorageResult<u64> {
        let issuer_schema_id = credential.issuer_schema_id();
        let genesis_issued_at = credential.genesis_issued_at();
        let credential_blob = credential
            .to_bytes()
            .map_err(|e| StorageError::Serialization(e.to_string()))?;
        let subject_blinding_factor = blinding_factor.to_bytes();

        let state = self.state_mut()?;
        state.vault.store_credential(
            issuer_schema_id,
            subject_blinding_factor,
            genesis_issued_at,
            expires_at,
            credential_blob,
            associated_data,
            now,
        )
    }

    fn record_activity(
        &mut self,
        entry: &ActivityEntry,
        now: u64,
    ) -> StorageResult<u64> {
        let state = self.state_mut()?;
        state.cache.record_activity(entry, now)
    }

    fn list_activities(
        &self,
        query: &ActivityQuery,
        limit: u32,
        offset: u32,
    ) -> StorageResult<Vec<ActivityEntry>> {
        let state = self.state()?;
        state.cache.list_activities(query, limit, offset)
    }

    fn activity_metadata(&self) -> StorageResult<ActivityMetadata> {
        let state = self.state()?;
        state.cache.activity_metadata()
    }

    fn delete_activities(&mut self, entry_ids: &[u64]) -> StorageResult<u64> {
        let state = self.state_mut()?;
        state.cache.delete_activities(entry_ids)
    }

    fn clear_activities(&mut self) -> StorageResult<u64> {
        let state = self.state_mut()?;
        state.cache.clear_activities()
    }

    fn prune_corrupted_activities(&mut self) -> StorageResult<u64> {
        let state = self.state_mut()?;
        state.cache.prune_corrupted_activities()
    }

    fn store_session_seed(
        &mut self,
        rp_id: u64,
        oprf_seed: CoreFieldElement,
        session_id_r_seed: CoreFieldElement,
        now: u64,
    ) -> StorageResult<()> {
        let state = self.state_mut()?;
        state.cache.session_seed_put(
            rp_id,
            oprf_seed.to_be_bytes(),
            session_id_r_seed.to_be_bytes(),
            now,
            SESSION_SEED_TTL_SECONDS,
        )
    }

    fn get_session_seed(
        &self,
        rp_id: u64,
        oprf_seed: CoreFieldElement,
        now: u64,
    ) -> StorageResult<Option<CoreFieldElement>> {
        let state = self.state()?;
        let Some(bytes) =
            state
                .cache
                .session_seed_get(rp_id, oprf_seed.to_be_bytes(), now)?
        else {
            return Ok(None);
        };
        let seed = CoreFieldElement::from_be_bytes(&bytes).map_err(|e| {
            StorageError::Serialization(format!(
                "failed to deserialize session_id_r_seed: {e}"
            ))
        })?;
        Ok(Some(seed))
    }

    fn store_billing_witness(
        &mut self,
        context: &BillingContext,
        oprf_key_id: OprfKeyId,
        witness: &BillingWitness,
        period: BillingPeriod,
        now: u64,
    ) -> StorageResult<()> {
        if context.period_start != period.start || !period.contains(now) {
            return Err(StorageError::InvalidInput(
                "billing context outside the current period".into(),
            ));
        }
        if witness.billing_action != context.billing_action() {
            return Err(StorageError::InvalidInput(
                "billing witness does not match its context".into(),
            ));
        }
        self.state_mut()?.cache.billing_witness_put(
            &BillingWitnessKey::new(context, oprf_key_id),
            &encode_billing_witness(witness),
            now,
            period.end,
        )
    }

    fn get_billing_witness(
        &self,
        context: &BillingContext,
        oprf_key_id: OprfKeyId,
        now: u64,
    ) -> StorageResult<Option<BillingWitness>> {
        let state = self.state()?;
        if now < context.period_start {
            return Ok(None);
        }
        let cached = state
            .cache
            .billing_witness_get(&BillingWitnessKey::new(context, oprf_key_id), now)?
            .map(|bytes| decode_billing_witness(&bytes))
            .transpose()?;
        Ok(cached.filter(|witness| witness.billing_action == context.billing_action()))
    }

    fn remove_billing_witness(
        &mut self,
        context: &BillingContext,
        oprf_key_id: OprfKeyId,
    ) -> StorageResult<()> {
        self.state_mut()?
            .cache
            .billing_witness_remove(&BillingWitnessKey::new(context, oprf_key_id))
    }

    fn merkle_cache_get(
        &self,
        valid_until: u64,
    ) -> StorageResult<Option<AccountInclusionProof<TREE_DEPTH>>> {
        let state = self.state()?;
        let bytes = state.cache.merkle_cache_get(valid_until)?;

        if let Some(bytes) = bytes {
            let result =
                serde_json::from_slice::<AccountInclusionProof<TREE_DEPTH>>(&bytes)
                    .ok();
            return Ok(result);
        }
        Ok(None)
    }

    fn merkle_cache_put(
        &mut self,
        account_inclusion_proof: &AccountInclusionProof<TREE_DEPTH>,
        now: u64,
        ttl_seconds: u64,
    ) -> StorageResult<()> {
        let state = self.state_mut()?;
        // Use JSON for storage instead of CBOR because the `#[serde(flatten)]` property
        // causes the deserialization of `FieldElement`s to appear as human-readable
        let bytes = serde_json::to_vec(account_inclusion_proof).map_err(|_| {
            StorageError::Serialization(
                "unexpected. unable to serialize `account_inclusion_proof`".to_string(),
            )
        })?;

        state.cache.merkle_cache_put(&bytes, now, ttl_seconds)
    }

    /// Checks whether a replay guard entry exists for the given nullifier.
    ///
    /// # Returns
    /// - bool: true if a replay guard entry exists (hence signalling a nullifier replay), false otherwise.
    ///
    /// # Errors
    ///
    /// Returns an error if the query to the cache unexpectedly fails.
    fn is_nullifier_replay(
        &self,
        nullifier: CoreFieldElement,
        now: u64,
    ) -> StorageResult<bool> {
        let nullifier = nullifier.to_be_bytes();
        let state = self.state()?;
        state.cache.is_nullifier_replay(nullifier, now)
    }

    /// After a proof has been successfully generated, creates a replay guard entry
    /// locally to avoid future replays of the same nullifier.
    ///
    /// # Errors
    ///
    /// Returns an error if the query to the cache unexpectedly fails.
    fn replay_guard_set(
        &mut self,
        nullifier: CoreFieldElement,
        now: u64,
    ) -> StorageResult<()> {
        let nullifier = nullifier.to_be_bytes();
        let state = self.state_mut()?;
        state.cache.replay_guard_set(nullifier, now)
    }

    /// Exports the vault to a temporary plaintext file in the worldid directory.
    /// Returns the path to the file. The caller is responsible for cleanup.
    ///
    /// Caller holds the cross-process lock for the duration of the export so a
    /// concurrent writer can't interleave between the stale-file cleanup
    /// and the ATTACH-based plaintext copy.
    #[cfg(not(target_arch = "wasm32"))]
    fn export_vault_for_backup_to_file(&self) -> StorageResult<String> {
        let state = self.state()?;
        let dest = self.temp_backup_path();
        state.vault.export_plaintext(&dest)?;
        Ok(dest.to_string_lossy().to_string())
    }

    /// Writes raw bytes to a temporary file in the worldid directory.
    /// Returns the path. The caller is responsible for cleanup.
    #[cfg(not(target_arch = "wasm32"))]
    fn write_temp_backup_file(&self, bytes: &[u8]) -> StorageResult<String> {
        let dest = self.temp_backup_path();
        if let Err(e) = std::fs::write(&dest, bytes) {
            // Best-effort cleanup of any partial write to avoid leaking
            // plaintext data on disk (e.g. after ENOSPC).
            let _ = std::fs::remove_file(&dest);
            return Err(StorageError::VaultDb(format!(
                "failed to write temp backup file: {e}"
            )));
        }
        Ok(dest.to_string_lossy().to_string())
    }

    /// Imports from a plaintext vault file on disk.
    ///
    /// Caller holds the cross-process lock for the duration of the import so a
    /// concurrent writer can't interleave with the ATTACH-based copy.
    #[cfg(not(target_arch = "wasm32"))]
    fn import_vault_from_file(&self, backup_path: &str) -> StorageResult<()> {
        let state = self.state()?;
        let source = std::path::Path::new(backup_path);
        state.vault.import_plaintext(source)
    }

    /// Removes any stale plaintext backup temp files left behind by a
    /// previous crash or hard kill. Best-effort — errors are logged.
    #[cfg(not(target_arch = "wasm32"))]
    fn cleanup_stale_backup_files(&self) {
        let dir = self.paths.worldid_dir();
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                if name.starts_with(VAULT_BACKUP_TEMP_PREFIX) {
                    if let Err(e) = std::fs::remove_file(entry.path()) {
                        tracing::error!(
                            "Failed to clean up stale backup file {}: {e}",
                            entry.path().display()
                        );
                    }
                }
            }
        }
    }

    /// Returns a unique temp file path in the worldid directory for backup operations.
    #[cfg(not(target_arch = "wasm32"))]
    fn temp_backup_path(&self) -> std::path::PathBuf {
        let filename = format!(
            "{}{}.sqlite",
            VAULT_BACKUP_TEMP_PREFIX,
            uuid::Uuid::new_v4()
        );
        self.paths.worldid_dir().join(filename)
    }

    /// Deletes all stored credentials from the vault.
    ///
    /// # Errors
    ///
    /// Returns an error if the delete operation fails.
    fn danger_delete_all_credentials(&mut self) -> StorageResult<u64> {
        let state = self.state_mut()?;
        state.vault.danger_delete_all_credentials()
    }

    /// Permanently destroys all storage data: encryption keys, vault, and cache.
    fn destroy_storage(&mut self) -> StorageResult<()> {
        let _guard = self.guard()?;
        self.state = None;
        match &mut self.key_source {
            KeySource::Envelope { blob_store, .. } => {
                // Delete the encryption key envelope. Without this key the database
                // files are unreadable even if file deletion below fails.
                blob_store.delete(ACCOUNT_KEYS_FILENAME.to_string())?;

                // Best-effort removal: deleting the key above cryptographically
                // destroys the databases even if their encrypted files remain.
                super::delete_database_files(&self.paths.vault_db_path());
                super::delete_database_files(&self.paths.cache_db_path());
            }
            KeySource::Supplied(keys) => {
                // There is no envelope to delete, and the host still holds the key, so
                // the files stay readable unless they are actually removed: deletion
                // must succeed. Drop this store's key reference first either way.
                keys.take();
                let vault =
                    super::try_delete_database_files(&self.paths.vault_db_path());
                let cache =
                    super::try_delete_database_files(&self.paths.cache_db_path());
                vault.map_err(StorageError::VaultDb)?;
                cache.map_err(StorageError::CacheDb)?;
            }
        }

        Ok(())
    }
}

/// Activity history must not block the store from opening, so a failed prune is
/// logged and reported as nothing pruned.
fn prune_corrupted_activities_on_open(cache: &CacheDb) -> u64 {
    match cache.prune_corrupted_activities() {
        Ok(0) => 0,
        Ok(pruned) => {
            tracing::warn!("pruned {pruned} unreadable activity entries on open");
            pruned
        }
        Err(err) => {
            tracing::warn!(
                "failed to prune unreadable activity entries on open: {err}"
            );
            0
        }
    }
}

impl CredentialStore {
    /// Creates a storage handle that opens its databases with an already resolved key.
    ///
    /// Used by the browser, which has no device keystore: the host derives the key
    /// (for example from a passkey PRF) and must supply the same key to reopen the
    /// store. No key envelope is written, so [`Self::destroy_storage`] fails unless
    /// the database files are actually deleted, and drops this store's key reference.
    ///
    /// # Errors
    ///
    /// Returns an error if the storage lock cannot be opened.
    pub fn with_keys(
        paths: StoragePaths,
        keys: Arc<StorageKeys>,
    ) -> StorageResult<Self> {
        let inner = CredentialStoreInner::with_key_source(
            paths,
            KeySource::Supplied(Some(keys)),
        )?;
        Ok(Self {
            inner: Mutex::new(inner),
            #[cfg(not(target_arch = "wasm32"))]
            vault_changed_tx: Mutex::new(None),
            #[cfg(not(target_arch = "wasm32"))]
            activity_changed_tx: Mutex::new(None),
        })
    }

    /// Creates a new storage handle from a platform provider.
    ///
    /// # Errors
    ///
    /// Returns an error if the storage lock cannot be opened.
    pub fn from_provider(provider: &dyn StorageProvider) -> StorageResult<Self> {
        let inner = CredentialStoreInner::from_provider(provider)?;
        Ok(Self {
            inner: Mutex::new(inner),
            #[cfg(not(target_arch = "wasm32"))]
            vault_changed_tx: Mutex::new(None),
            #[cfg(not(target_arch = "wasm32"))]
            activity_changed_tx: Mutex::new(None),
        })
    }

    /// Creates a new storage handle from explicit components.
    ///
    /// # Errors
    ///
    /// Returns an error if the storage lock cannot be opened.
    pub fn new(
        paths: StoragePaths,
        keystore: Arc<dyn DeviceKeystore>,
        blob_store: Arc<dyn AtomicBlobStore>,
    ) -> StorageResult<Self> {
        let inner = CredentialStoreInner::new(paths, keystore, blob_store)?;
        Ok(Self {
            inner: Mutex::new(inner),
            #[cfg(not(target_arch = "wasm32"))]
            vault_changed_tx: Mutex::new(None),
            #[cfg(not(target_arch = "wasm32"))]
            activity_changed_tx: Mutex::new(None),
        })
    }

    /// Returns the storage paths used by this handle.
    ///
    /// # Errors
    ///
    /// Returns an error if the storage mutex is poisoned.
    pub fn paths(&self) -> StorageResult<StoragePaths> {
        self.lock_inner().map(|inner| inner.paths.clone())
    }
}

fn encode_billing_witness(witness: &BillingWitness) -> [u8; BILLING_WITNESS_LEN] {
    let mut bytes = [0u8; BILLING_WITNESS_LEN];
    let fields = [
        witness.billing_action,
        witness.billing_nullifier,
        witness.billing_oprf_output[0],
        witness.billing_oprf_output[1],
    ];
    for (chunk, field) in bytes.as_chunks_mut::<32>().0.iter_mut().zip(fields) {
        chunk.copy_from_slice(&field.to_be_bytes());
    }
    bytes
}

fn decode_billing_witness(
    bytes: &[u8; BILLING_WITNESS_LEN],
) -> StorageResult<BillingWitness> {
    let (chunks, _) = bytes.as_chunks::<32>();
    let field = |index: usize| {
        CoreFieldElement::from_be_bytes(&chunks[index]).map_err(|e| {
            StorageError::Serialization(format!(
                "failed to deserialize billing witness: {e}"
            ))
        })
    };
    Ok(BillingWitness {
        billing_action: field(0)?,
        billing_nullifier: field(1)?,
        billing_oprf_output: [field(2)?, field(3)?],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::tests_utils::{
        cleanup_test_storage, temp_root_path, InMemoryStorageProvider,
    };
    use crate::storage::types::{ActivityOutcome, ProtocolVersion};

    use std::sync::atomic::{AtomicU32, Ordering};

    fn supplied_keys(byte: u8) -> Arc<StorageKeys> {
        Arc::new(StorageKeys::from_bytes(vec![byte; 32]).expect("32-byte key"))
    }

    #[test]
    fn supplied_keys_reopen_storage_and_reject_a_different_key() {
        let root = temp_root_path();
        let paths = StoragePaths::new(&root);

        let store =
            CredentialStore::with_keys(paths.clone(), supplied_keys(7)).expect("store");
        store
            .init(42, 100)
            .expect("create storage with a supplied key");
        drop(store);

        let reopened =
            CredentialStore::with_keys(paths.clone(), supplied_keys(7)).expect("store");
        reopened.init(42, 100).expect("reopen with the same key");
        drop(reopened);

        let wrong = CredentialStore::with_keys(paths, supplied_keys(8)).expect("store");
        assert!(
            wrong.init(42, 100).is_err(),
            "a different key must not open the vault"
        );

        cleanup_test_storage(&root);
    }

    #[test]
    fn destroying_supplied_key_storage_deletes_files_and_drops_the_key() {
        let root = temp_root_path();
        let paths = StoragePaths::new(&root);
        let store =
            CredentialStore::with_keys(paths.clone(), supplied_keys(7)).expect("store");
        store.init(42, 100).expect("init storage");

        store.destroy_storage().expect("destroy storage");
        assert!(!paths.vault_db_path().exists(), "vault must be deleted");
        assert!(!paths.cache_db_path().exists(), "cache must be deleted");
        assert!(
            store.init(42, 100).is_err(),
            "a destroyed store must not reopen with its old key"
        );

        cleanup_test_storage(&root);
    }

    #[test]
    fn destroying_supplied_key_storage_reports_deletion_failures() {
        let root = temp_root_path();
        let paths = StoragePaths::new(&root);
        let store =
            CredentialStore::with_keys(paths.clone(), supplied_keys(7)).expect("store");
        store.init(42, 100).expect("init storage");

        // A directory where the vault file was cannot be removed as a file.
        std::fs::remove_file(paths.vault_db_path()).expect("remove vault");
        std::fs::create_dir(paths.vault_db_path()).expect("block vault path");

        assert!(
            matches!(store.destroy_storage(), Err(StorageError::VaultDb(_))),
            "a failed deletion must not report success"
        );
        assert!(
            !paths.cache_db_path().exists(),
            "the cache is still deleted"
        );
        assert!(
            store.init(42, 100).is_err(),
            "the key is dropped even on failure"
        );

        cleanup_test_storage(&root);
    }

    #[test]
    fn supplied_keys_must_be_32_bytes() {
        assert!(matches!(
            StorageKeys::from_bytes(vec![0; 31]),
            Err(StorageError::InvalidInput(_))
        ));
    }

    struct TestVaultListener(Arc<AtomicU32>);

    impl VaultChangedListener for TestVaultListener {
        fn on_vault_changed(&self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct ChannelVaultListener(mpsc::Sender<()>);

    impl VaultChangedListener for ChannelVaultListener {
        fn on_vault_changed(&self) {
            self.0
                .send(())
                .expect("listener receiver should remain alive");
        }
    }

    struct TestActivityListener(Arc<AtomicU32>);

    impl ActivityChangedListener for TestActivityListener {
        fn on_activity_changed(&self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn sample_new_activity_entry() -> ActivityEntry {
        ActivityEntry {
            id: None,
            rp_id: 1,
            app_identifier: "app_test".to_string(),
            client_id: "bridge-request-1".to_string(),
            protocol: ProtocolVersion::V3,
            timestamp: None,
            issuer_schema_ids: vec![],
            outcome: ActivityOutcome::Completed,
            failure_reason: None,
            challenge_id: None,
        }
    }

    fn wait_for_listener_count(count: &AtomicU32, expected: u32) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);

        loop {
            let actual = count.load(Ordering::SeqCst);
            if actual >= expected {
                return;
            }

            if std::time::Instant::now() >= deadline {
                break;
            }

            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        panic!(
            "deadline {deadline:?} exceeded while waiting for listener count to reach {expected}",
        );
    }

    #[test]
    fn test_replay_guard_field_element_serialization() {
        let root = temp_root_path();
        let provider = InMemoryStorageProvider::new(&root);
        let paths = provider.paths().as_ref().clone();
        let keystore = provider.keystore();
        let blob_store = provider.blob_store();

        let mut inner = CredentialStoreInner::new(paths, keystore, blob_store)
            .expect("create inner");
        inner.init(42, 1000).expect("init storage");

        // Create a FieldElement from a known value
        let nullifier = CoreFieldElement::from(123_456_789u64);

        // Set a replay guard
        inner
            .replay_guard_set(nullifier, 1000)
            .expect("set replay guard");

        // The same FieldElement should be properly serialized and found after the grace period
        let exists_after_grace = inner
            .is_nullifier_replay(nullifier, 1601)
            .expect("check replay guard");
        assert!(
            exists_after_grace,
            "Replay guard should exist after grace period (10 minutes)"
        );

        cleanup_test_storage(&root);
    }

    fn billing_context(period_start: u64) -> BillingContext {
        use alloy_core::primitives::{Address, U256};
        use world_id_core::primitives::rp::RpId;

        BillingContext {
            chain_id: U256::from(480),
            billing_contract: Address::repeat_byte(0x02),
            rp_id: RpId::new(42),
            period_start,
        }
    }

    fn billing_witness() -> BillingWitness {
        BillingWitness {
            billing_action: CoreFieldElement::from(1u64),
            billing_nullifier: CoreFieldElement::from(2u64),
            billing_oprf_output: [
                CoreFieldElement::from(3u64),
                CoreFieldElement::from(4u64),
            ],
        }
    }

    #[test]
    fn billing_witness_encoding_is_frozen() {
        let bytes = encode_billing_witness(&billing_witness());

        let mut expected = [0u8; BILLING_WITNESS_LEN];
        for (index, value) in [1u8, 2, 3, 4].into_iter().enumerate() {
            expected[index * 32 + 31] = value;
        }
        assert_eq!(bytes, expected);
        assert_eq!(
            decode_billing_witness(&bytes).expect("decode"),
            billing_witness()
        );
    }

    #[test]
    fn late_billing_results_cannot_change_the_new_account_cache() {
        use alloy_core::primitives::U160;

        let root = temp_root_path();
        let provider = InMemoryStorageProvider::new(&root);
        let store = CredentialStore::from_provider(&provider).unwrap();
        let context = billing_context(100);
        let period = BillingPeriod {
            start: 100,
            end: 200,
        };
        let key = OprfKeyId::new(U160::from(7));
        let old = BillingWitness {
            billing_action: context.billing_action(),
            ..billing_witness()
        };
        let new = BillingWitness {
            billing_nullifier: CoreFieldElement::from(5u64),
            ..old
        };

        store.init(42, 100).unwrap();
        store.destroy_storage().unwrap();
        store.init(43, 101).unwrap();
        assert!(store
            .store_billing_witness(43, &context, key, &billing_witness(), period, 101)
            .is_err());
        store
            .store_billing_witness(43, &context, key, &new, period, 101)
            .unwrap();
        assert!(store
            .store_billing_witness(42, &context, key, &old, period, 100)
            .is_err());
        assert!(store
            .remove_billing_witness_for_account(42, &context, key)
            .is_err());
        assert_eq!(
            store.get_billing_witness(&context, key, 102).unwrap(),
            Some(new)
        );
        store
            .remove_billing_witness_for_account(43, &context, key)
            .unwrap();
        assert_eq!(store.get_billing_witness(&context, key, 102).unwrap(), None);
        drop(store);
        cleanup_test_storage(&root);
    }

    #[test]
    fn billing_witnesses_last_until_the_period_ends() {
        use alloy_core::primitives::U160;

        let root = temp_root_path();
        let provider = InMemoryStorageProvider::new(&root);
        let mut inner = CredentialStoreInner::new(
            provider.paths().as_ref().clone(),
            provider.keystore(),
            provider.blob_store(),
        )
        .expect("create inner");
        let now = 1_783_446_000;
        inner.init(42, now).expect("init storage");
        let (period_start, period_end) = (now - 17, now + 3);
        let context = billing_context(period_start);
        let witness = BillingWitness {
            billing_action: context.billing_action(),
            ..billing_witness()
        };
        let oprf_key_id = OprfKeyId::new(U160::from(7));

        inner
            .store_billing_witness(
                &context,
                oprf_key_id,
                &witness,
                BillingPeriod {
                    start: period_start,
                    end: period_end,
                },
                now,
            )
            .expect("store");

        assert_eq!(
            inner
                .get_billing_witness(&context, oprf_key_id, period_start - 1)
                .unwrap(),
            None
        );
        assert_eq!(
            inner
                .get_billing_witness(&context, oprf_key_id, period_end - 1)
                .expect("get"),
            Some(witness)
        );
        assert_eq!(
            inner
                .get_billing_witness(&context, OprfKeyId::new(U160::from(8)), now)
                .expect("get under another key"),
            None
        );
        assert_eq!(
            inner
                .get_billing_witness(&context, oprf_key_id, period_end)
                .expect("get after the period"),
            None
        );

        inner
            .remove_billing_witness(&context, oprf_key_id)
            .expect("remove");
        assert_eq!(
            inner
                .get_billing_witness(&context, oprf_key_id, now)
                .expect("get after removal"),
            None
        );

        cleanup_test_storage(&root);
    }

    #[test]
    fn billing_witnesses_need_the_current_period_start() {
        use alloy_core::primitives::U160;

        let root = temp_root_path();
        let provider = InMemoryStorageProvider::new(&root);
        let mut inner = CredentialStoreInner::new(
            provider.paths().as_ref().clone(),
            provider.keystore(),
            provider.blob_store(),
        )
        .expect("create inner");
        let now = 1_783_446_000;
        inner.init(42, now).expect("init storage");
        let period_start = now - 17;
        let oprf_key_id = OprfKeyId::new(U160::from(7));

        for period_start in [period_start + 1, 0] {
            assert!(matches!(
                inner.store_billing_witness(
                    &billing_context(period_start),
                    oprf_key_id,
                    &BillingWitness {
                        billing_action: billing_context(period_start).billing_action(),
                        ..billing_witness()
                    },
                    BillingPeriod {
                        start: now - 17,
                        end: now + 3
                    },
                    now,
                ),
                Err(StorageError::InvalidInput(_))
            ));
        }

        cleanup_test_storage(&root);
    }

    #[test]
    fn test_replay_guard_grace_period() {
        let root = temp_root_path();
        let provider = InMemoryStorageProvider::new(&root);
        let paths = provider.paths().as_ref().clone();
        let keystore = provider.keystore();
        let blob_store = provider.blob_store();

        let mut inner = CredentialStoreInner::new(paths, keystore, blob_store)
            .expect("create inner");
        inner.init(42, 1000).expect("init storage");

        let nullifier = CoreFieldElement::from(999u64);
        let set_time = 1000u64;

        // Set a replay guard at time 1000
        inner
            .replay_guard_set(nullifier, set_time)
            .expect("set replay guard");

        // Within grace period (< 10 minutes): should return false
        // Grace period is 600 seconds (10 minutes)
        let check_time_1min = set_time + 60; // 1 minute later
        let exists_1min = inner
            .is_nullifier_replay(nullifier, check_time_1min)
            .expect("check at 1 minute");
        assert!(
            !exists_1min,
            "Replay guard should NOT be enforced during grace period (1 minute)"
        );

        let check_time_ten_min = set_time + 601; // 10 minutes later
        let exists_ten_min = inner
            .is_nullifier_replay(nullifier, check_time_ten_min)
            .expect("check at 9 minutes");
        assert!(
            exists_ten_min,
            "Replay guard should be enforced during grace period (10 minutes)"
        );

        cleanup_test_storage(&root);
    }

    #[test]
    fn test_replay_guard_expiration() {
        let root = temp_root_path();
        let provider = InMemoryStorageProvider::new(&root);
        let paths = provider.paths().as_ref().clone();
        let keystore = provider.keystore();
        let blob_store = provider.blob_store();

        let mut inner = CredentialStoreInner::new(paths, keystore, blob_store)
            .expect("create inner");
        inner.init(42, 1000).expect("init storage");

        let nullifier = CoreFieldElement::from(555u64);
        let set_time = 3000u64;

        // Set a replay guard at time 3000
        inner
            .replay_guard_set(nullifier, set_time)
            .expect("set replay guard");

        // After expiration (> 1 year): should return false
        let one_year_seconds = 365 * 24 * 60 * 60; // 31,536,000 seconds

        // Just before expiration: should still exist
        let check_time_before_exp = set_time + one_year_seconds - 1;
        let exists_before_exp = inner
            .is_nullifier_replay(nullifier, check_time_before_exp)
            .expect("check before expiration");
        assert!(
            exists_before_exp,
            "Replay guard SHOULD exist just before expiration"
        );

        // After expiration: should not exist
        let check_time_at_exp = set_time + one_year_seconds + 1;
        let exists_at_exp = inner
            .is_nullifier_replay(nullifier, check_time_at_exp)
            .expect("check at expiration");
        assert!(
            !exists_at_exp,
            "Replay guard should NOT exist at expiration (1 year)"
        );

        cleanup_test_storage(&root);
    }

    #[test]
    fn test_replay_guard_idempotency() {
        let root = temp_root_path();
        let provider = InMemoryStorageProvider::new(&root);
        let paths = provider.paths().as_ref().clone();
        let keystore = provider.keystore();
        let blob_store = provider.blob_store();

        let mut inner = CredentialStoreInner::new(paths, keystore, blob_store).unwrap();
        inner.init(42, 1000).expect("init storage");

        let nullifier = CoreFieldElement::from(12345u64);
        let first_set_time = 1000u64;

        // Set a replay guard at time 1000
        inner.replay_guard_set(nullifier, first_set_time).unwrap();

        // Try to set the same nullifier again at time 1060 (5 minutes later)
        let second_set_time = first_set_time + 300;
        inner
            .replay_guard_set(nullifier, second_set_time)
            .expect("second set should be idempotent");

        // Check at time 1601 (10+ minutes from first set)
        // This is past the grace period from the FIRST insertion
        let check_time_after_grace = first_set_time + 601;
        let exists_after_grace = inner
            .is_nullifier_replay(nullifier, check_time_after_grace)
            .expect("check after grace");
        assert!(
            exists_after_grace,
            "Replay guard SHOULD be enforced - past grace period from FIRST insertion"
        );

        cleanup_test_storage(&root);
    }

    #[test]
    fn fetch_credential_returns_stored_credential_with_claims() {
        use ruint::aliases::U256;
        use world_id_core::Credential as CoreCredential;

        let root = temp_root_path();
        let provider = InMemoryStorageProvider::new(&root);
        let store = CredentialStore::from_provider(&provider).expect("create store");
        store.init(42, 1000).expect("init storage");

        let blinding_factor = FieldElement::from(7u64);
        let cred: Credential = CoreCredential::new()
            .issuer_schema_id(100u64)
            .genesis_issued_at(1000)
            .claim_hash(0, U256::from(11u64))
            .expect("claim 0 in bounds")
            .into();
        store
            .store_credential(&cred, &blinding_factor, 9999, None, 1000)
            .expect("store credential");

        let fetched = store
            .fetch_credential(100, 1000)
            .expect("fetch should succeed")
            .expect("credential should exist");
        assert_eq!(fetched.issuer_schema_id(), 100);
        assert_eq!(
            fetched.claims_hex()[0],
            "0x000000000000000000000000000000000000000000000000000000000000000b"
        );

        assert!(
            store
                .fetch_credential(200, 1000)
                .expect("fetch should succeed")
                .is_none(),
            "unknown schema id should fetch no credential"
        );
    }

    #[test]
    fn test_get_credential() {
        use world_id_core::Credential as CoreCredential;

        let root = temp_root_path();
        let provider = InMemoryStorageProvider::new(&root);
        let paths = provider.paths().as_ref().clone();
        let keystore = provider.keystore();
        let blob_store = provider.blob_store();

        let mut inner = CredentialStoreInner::new(paths, keystore, blob_store)
            .expect("create inner");
        inner.init(42, 1000).expect("init storage");

        // Store a test credential
        let issuer_schema_id = 123u64;
        let blinding_factor = FieldElement::from(42u64);
        let expires_at = 2000u64;
        let core_cred = CoreCredential::new()
            .issuer_schema_id(issuer_schema_id)
            .genesis_issued_at(1000);
        let credential: Credential = core_cred.into();
        let associated_data = Some(vec![6, 7, 8]);

        inner
            .store_credential(
                &credential,
                &blinding_factor,
                expires_at,
                associated_data,
                1000,
            )
            .expect("store credential");

        // Retrieve the credential
        let (credential, _blinding_factor) = inner
            .get_credential(issuer_schema_id, 1000)
            .expect("get credential")
            .expect("credential should exist");

        // Verify the retrieved data
        assert_eq!(credential.issuer_schema_id(), issuer_schema_id);

        // Verify non-existent credential returns None
        let non_existent = inner
            .get_credential(999u64, 1000)
            .expect("get credential query should succeed");
        assert!(
            non_existent.is_none(),
            "Non-existent credential should return None"
        );

        // Verify expired credential returns None
        let expired = inner
            .get_credential(issuer_schema_id, 2001)
            .expect("get credential query should succeed");
        assert!(expired.is_none(), "Expired credential should return None");

        cleanup_test_storage(&root);
    }

    #[test]
    fn test_export_and_import_vault_backup() {
        use world_id_core::Credential as CoreCredential;

        let src_root = temp_root_path();
        let src_provider = InMemoryStorageProvider::new(&src_root);
        let src_store =
            CredentialStore::from_provider(&src_provider).expect("create src store");
        src_store.init(42, 1000).expect("init src storage");

        let issuer_schema_id = 100u64;
        let blinding_factor = FieldElement::from(7u64);
        let cred: Credential = CoreCredential::new()
            .issuer_schema_id(issuer_schema_id)
            .genesis_issued_at(1000)
            .into();

        src_store
            .store_credential(&cred, &blinding_factor, 9999, None, 1000)
            .expect("store credential");

        let bytes = src_store.export_vault_for_backup().expect("export vault");
        assert!(!bytes.is_empty());

        src_store
            .record_activity(
                &ActivityEntry {
                    challenge_id: Some("local-diagnostic".to_string()),
                    ..sample_new_activity_entry()
                },
                1000,
            )
            .expect("record local challenge");
        let with_activity = src_store
            .export_vault_for_backup()
            .expect("export vault with activity");
        assert_eq!(
            bytes, with_activity,
            "activity diagnostics must not change backup bytes"
        );

        let dst_root = temp_root_path();
        let dst_provider = InMemoryStorageProvider::new(&dst_root);
        let dst_store =
            CredentialStore::from_provider(&dst_provider).expect("create dst store");
        dst_store.init(42, 1000).expect("init dst storage");

        dst_store
            .import_vault_from_backup(&bytes)
            .expect("import vault");

        let (imported_cred, imported_bf) = dst_store
            .get_credential(issuer_schema_id, 1000)
            .expect("get credential")
            .expect("imported credential should exist");
        assert_eq!(imported_cred.issuer_schema_id(), issuer_schema_id);
        assert_eq!(imported_bf.to_bytes(), blinding_factor.to_bytes());

        cleanup_test_storage(&src_root);
        cleanup_test_storage(&dst_root);
    }

    #[test]
    fn test_export_for_issuer_schemas_holds_only_the_selected_credentials() {
        use world_id_core::Credential as CoreCredential;

        const UNSELECTED_DATA: &[u8] = b"associated-data-of-the-unselected-credential";
        const SELECTED_DATA: &[u8] = b"associated-data-of-the-selected-credential";

        let src_root = temp_root_path();
        let src_provider = InMemoryStorageProvider::new(&src_root);
        let src_store =
            CredentialStore::from_provider(&src_provider).expect("create src store");
        src_store.init(42, 1000).expect("init src storage");
        for (issuer_schema_id, genesis_issued_at, data) in [
            (100, 1000, None),
            (200, 2000, Some(SELECTED_DATA)),
            (200, 2500, None),
            (300, 3000, Some(UNSELECTED_DATA)),
            (400, 4000, Some(SELECTED_DATA)),
        ] {
            let credential: Credential = CoreCredential::new()
                .issuer_schema_id(issuer_schema_id)
                .genesis_issued_at(genesis_issued_at)
                .into();
            src_store
                .store_credential(
                    &credential,
                    &FieldElement::from(7u64),
                    9999,
                    data.map(<[u8]>::to_vec),
                    genesis_issued_at,
                )
                .expect("store credential");
        }

        let contains = |bytes: &[u8], needle: &[u8]| {
            bytes.windows(needle.len()).any(|window| window == needle)
        };
        let issuer_schemas_merged_from = |bytes: &[u8]| {
            let dst_root = temp_root_path();
            let dst_provider = InMemoryStorageProvider::new(&dst_root);
            let dst_store = CredentialStore::from_provider(&dst_provider)
                .expect("create dst store");
            dst_store.init(42, 1000).expect("init dst storage");
            dst_store.merge_vault_from_backup(bytes).expect("merge");
            let mut issuer_schema_ids: Vec<u64> = dst_store
                .list_credentials(None, 1000)
                .unwrap()
                .iter()
                .map(|record| record.issuer_schema_id)
                .collect();
            issuer_schema_ids.sort_unstable();
            cleanup_test_storage(&dst_root);
            issuer_schema_ids
        };

        let selected = src_store
            .export_vault_for_issuer_schemas(vec![200, 100, 999, u64::MAX])
            .expect("export selection");
        assert_eq!(issuer_schemas_merged_from(&selected), [100, 200, 200]);
        assert!(contains(&selected, SELECTED_DATA));
        assert!(!contains(&selected, UNSELECTED_DATA));

        let sharing = src_store
            .export_vault_for_issuer_schemas(vec![400])
            .expect("export a credential that shares its associated data");
        assert_eq!(issuer_schemas_merged_from(&sharing), [400]);
        assert!(contains(&sharing, SELECTED_DATA));
        assert!(!contains(&sharing, UNSELECTED_DATA));

        let none = src_store
            .export_vault_for_issuer_schemas(Vec::new())
            .expect("export nothing");
        assert!(issuer_schemas_merged_from(&none).is_empty());
        assert!(!contains(&none, SELECTED_DATA));

        let all = src_store.export_vault_for_backup().expect("export vault");
        assert!(contains(&all, UNSELECTED_DATA));
        assert_eq!(src_store.list_credentials(None, 1000).unwrap().len(), 5);

        cleanup_test_storage(&src_root);
    }

    #[test]
    fn test_export_and_import_multiple_credentials_with_associated_data() {
        use world_id_core::Credential as CoreCredential;

        let src_root = temp_root_path();
        let src_provider = InMemoryStorageProvider::new(&src_root);
        let src_store =
            CredentialStore::from_provider(&src_provider).expect("create src store");
        src_store.init(42, 1000).expect("init src storage");

        // Store credential A (schema 100) without associated data
        let cred_a: Credential = CoreCredential::new()
            .issuer_schema_id(100)
            .genesis_issued_at(1000)
            .into();
        src_store
            .store_credential(&cred_a, &FieldElement::from(7u64), 9999, None, 1000)
            .expect("store cred A");

        // Store credential B (schema 200) with associated data
        let cred_b: Credential = CoreCredential::new()
            .issuer_schema_id(200)
            .genesis_issued_at(2000)
            .into();
        src_store
            .store_credential(
                &cred_b,
                &FieldElement::from(13u64),
                9999,
                Some(b"extra-payload-for-cred-b".to_vec()),
                2000,
            )
            .expect("store cred B");

        // Store credential C (schema 300) without associated data
        let cred_c: Credential = CoreCredential::new()
            .issuer_schema_id(300)
            .genesis_issued_at(3000)
            .into();
        src_store
            .store_credential(&cred_c, &FieldElement::from(42u64), 9999, None, 3000)
            .expect("store cred C");

        assert_eq!(src_store.list_credentials(None, 1000).unwrap().len(), 3);

        // Export and import into fresh store
        let bytes = src_store.export_vault_for_backup().expect("export vault");

        let dst_root = temp_root_path();
        let dst_provider = InMemoryStorageProvider::new(&dst_root);
        let dst_store =
            CredentialStore::from_provider(&dst_provider).expect("create dst store");
        dst_store.init(42, 1000).expect("init dst storage");

        dst_store
            .import_vault_from_backup(&bytes)
            .expect("import vault");

        assert_eq!(dst_store.list_credentials(None, 1000).unwrap().len(), 3);

        let (cred_a, bf_a) = dst_store
            .get_credential(100, 1000)
            .expect("get cred A")
            .expect("cred A should exist");
        assert_eq!(cred_a.issuer_schema_id(), 100);
        assert_eq!(bf_a.to_bytes(), FieldElement::from(7u64).to_bytes());

        let (cred_b, bf_b) = dst_store
            .get_credential(200, 2000)
            .expect("get cred B")
            .expect("cred B should exist");
        assert_eq!(cred_b.issuer_schema_id(), 200);
        assert_eq!(bf_b.to_bytes(), FieldElement::from(13u64).to_bytes());

        let (cred_c, bf_c) = dst_store
            .get_credential(300, 3000)
            .expect("get cred C")
            .expect("cred C should exist");
        assert_eq!(cred_c.issuer_schema_id(), 300);
        assert_eq!(bf_c.to_bytes(), FieldElement::from(42u64).to_bytes());

        cleanup_test_storage(&src_root);
        cleanup_test_storage(&dst_root);
    }

    #[test]
    fn test_merge_backup_preserves_local_credentials_and_replays_safely() {
        use world_id_core::Credential as CoreCredential;
        let source_root = temp_root_path();
        let local_root = temp_root_path();
        let source =
            CredentialStore::from_provider(&InMemoryStorageProvider::new(&source_root))
                .unwrap();
        let local =
            CredentialStore::from_provider(&InMemoryStorageProvider::new(&local_root))
                .unwrap();
        source.init(42, 1000).unwrap();
        local.init(42, 1000).unwrap();
        for (store, schema, factor) in [(&source, 100, 7), (&local, 200, 8)] {
            let credential: Credential = CoreCredential::new()
                .issuer_schema_id(schema)
                .genesis_issued_at(1000)
                .into();
            store
                .store_credential(
                    &credential,
                    &FieldElement::from(factor),
                    9999,
                    None,
                    1000,
                )
                .unwrap();
        }
        let backup = source.export_vault_for_backup().unwrap();
        let (notifications_tx, notifications_rx) = mpsc::channel();
        local.set_vault_changed_listener(Arc::new(ChannelVaultListener(
            notifications_tx,
        )));
        let stale_path = local
            .storage_paths()
            .unwrap()
            .worldid_dir()
            .join(format!("{VAULT_BACKUP_TEMP_PREFIX}stale.sqlite"));
        std::fs::write(&stale_path, b"stale plaintext data").unwrap();
        assert_eq!(local.merge_vault_from_backup(&backup).unwrap(), 1);
        assert!(
            !stale_path.exists(),
            "merge should remove stale backup files"
        );
        notifications_rx
            .recv_timeout(std::time::Duration::from_secs(1))
            .expect("a merge that adds credentials should notify the listener");
        assert_eq!(local.merge_vault_from_backup(&backup).unwrap(), 0);
        for (schema, factor) in [(100, 7), (200, 8)] {
            let (credential, blinding) =
                local.get_credential(schema, 1000).unwrap().unwrap();
            assert_eq!(credential.issuer_schema_id(), schema);
            assert_eq!(blinding.to_bytes(), FieldElement::from(factor).to_bytes());
        }
        assert!(local.merge_vault_from_backup(b"invalid database").is_err());
        assert!(local.get_credential(100, 1000).unwrap().is_some());
        assert!(local.get_credential(200, 1000).unwrap().is_some());

        // Dropping the store closes its delivery queue. Wait for the listener to
        // drain and exit so a delayed callback cannot make this assertion pass.
        drop(local);
        assert_eq!(
            notifications_rx.recv_timeout(std::time::Duration::from_secs(1)),
            Err(mpsc::RecvTimeoutError::Disconnected),
            "replay and failed merges should not notify the listener"
        );
        cleanup_test_storage(&source_root);
        cleanup_test_storage(&local_root);
    }

    #[test]
    fn test_import_vault_backup_into_non_empty_vault_fails() {
        use world_id_core::Credential as CoreCredential;

        let root = temp_root_path();
        let provider = InMemoryStorageProvider::new(&root);
        let store = CredentialStore::from_provider(&provider).expect("create store");
        store.init(42, 1000).expect("init storage");

        let blinding_factor = FieldElement::from(7u64);
        let cred: Credential = CoreCredential::new()
            .issuer_schema_id(100u64)
            .genesis_issued_at(1000)
            .into();

        store
            .store_credential(&cred, &blinding_factor, 9999, None, 1000)
            .expect("store credential");

        let bytes = store.export_vault_for_backup().expect("export vault");

        // Importing into a non-empty vault should fail.
        let result = store.import_vault_from_backup(&bytes);
        assert!(result.is_err(), "import into non-empty vault should fail");

        // Verify existing data is unchanged after the failed import.
        let (cred, bf) = store
            .get_credential(100, 1000)
            .expect("get credential after failed import")
            .expect("credential should still exist");
        assert_eq!(cred.issuer_schema_id(), 100);
        assert_eq!(bf.to_bytes(), blinding_factor.to_bytes());

        cleanup_test_storage(&root);
    }

    #[test]
    fn test_import_vault_backup_invalid_bytes_fails() {
        let root = temp_root_path();
        let provider = InMemoryStorageProvider::new(&root);
        let store = CredentialStore::from_provider(&provider).expect("create store");
        store.init(42, 1000).expect("init storage");

        let result = store.import_vault_from_backup(b"not a sqlite database");
        assert!(result.is_err(), "import from invalid bytes should fail");

        cleanup_test_storage(&root);
    }

    #[test]
    fn test_import_vault_backup_transaction_atomicity() {
        use crate::storage::credential_vault::BACKUP_TABLES;
        use walletkit_sqlite::Connection;
        use world_id_core::Credential as CoreCredential;

        let src_root = temp_root_path();
        let src_provider = InMemoryStorageProvider::new(&src_root);
        let src_store =
            CredentialStore::from_provider(&src_provider).expect("create src store");
        src_store.init(42, 1000).expect("init src storage");

        let cred: Credential = CoreCredential::new()
            .issuer_schema_id(100u64)
            .genesis_issued_at(1000)
            .into();
        src_store
            .store_credential(&cred, &FieldElement::from(7u64), 9999, None, 1000)
            .expect("store credential");

        // Export as bytes, write to a temp file so we can corrupt it.
        let bytes = src_store.export_vault_for_backup().expect("export vault");
        let corrupt_path = src_root.join("corrupt_backup.sqlite");
        std::fs::write(&corrupt_path, &bytes).expect("write backup");

        // Corrupt the *last* table in BACKUP_TABLES. Earlier INSERTs succeed
        // before this one fails, testing transaction rollback.
        assert_eq!(
            *BACKUP_TABLES.last().unwrap(),
            "blob_objects",
            "update this test if BACKUP_TABLES order changes"
        );
        let backup_conn = Connection::open(&corrupt_path, false).expect("open backup");
        backup_conn
            .execute(
                "INSERT INTO blob_objects (content_id, blob_kind, created_at, bytes)
                 VALUES (NULL, 1, 2000, X'CAFE')",
                &[],
            )
            .expect("insert corrupt row");
        drop(backup_conn);

        // Read corrupted file back as bytes
        let corrupt_bytes = std::fs::read(&corrupt_path).expect("read corrupt backup");

        let dst_root = temp_root_path();
        let dst_provider = InMemoryStorageProvider::new(&dst_root);
        let dst_store =
            CredentialStore::from_provider(&dst_provider).expect("create dst store");
        dst_store.init(42, 1000).expect("init dst storage");

        let result = dst_store.import_vault_from_backup(&corrupt_bytes);
        assert!(result.is_err(), "import with corrupt backup should fail");

        // The transaction should have rolled back — destination is still empty.
        let dst_list = dst_store.list_credentials(None, 1000).expect("list dst");
        assert!(
            dst_list.is_empty(),
            "destination should be empty after failed import (transaction rolled back)"
        );

        std::fs::remove_file(&corrupt_path).ok();
        cleanup_test_storage(&src_root);
        cleanup_test_storage(&dst_root);
    }

    #[test]
    fn test_danger_delete_all_credentials() {
        use world_id_core::Credential as CoreCredential;

        let root = temp_root_path();
        let provider = InMemoryStorageProvider::new(&root);
        let paths = provider.paths().as_ref().clone();
        let keystore = provider.keystore();
        let blob_store = provider.blob_store();

        let mut inner = CredentialStoreInner::new(paths, keystore, blob_store)
            .expect("create inner");
        inner.init(42, 1000).expect("init storage");

        let blinding_factor = FieldElement::from(42u64);
        for issuer_id in [100u64, 200u64] {
            let cred: Credential = CoreCredential::new()
                .issuer_schema_id(issuer_id)
                .genesis_issued_at(1000)
                .into();
            inner
                .store_credential(&cred, &blinding_factor, 2000, None, 1000)
                .expect("store credential");
        }

        let deleted = inner.danger_delete_all_credentials().expect("delete all");
        assert_eq!(deleted, 2);

        let remaining = inner.list_credentials(None, 1000).expect("list");
        assert!(remaining.is_empty());

        cleanup_test_storage(&root);
    }

    #[test]
    fn test_danger_delete_all_credentials_empty() {
        let root = temp_root_path();
        let provider = InMemoryStorageProvider::new(&root);
        let paths = provider.paths().as_ref().clone();
        let keystore = provider.keystore();
        let blob_store = provider.blob_store();

        let mut inner = CredentialStoreInner::new(paths, keystore, blob_store)
            .expect("create inner");
        inner.init(42, 1000).expect("init storage");

        let deleted = inner
            .danger_delete_all_credentials()
            .expect("delete all on empty");
        assert_eq!(deleted, 0);

        cleanup_test_storage(&root);
    }

    #[test]
    fn test_danger_delete_all_credentials_then_store() {
        use world_id_core::Credential as CoreCredential;

        let root = temp_root_path();
        let provider = InMemoryStorageProvider::new(&root);
        let paths = provider.paths().as_ref().clone();
        let keystore = provider.keystore();
        let blob_store = provider.blob_store();

        let mut inner = CredentialStoreInner::new(paths, keystore, blob_store)
            .expect("create inner");
        inner.init(42, 1000).expect("init storage");

        let blinding_factor = FieldElement::from(42u64);
        let cred: Credential = CoreCredential::new()
            .issuer_schema_id(100u64)
            .genesis_issued_at(1000)
            .into();
        inner
            .store_credential(&cred, &blinding_factor, 2000, None, 1000)
            .expect("store credential");

        inner.danger_delete_all_credentials().expect("delete all");

        let new_cred: Credential = CoreCredential::new()
            .issuer_schema_id(200u64)
            .genesis_issued_at(1000)
            .into();
        inner
            .store_credential(&new_cred, &blinding_factor, 2000, None, 1000)
            .expect("store after delete");

        let list = inner.list_credentials(None, 1000).expect("list");
        assert_eq!(list.len(), 1);

        cleanup_test_storage(&root);
    }

    #[test]
    fn test_export_vault_for_backup_returns_bytes() {
        use world_id_core::Credential as CoreCredential;

        let root = temp_root_path();
        let provider = InMemoryStorageProvider::new(&root);
        let store = CredentialStore::from_provider(&provider).expect("create store");
        store.init(42, 1000).expect("init store");

        let cred: Credential = CoreCredential::new()
            .issuer_schema_id(100)
            .genesis_issued_at(1000)
            .into();
        store
            .store_credential(&cred, &FieldElement::from(7u64), 9999, None, 1000)
            .expect("store credential");

        let bytes = store.export_vault_for_backup().expect("export vault");
        assert!(
            bytes.len() >= 16,
            "exported vault too small to be a valid SQLite database"
        );

        // Verify the bytes are a valid SQLite database (magic header).
        assert_eq!(
            &bytes[..16],
            b"SQLite format 3\0",
            "exported bytes should be a valid SQLite database"
        );

        cleanup_test_storage(&root);
    }

    #[test]
    fn test_export_vault_for_backup_roundtrip() {
        use world_id_core::Credential as CoreCredential;

        let src_root = temp_root_path();
        let src_provider = InMemoryStorageProvider::new(&src_root);
        let src_store =
            CredentialStore::from_provider(&src_provider).expect("create store");
        src_store.init(42, 1000).expect("init store");

        let cred: Credential = CoreCredential::new()
            .issuer_schema_id(100)
            .genesis_issued_at(1000)
            .into();
        src_store
            .store_credential(&cred, &FieldElement::from(7u64), 9999, None, 1000)
            .expect("store credential");

        let bytes = src_store.export_vault_for_backup().expect("export vault");
        assert!(!bytes.is_empty(), "exported bytes should not be empty");

        // Import the raw bytes into a fresh store via the public API.
        let dst_root = temp_root_path();
        let dst_provider = InMemoryStorageProvider::new(&dst_root);
        let dst_store =
            CredentialStore::from_provider(&dst_provider).expect("create dst store");
        dst_store.init(42, 1000).expect("init dst store");

        dst_store
            .import_vault_from_backup(&bytes)
            .expect("import vault from bytes");

        let (imported_cred, imported_bf) = dst_store
            .get_credential(100, 1000)
            .expect("get credential")
            .expect("credential should exist");
        assert_eq!(imported_cred.issuer_schema_id(), 100);
        assert_eq!(imported_bf.to_bytes(), FieldElement::from(7u64).to_bytes());

        cleanup_test_storage(&src_root);
        cleanup_test_storage(&dst_root);
    }

    #[test]
    fn test_export_cleans_up_temp_file() {
        use world_id_core::Credential as CoreCredential;

        let root = temp_root_path();
        let provider = InMemoryStorageProvider::new(&root);
        let store = CredentialStore::from_provider(&provider).expect("create store");
        store.init(42, 1000).expect("init store");

        let cred: Credential = CoreCredential::new()
            .issuer_schema_id(100)
            .genesis_issued_at(1000)
            .into();
        store
            .store_credential(&cred, &FieldElement::from(7u64), 9999, None, 1000)
            .expect("store credential");

        let _bytes = store.export_vault_for_backup().expect("export vault");

        // After export, no temp files should remain in the worldid directory.
        let worldid_dir = store.storage_paths().unwrap().worldid_dir().to_path_buf();
        let stale: Vec<_> = std::fs::read_dir(&worldid_dir)
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.starts_with(VAULT_BACKUP_TEMP_PREFIX))
            })
            .collect();
        assert!(
            stale.is_empty(),
            "temp backup files should be cleaned up after export, found: {stale:?}"
        );

        cleanup_test_storage(&root);
    }

    #[test]
    fn test_stale_backup_files_cleaned_on_next_operation() {
        use world_id_core::Credential as CoreCredential;

        let root = temp_root_path();
        let provider = InMemoryStorageProvider::new(&root);
        let store = CredentialStore::from_provider(&provider).expect("create store");
        store.init(42, 1000).expect("init store");

        let cred: Credential = CoreCredential::new()
            .issuer_schema_id(100)
            .genesis_issued_at(1000)
            .into();
        store
            .store_credential(&cred, &FieldElement::from(7u64), 9999, None, 1000)
            .expect("store credential");

        // Simulate stale temp files left by a previous crash.
        let worldid_dir = store.storage_paths().unwrap().worldid_dir().to_path_buf();
        let stale_path =
            worldid_dir.join(format!("{VAULT_BACKUP_TEMP_PREFIX}stale.sqlite"));
        std::fs::write(&stale_path, b"stale plaintext data").expect("write stale file");
        assert!(stale_path.exists(), "stale file should exist before export");

        // The next backup operation should clean up the stale file.
        let _bytes = store.export_vault_for_backup().expect("export vault");

        assert!(
            !stale_path.exists(),
            "stale backup file should be cleaned up during export"
        );

        // Also verify no other temp files linger.
        let remaining: Vec<_> = std::fs::read_dir(&worldid_dir)
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.starts_with(VAULT_BACKUP_TEMP_PREFIX))
            })
            .collect();
        assert!(
            remaining.is_empty(),
            "no temp backup files should remain after export, found: {remaining:?}"
        );

        cleanup_test_storage(&root);
    }

    #[test]
    fn test_vault_changed_listener_notified_on_store() {
        use world_id_core::Credential as CoreCredential;

        let root = temp_root_path();
        let provider = InMemoryStorageProvider::new(&root);
        let store = CredentialStore::from_provider(&provider).expect("create store");
        store.init(42, 1000).expect("init storage");

        let count = Arc::new(AtomicU32::new(0));
        store.set_vault_changed_listener(Arc::new(TestVaultListener(Arc::clone(
            &count,
        ))));

        let cred: Credential = CoreCredential::new()
            .issuer_schema_id(100)
            .genesis_issued_at(1000)
            .into();
        store
            .store_credential(&cred, &FieldElement::from(7u64), 9999, None, 1000)
            .expect("store credential");

        wait_for_listener_count(&count, 1);

        cleanup_test_storage(&root);
    }

    #[test]
    fn test_vault_changed_listener_notified_on_delete() {
        use world_id_core::Credential as CoreCredential;

        let root = temp_root_path();
        let provider = InMemoryStorageProvider::new(&root);
        let store = CredentialStore::from_provider(&provider).expect("create store");
        store.init(42, 1000).expect("init storage");

        let count = Arc::new(AtomicU32::new(0));
        store.set_vault_changed_listener(Arc::new(TestVaultListener(Arc::clone(
            &count,
        ))));

        let cred: Credential = CoreCredential::new()
            .issuer_schema_id(100)
            .genesis_issued_at(1000)
            .into();
        let id = store
            .store_credential(&cred, &FieldElement::from(7u64), 9999, None, 1000)
            .expect("store credential");
        wait_for_listener_count(&count, 1);

        store.delete_credential(id).expect("delete credential");

        wait_for_listener_count(&count, 2);

        cleanup_test_storage(&root);
    }

    #[test]
    fn test_vault_changed_listener_not_notified_on_failure() {
        let root = temp_root_path();
        let provider = InMemoryStorageProvider::new(&root);
        let store = CredentialStore::from_provider(&provider).expect("create store");
        store.init(42, 1000).expect("init storage");

        let count = Arc::new(AtomicU32::new(0));
        store.set_vault_changed_listener(Arc::new(TestVaultListener(Arc::clone(
            &count,
        ))));

        // Deleting a non-existent credential should fail — no notification.
        let result = store.delete_credential(999);
        assert!(result.is_err());

        std::thread::sleep(std::time::Duration::from_millis(50));

        assert_eq!(
            count.load(Ordering::SeqCst),
            0,
            "listener should not be notified on failure"
        );

        cleanup_test_storage(&root);
    }

    #[test]
    fn test_activity_changed_listener_notified_on_record() {
        let root = temp_root_path();
        let provider = InMemoryStorageProvider::new(&root);
        let store = CredentialStore::from_provider(&provider).expect("create store");
        store.init(42, 1000).expect("init storage");

        let count = Arc::new(AtomicU32::new(0));
        store.set_activity_changed_listener(Arc::new(TestActivityListener(
            Arc::clone(&count),
        )));

        store
            .record_activity(&sample_new_activity_entry(), 1000)
            .expect("record activity");

        wait_for_listener_count(&count, 1);

        cleanup_test_storage(&root);
    }

    #[test]
    fn test_activity_changed_listener_not_notified_on_failure() {
        let root = temp_root_path();
        let provider = InMemoryStorageProvider::new(&root);
        let store = CredentialStore::from_provider(&provider).expect("create store");
        store.init(42, 1000).expect("init storage");

        let count = Arc::new(AtomicU32::new(0));
        store.set_activity_changed_listener(Arc::new(TestActivityListener(
            Arc::clone(&count),
        )));

        let invalid_entry = ActivityEntry {
            outcome: ActivityOutcome::Failed,
            failure_reason: None,
            ..sample_new_activity_entry()
        };

        let result = store.record_activity(&invalid_entry, 1000);
        assert!(result.is_err());

        std::thread::sleep(std::time::Duration::from_millis(50));

        assert_eq!(
            count.load(Ordering::SeqCst),
            0,
            "listener should not be notified when record_activity fails"
        );

        cleanup_test_storage(&root);
    }

    #[test]
    fn test_activity_changed_listener_notified_on_delete() {
        let root = temp_root_path();
        let provider = InMemoryStorageProvider::new(&root);
        let store = CredentialStore::from_provider(&provider).expect("create store");
        store.init(42, 1000).expect("init storage");

        let count = Arc::new(AtomicU32::new(0));
        store.set_activity_changed_listener(Arc::new(TestActivityListener(
            Arc::clone(&count),
        )));

        let entry_id = store
            .record_activity(&sample_new_activity_entry(), 1000)
            .expect("record activity");

        wait_for_listener_count(&count, 1);

        let deleted = store
            .delete_activities(vec![entry_id])
            .expect("delete activities");

        assert_eq!(deleted, 1);

        wait_for_listener_count(&count, 2);

        cleanup_test_storage(&root);
    }

    #[test]
    fn test_init_prunes_corrupted_activities_and_notifies() {
        let root = temp_root_path();
        let paths = StoragePaths::new(&root);

        let store =
            CredentialStore::with_keys(paths.clone(), supplied_keys(7)).expect("store");
        store.init(42, 1000).expect("init storage");
        let kept = store
            .record_activity(&sample_new_activity_entry(), 1000)
            .expect("record activity");
        let corrupted = store
            .record_activity(&sample_new_activity_entry(), 1001)
            .expect("record activity");
        drop(store);

        let conn = walletkit_sqlite::cipher::open_encrypted(
            &paths.cache_db_path(),
            supplied_keys(7).intermediate_key(),
        )
        .expect("open raw cache connection");
        conn.execute(
            "UPDATE activity_entries SET outcome = 'bogus' WHERE entry_id = ?1",
            walletkit_sqlite::params![corrupted.cast_signed()],
        )
        .expect("corrupt entry");
        drop(conn);

        let store =
            CredentialStore::with_keys(paths, supplied_keys(7)).expect("reopen store");
        let count = Arc::new(AtomicU32::new(0));
        store.set_activity_changed_listener(Arc::new(TestActivityListener(
            Arc::clone(&count),
        )));
        store.init(42, 1000).expect("reopen storage");

        wait_for_listener_count(&count, 1);

        assert_eq!(store.activity_metadata().expect("metadata").total_count, 1);
        let ids: Vec<_> = store
            .list_activities(&ActivityQuery::new(), 10, 0)
            .expect("list activities")
            .iter()
            .filter_map(|e| e.id)
            .collect();
        assert_eq!(ids, vec![kept]);

        cleanup_test_storage(&root);
    }

    #[test]
    fn test_activity_changed_listener_not_notified_when_delete_removes_nothing() {
        let root = temp_root_path();
        let provider = InMemoryStorageProvider::new(&root);
        let store = CredentialStore::from_provider(&provider).expect("create store");
        store.init(42, 1000).expect("init storage");

        let count = Arc::new(AtomicU32::new(0));
        store.set_activity_changed_listener(Arc::new(TestActivityListener(
            Arc::clone(&count),
        )));

        let entry_id = store
            .record_activity(&sample_new_activity_entry(), 1000)
            .expect("record activity");

        wait_for_listener_count(&count, 1);

        assert_eq!(store.delete_activities(vec![]).expect("delete none"), 0);
        assert_eq!(
            store
                .delete_activities(vec![entry_id + 100])
                .expect("delete unknown id"),
            0
        );

        std::thread::sleep(std::time::Duration::from_millis(50));

        assert_eq!(
            count.load(Ordering::SeqCst),
            1,
            "listener should not be notified when delete_activities removes nothing"
        );

        cleanup_test_storage(&root);
    }

    #[test]
    fn test_activity_changed_listener_not_notified_when_delete_fails() {
        let root = temp_root_path();
        let provider = InMemoryStorageProvider::new(&root);
        let store = CredentialStore::from_provider(&provider).expect("create store");
        store.init(42, 1000).expect("init storage");

        let count = Arc::new(AtomicU32::new(0));
        store.set_activity_changed_listener(Arc::new(TestActivityListener(
            Arc::clone(&count),
        )));

        let entry_id = store
            .record_activity(&sample_new_activity_entry(), 1000)
            .expect("record activity");

        wait_for_listener_count(&count, 1);

        let result = store.delete_activities(vec![entry_id, u64::MAX]);
        assert!(result.is_err());

        std::thread::sleep(std::time::Duration::from_millis(50));

        assert_eq!(
            count.load(Ordering::SeqCst),
            1,
            "listener should not be notified when delete_activities fails"
        );
        assert_eq!(
            store.activity_metadata().expect("metadata").total_count,
            1,
            "a failed delete must not remove any activity"
        );

        cleanup_test_storage(&root);
    }

    #[test]
    fn test_no_listener_does_not_panic() {
        use world_id_core::Credential as CoreCredential;

        let root = temp_root_path();
        let provider = InMemoryStorageProvider::new(&root);
        let store = CredentialStore::from_provider(&provider).expect("create store");
        store.init(42, 1000).expect("init storage");

        // No listener registered — mutations should still work fine.
        let cred: Credential = CoreCredential::new()
            .issuer_schema_id(100)
            .genesis_issued_at(1000)
            .into();
        store
            .store_credential(&cred, &FieldElement::from(7u64), 9999, None, 1000)
            .expect("store without listener should succeed");

        cleanup_test_storage(&root);
    }

    #[test]
    fn test_destroy_storage() {
        use world_id_core::Credential as CoreCredential;

        let root = temp_root_path();
        let provider = InMemoryStorageProvider::new(&root);
        let store = CredentialStore::from_provider(&provider).expect("create store");
        store.init(42, 1000).expect("init storage");

        let cred: Credential = CoreCredential::new()
            .issuer_schema_id(100)
            .genesis_issued_at(1000)
            .into();
        store
            .store_credential(&cred, &FieldElement::from(7u64), 9999, None, 1000)
            .expect("store credential");

        // Destroy should succeed.
        store.destroy_storage().expect("destroy storage");

        // Database files should be removed from the storage directory.
        let paths = StoragePaths::new(&root);
        let remaining: Vec<_> = std::fs::read_dir(paths.worldid_dir())
            .expect("read worldid dir")
            .filter_map(|e| e.ok().map(|e| e.file_name()))
            .collect();
        // Only the lock file should remain.
        assert!(
            remaining.iter().all(|f| f == "lock"),
            "expected only lock file to remain, found: {remaining:?}"
        );

        // Subsequent operations should return NotInitialized.
        let err = store.list_credentials(None, 1000).unwrap_err();
        assert!(
            matches!(err, StorageError::NotInitialized),
            "expected NotInitialized, got: {err:?}"
        );

        // Re-initialization should work.
        store.init(42, 1000).expect("re-init storage");
        let list = store
            .list_credentials(None, 1000)
            .expect("list after re-init");
        assert!(
            list.is_empty(),
            "store should be empty after destroy + re-init"
        );

        cleanup_test_storage(&root);
    }

    #[test]
    fn test_destroy_storage_does_not_notify_vault_changed() {
        use world_id_core::Credential as CoreCredential;

        let root = temp_root_path();
        let provider = InMemoryStorageProvider::new(&root);
        let store = CredentialStore::from_provider(&provider).expect("create store");
        store.init(42, 1000).expect("init storage");

        let count = Arc::new(AtomicU32::new(0));
        store.set_vault_changed_listener(Arc::new(TestVaultListener(Arc::clone(
            &count,
        ))));

        let cred: Credential = CoreCredential::new()
            .issuer_schema_id(100)
            .genesis_issued_at(1000)
            .into();
        store
            .store_credential(&cred, &FieldElement::from(7u64), 9999, None, 1000)
            .expect("store credential");
        wait_for_listener_count(&count, 1);

        store.destroy_storage().expect("destroy storage");

        std::thread::sleep(std::time::Duration::from_millis(50));

        // Only the store should trigger a notification — destroy does not.
        assert_eq!(
            count.load(Ordering::SeqCst),
            1,
            "listener should only be notified for store, not destroy"
        );

        cleanup_test_storage(&root);
    }
}
