//! Shared helpers for cache database operations.

use crate::storage::{
    cache::billing::BillingWitnessKey,
    cache::schema::{
        CACHE_KEY_PREFIX_BILLED_RPS, CACHE_KEY_PREFIX_BILLING_WITNESS,
        CACHE_KEY_PREFIX_MERKLE, CACHE_KEY_PREFIX_MERKLE_NO_RP,
        CACHE_KEY_PREFIX_REPLAY_NULLIFIER, CACHE_KEY_PREFIX_SESSION,
    },
    error::{StorageError, StorageResult},
};
use walletkit_sqlite::{params, Connection, Error as DbError, Transaction};

/// Maps a database error into a cache storage error.
pub(super) fn map_db_err(err: &DbError) -> StorageError {
    StorageError::CacheDb(err.to_string())
}

/// Parses a fixed-length array from the provided bytes.
///
/// # Errors
///
/// Returns an error if the input length does not match `N`.
pub(super) fn parse_fixed_bytes<const N: usize>(
    bytes: &[u8],
    label: &str,
) -> StorageResult<[u8; N]> {
    if bytes.len() != N {
        return Err(StorageError::CacheDb(format!(
            "{label} length mismatch: expected {N}, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(bytes);
    Ok(out)
}

/// Timestamps for cache entry insertion and expiry.
#[derive(Clone, Copy, Debug)]
pub(super) struct CacheEntryTimes {
    pub inserted_at: i64,
    pub expires_at: i64,
}

/// Builds timestamps for cache entry inserts.
///
/// # Errors
///
/// Returns an error if timestamps do not fit into `i64`.
pub(super) fn cache_entry_times(
    now: u64,
    ttl_seconds: u64,
) -> StorageResult<CacheEntryTimes> {
    let expires_at = expiry_timestamp(now, ttl_seconds);
    Ok(CacheEntryTimes {
        inserted_at: to_i64(now, "now")?,
        expires_at: to_i64(expires_at, "expires_at")?,
    })
}

/// Removes expired cache entries before inserting new ones. An entry stays valid through its
/// `expires_at`, as reads treat it.
///
/// # Errors
///
/// Returns an error if the deletion fails.
pub(super) fn prune_expired_entries(conn: &Connection, now: u64) -> StorageResult<()> {
    let now_i64 = to_i64(now, "now")?;
    conn.execute(
        "DELETE FROM cache_entries WHERE expires_at < ?1",
        params![now_i64],
    )
    .map_err(|err| map_db_err(&err))?;
    Ok(())
}

/// Prunes expired cache entries within a transaction.
pub(super) fn prune_expired_entries_tx(
    tx: &Transaction<'_>,
    now: u64,
) -> StorageResult<()> {
    let now_i64 = to_i64(now, "now")?;
    tx.execute(
        "DELETE FROM cache_entries WHERE expires_at < ?1",
        params![now_i64],
    )
    .map_err(|err| map_db_err(&err))?;
    Ok(())
}

/// Inserts or replaces a cache entry row.
///
/// # Errors
///
/// Returns an error if the insert fails.
pub(super) fn upsert_cache_entry(
    conn: &Connection,
    key: &[u8],
    value: &[u8],
    times: CacheEntryTimes,
) -> StorageResult<()> {
    conn.execute(
        "INSERT OR REPLACE INTO cache_entries (
            key_bytes,
            value_bytes,
            inserted_at,
            expires_at
         ) VALUES (?1, ?2, ?3, ?4)",
        params![key, value, times.inserted_at, times.expires_at,],
    )
    .map_err(|err| map_db_err(&err))?;
    Ok(())
}

/// Inserts a cache entry row within a transaction.
///
/// # Errors
///
/// Returns an error if the insert fails.
pub(super) fn insert_cache_entry_tx(
    tx: &Transaction<'_>,
    key: &[u8],
    value: &[u8],
    times: CacheEntryTimes,
) -> StorageResult<()> {
    tx.execute(
        "INSERT INTO cache_entries (
            key_bytes,
            value_bytes,
            inserted_at,
            expires_at
         ) VALUES (?1, ?2, ?3, ?4)",
        params![key, value, times.inserted_at, times.expires_at,],
    )
    .map_err(|err| map_db_err(&err))?;
    Ok(())
}

/// Fetches a cache entry if it is still valid.
///
/// Optionally, filters out entries that were inserted before a specific time (`insertion_before`).
///
/// # Errors
///
/// Returns an error if the query or conversion fails.
pub(super) fn get_cache_entry(
    conn: &Connection,
    key: &[u8],
    now: u64,
    insertion_before: Option<u64>,
) -> StorageResult<Option<Vec<u8>>> {
    let now = to_i64(now, "now")?;

    if let Some(insertion_before) = insertion_before {
        let insertion_before = to_i64(insertion_before, "insertion_before")?;
        conn.query_row_optional(
            "SELECT value_bytes FROM cache_entries WHERE key_bytes = ?1 AND expires_at >= ?2 AND inserted_at < ?3",
            params![key, now, insertion_before],
            |stmt| Ok(stmt.column_blob(0)),
        )
        .map_err(|err| map_db_err(&err))
    } else {
        conn.query_row_optional(
            "SELECT value_bytes FROM cache_entries WHERE key_bytes = ?1 AND expires_at >= ?2",
            params![key, now],
            |stmt| Ok(stmt.column_blob(0)),
        )
        .map_err(|err| map_db_err(&err))
    }
}

/// Fetches a cache entry within a transaction.
pub(super) fn get_cache_entry_tx(
    tx: &Transaction<'_>,
    key: &[u8],
    now: u64,
    insertion_before: Option<u64>,
) -> StorageResult<Option<Vec<u8>>> {
    let now = to_i64(now, "now")?;

    if let Some(insertion_before) = insertion_before {
        let insertion_before = to_i64(insertion_before, "insertion_before")?;
        let mut stmt = tx.prepare(
            "SELECT value_bytes FROM cache_entries WHERE key_bytes = ?1 AND expires_at >= ?2 AND inserted_at < ?3",
        ).map_err(|err| map_db_err(&err))?;
        stmt.bind_values(params![key, now, insertion_before])
            .map_err(|err| map_db_err(&err))?;
        match stmt.step().map_err(|err| map_db_err(&err))? {
            walletkit_sqlite::StepResult::Row(row) => Ok(Some(row.column_blob(0))),
            walletkit_sqlite::StepResult::Done => Ok(None),
        }
    } else {
        let mut stmt = tx.prepare(
            "SELECT value_bytes FROM cache_entries WHERE key_bytes = ?1 AND expires_at >= ?2",
        ).map_err(|err| map_db_err(&err))?;
        stmt.bind_values(params![key, now])
            .map_err(|err| map_db_err(&err))?;
        match stmt.step().map_err(|err| map_db_err(&err))? {
            walletkit_sqlite::StepResult::Row(row) => Ok(Some(row.column_blob(0))),
            walletkit_sqlite::StepResult::Done => Ok(None),
        }
    }
}

/// Builds a cache key by prefixing the payload with a type byte.
fn cache_key_with_prefix(prefix: u8, payload: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(1 + payload.len());
    key.push(prefix);
    key.extend_from_slice(payload);
    key
}

/// Builds the cache key for the Merkle inclusion proof used with one RP, or with proofs that have
/// no RP.
pub(super) fn merkle_cache_key(rp_id: Option<u64>) -> Vec<u8> {
    rp_id.map_or_else(
        || vec![CACHE_KEY_PREFIX_MERKLE_NO_RP],
        |rp_id| cache_key_with_prefix(CACHE_KEY_PREFIX_MERKLE, &rp_id.to_be_bytes()),
    )
}

/// Builds the cache key for a session key entry.
pub(super) fn session_cache_key(rp_id: u64, oprf_seed: [u8; 32]) -> Vec<u8> {
    let mut key = cache_key_with_prefix(CACHE_KEY_PREFIX_SESSION, &rp_id.to_be_bytes());
    key.extend_from_slice(&oprf_seed);
    key
}

/// Builds the cache key for a billing witness: one billing context (chain, Billing Contract, RP
/// and period) under one RP OPRF key.
pub(super) fn billing_witness_key(key: &BillingWitnessKey) -> Vec<u8> {
    let mut bytes =
        cache_key_with_prefix(CACHE_KEY_PREFIX_BILLING_WITNESS, &key.chain_id);
    bytes.extend_from_slice(&key.billing_contract);
    bytes.extend_from_slice(&key.rp_id.to_be_bytes());
    bytes.extend_from_slice(&key.period_start.to_be_bytes());
    bytes.extend_from_slice(&key.oprf_key_id);
    bytes
}

/// Builds the cache key for the billed RP snapshot of one Billing Contract.
pub(super) fn billed_rps_key(
    chain_id: [u8; 32],
    billing_contract: [u8; 20],
) -> Vec<u8> {
    let mut bytes = cache_key_with_prefix(CACHE_KEY_PREFIX_BILLED_RPS, &chain_id);
    bytes.extend_from_slice(&billing_contract);
    bytes
}

/// Prunes expired entries, then stores `value` under `key` until `expires_at`, exclusive. Stores
/// nothing if `expires_at` has passed.
///
/// # Errors
///
/// Returns an error if pruning or the insert fails.
pub(super) fn upsert_cache_entry_until(
    conn: &Connection,
    key: &[u8],
    value: &[u8],
    now: u64,
    expires_at: u64,
) -> StorageResult<()> {
    prune_expired_entries(conn, now)?;
    if expires_at <= now {
        return Ok(());
    }
    // Cache entries stay valid through their `expires_at`.
    let times = cache_entry_times(now, expires_at - now - 1)?;
    upsert_cache_entry(conn, key, value, times)
}

/// Builds the cache key for a replay-guard nullifier entry.
pub(super) fn replay_nullifier_key(nullifier: [u8; 32]) -> Vec<u8> {
    cache_key_with_prefix(CACHE_KEY_PREFIX_REPLAY_NULLIFIER, nullifier.as_ref())
}

/// Computes an expiry timestamp using saturating addition.
pub(super) const fn expiry_timestamp(now: u64, ttl_seconds: u64) -> u64 {
    now.saturating_add(ttl_seconds)
}

/// Converts a `u64` into `i64` for `SQLite` parameter bindings.
///
/// # Errors
///
/// Returns an error if the value cannot fit into `i64`.
pub(super) fn to_i64(value: u64, label: &str) -> StorageResult<i64> {
    i64::try_from(value).map_err(|_| {
        StorageError::CacheDb(format!("{label} out of range for i64: {value}"))
    })
}

pub(super) fn to_u64(value: i64, label: &str) -> StorageResult<u64> {
    u64::try_from(value).map_err(|_| {
        StorageError::CacheDb(format!("{label} out of range for u64: {value}"))
    })
}

#[cfg(test)]
mod tests {
    use crate::storage::cache::util::{merkle_cache_key, session_cache_key};

    #[test]
    fn merkle_cache_key_bytes() {
        assert_eq!(
            hex::encode(merkle_cache_key(Some(0x0102_0304_0506_0708))),
            "010102030405060708"
        );
        assert_eq!(hex::encode(merkle_cache_key(None)), "06");
    }

    #[test]
    fn session_cache_key_bytes() {
        assert_eq!(
            hex::encode(session_cache_key(0x0102_0304_0506_0708, [0x22; 32])),
            concat!(
                "020102030405060708",
                "2222222222222222222222222222222222222222222222222222222222222222"
            )
        );
    }
}
