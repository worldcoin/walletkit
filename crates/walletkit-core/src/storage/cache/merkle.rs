//! Merkle proof cache helpers.

use crate::storage::error::StorageResult;
use walletkit_sqlite::Connection;

use super::util::{
    cache_entry_times, get_cache_entry, merkle_cache_key, prune_expired_entries,
    upsert_cache_entry,
};

/// Fetches the Merkle proof cached for `rp_id` (`None` for proofs with no RP) if it is still
/// valid.
///
/// # Errors
///
/// Returns an error if the query or conversion fails.
pub(super) fn get(
    conn: &Connection,
    rp_id: Option<u64>,
    valid_until: u64,
) -> StorageResult<Option<Vec<u8>>> {
    get_cache_entry(conn, &merkle_cache_key(rp_id), valid_until, None)
}

/// Inserts or replaces the Merkle proof cached for `rp_id` (`None` for proofs with no RP) with a
/// TTL.
///
/// # Errors
///
/// Returns an error if pruning or insert fails.
pub(super) fn put(
    conn: &Connection,
    rp_id: Option<u64>,
    proof_bytes: &[u8],
    now: u64,
    ttl_seconds: u64,
) -> StorageResult<()> {
    prune_expired_entries(conn, now)?;
    let times = cache_entry_times(now, ttl_seconds)?;
    upsert_cache_entry(conn, &merkle_cache_key(rp_id), proof_bytes, times)
}
