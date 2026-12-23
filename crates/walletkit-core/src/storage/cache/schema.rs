//! Cache database schema management.
//!
//! The schema is versioned as a whole: a database's version is the number of
//! [`MIGRATIONS`] that have been applied. Activity history lives in this same
//! schema rather than carrying its own metadata table, so the disposable cache
//! tables and the activity history always migrate (and reset) together.
//!
//! The cache table stores cachable data. Each row has a key (`key_bytes`),
//! value (`value_bytes`) and TTL columns (see [`migration_v1`] for details).
//!
//! The keys adhere to the following schema:
//!
//! - Merkle Inclusion Proofs: `0x01 || rp_id (8-byte big-endian)`; value is the proof bytes. Keying
//!   by RP keeps two RPs from seeing the same cached root. The bare `0x01` key held one entry shared
//!   by all RPs and must not be read again.
//! - Session Seeds: `0x02 || rp_id (8-byte big-endian) || oprf_seed`; value is the `session_id_r_seed`.
//! - Nullifier Replay Guards: `0x03 || nullifier`; value is a presence marker.
//! - Billing Witnesses: `0x04 || chain_id (32 bytes) || billing_contract (20 bytes) || rp_id
//!   (8-byte big-endian) || period_start (8-byte big-endian) || oprf_key_id (20 bytes)`; value is
//!   `billing_action || billing_nullifier || R.x || R.y`, each 32 bytes big-endian.
//! - Billed RP Snapshots: `0x05 || chain_id (32 bytes) || billing_contract (20 bytes)`; value is
//!   `block_number || synced_at || rp_id*`, each 8 bytes big-endian, with the RP ids ascending.
//! - Merkle Inclusion Proof for proofs with no RP: `0x06`; at most one entry; value is the proof
//!   bytes.

pub(super) const CACHE_KEY_PREFIX_MERKLE: u8 = 0x01;
pub(super) const CACHE_KEY_PREFIX_SESSION: u8 = 0x02;
pub(super) const CACHE_KEY_PREFIX_REPLAY_NULLIFIER: u8 = 0x03;
pub(super) const CACHE_KEY_PREFIX_BILLING_WITNESS: u8 = 0x04;
pub(super) const CACHE_KEY_PREFIX_BILLED_RPS: u8 = 0x05;
pub(super) const CACHE_KEY_PREFIX_MERKLE_NO_RP: u8 = 0x06;

use walletkit_sqlite::{
    error::{Error, ErrorCode},
    params, Connection, DbResult, StepResult,
};

/// The cache-database migrations, in order.
///
/// A database's schema version is the number of these that have been applied, so
/// adding a new version means writing a `migration_vN` function and appending it
/// here — nothing else needs to change.
const MIGRATIONS: &[fn(&Connection) -> DbResult<()>] = &[
    migration_v1,
    migration_v2,
    migration_v3,
    migration_v4,
    migration_v5,
];

#[allow(
    clippy::cast_possible_wrap,
    reason = "the migration list cannot approach i64::MAX"
)]
const SCHEMA_VERSION: i64 = MIGRATIONS.len() as i64;

/// Ensures the cache schema is present and at the expected version.
///
/// Migrations are applied when the recorded version is behind [`SCHEMA_VERSION`].
/// A database recorded as anything newer than this build cannot be downgraded, so
/// it is reset instead of migrated.
///
/// # Errors
///
/// Returns an error if schema creation, migration, or reset fails.
pub(super) fn ensure_schema(conn: &Connection) -> DbResult<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS cache_meta (
            schema_version  INTEGER NOT NULL,
            created_at      INTEGER NOT NULL,
            updated_at      INTEGER NOT NULL
        );",
    )?;

    let existing = conn.query_row_optional(
        "SELECT schema_version FROM cache_meta LIMIT 1;",
        &[],
        |stmt| Ok(stmt.column_i64(0)),
    )?;

    match existing {
        Some(version) if version == SCHEMA_VERSION => {
            // Already current: only verify the metadata is telling the truth.
            if !schema_is_intact(conn)? {
                reset_schema(conn)?;
            }
        }
        Some(version) if version < SCHEMA_VERSION => {
            migrate(conn, version)?;
        }
        // A version we do not recognise — including one written by a newer
        // build — cannot be trusted, so start from a clean slate.
        Some(_) => {
            reset_schema(conn)?;
        }
        None => {
            migrate(conn, 0)?;
        }
    }

    Ok(())
}

/// Applies every migration after `from` and records the new version.
fn migrate(conn: &Connection, from: i64) -> DbResult<()> {
    let applied = usize::try_from(from).unwrap_or(0);
    for migration in MIGRATIONS.iter().skip(applied) {
        migration(conn)?;
    }
    record_version(conn)
}

/// Drops every managed table and rebuilds the schema from scratch.
fn reset_schema(conn: &Connection) -> DbResult<()> {
    conn.execute_batch(
        "DROP TABLE IF EXISTS used_nullifiers;
         DROP TABLE IF EXISTS merkle_proof_cache;
         DROP TABLE IF EXISTS session_keys;
         DROP TABLE IF EXISTS activity_issuer_schema_ids;
         DROP TABLE IF EXISTS activity_entries;
         DROP TABLE IF EXISTS cache_entries;",
    )?;
    migrate(conn, 0)
}

/// Checks that the tables a current database must have are present.
///
/// This catches a database whose metadata claims to be current but whose tables
/// went missing.
fn schema_is_intact(conn: &Connection) -> DbResult<bool> {
    let present = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master
         WHERE type = 'table'
           AND name IN ('cache_entries', 'activity_entries', 'activity_issuer_schema_ids');",
        &[],
        |stmt| Ok(stmt.column_i64(0)),
    )?;
    Ok(present == 3)
}

/// Records the current schema version, preserving the original `created_at`.
fn record_version(conn: &Connection) -> DbResult<()> {
    let updated = conn.execute(
        "UPDATE cache_meta
         SET schema_version = ?1, updated_at = strftime('%s','now')",
        params![SCHEMA_VERSION],
    )?;
    if updated == 0 {
        conn.execute(
            "INSERT INTO cache_meta (schema_version, created_at, updated_at)
             VALUES (?1, strftime('%s','now'), strftime('%s','now'))",
            params![SCHEMA_VERSION],
        )?;
    }
    Ok(())
}

/// Migration 1: creates the disposable key/value cache table.
fn migration_v1(conn: &Connection) -> DbResult<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS cache_entries (
            key_bytes       BLOB    NOT NULL,
            value_bytes     BLOB    NOT NULL,
            inserted_at     INTEGER NOT NULL,
            expires_at      INTEGER NOT NULL,
            PRIMARY KEY (key_bytes)
        );

        CREATE INDEX IF NOT EXISTS idx_cache_entries_expiry
        ON cache_entries (expires_at);",
    )
}

/// Migration 2: creates the activity-history table.
///
/// The original shape stored the RP identifier in `app_identifier`; migration 3
/// splits the two apart.
fn migration_v2(conn: &Connection) -> DbResult<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS activity_entries (
            entry_id           INTEGER PRIMARY KEY,
            client_id          TEXT NOT NULL,
            protocol           INTEGER NOT NULL,
            created_at         INTEGER NOT NULL,
            outcome            TEXT NOT NULL,
            app_identifier     TEXT NOT NULL,
            issuer_schema_ids  BLOB NOT NULL,
            failure_reason     TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_activity_entries_created_at
        ON activity_entries (created_at DESC);",
    )
}

/// Migration 3: rebuilds activity history with separate `rp_id` and
/// `app_identifier` columns.
///
/// The table is dropped rather than altered so that a database written before
/// activity history was versioned is rebuilt instead of left half-migrated. The
/// old, now-unused `activity_meta` table is dropped as well.
fn migration_v3(conn: &Connection) -> DbResult<()> {
    conn.execute_batch(
        "DROP TABLE IF EXISTS activity_entries;
         DROP TABLE IF EXISTS activity_meta;

        CREATE TABLE activity_entries (
            entry_id           INTEGER PRIMARY KEY,
            client_id          TEXT NOT NULL,
            protocol           INTEGER NOT NULL,
            created_at         INTEGER NOT NULL,
            outcome            TEXT NOT NULL,
            rp_id              INTEGER NOT NULL,
            app_identifier     TEXT NOT NULL,
            issuer_schema_ids  BLOB NOT NULL,
            failure_reason     TEXT NOT NULL
        );

        CREATE INDEX idx_activity_entries_created_at
        ON activity_entries (created_at DESC);",
    )
}

/// Migration 4: moves issuer schema ids out of the concatenated-`u64` blob into
/// an association table, so activity can be filtered by issuer schema.
///
/// The table is created before the legacy column is dropped; entries are
/// backfilled one row per schema id so existing history remains filterable. The
/// whole migration runs in one transaction so a large history does not fsync
/// once per schema id.
fn migration_v4(conn: &Connection) -> DbResult<()> {
    let tx = conn.transaction_immediate()?;

    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS activity_issuer_schema_ids (
            entry_id          INTEGER NOT NULL
                              REFERENCES activity_entries(entry_id) ON DELETE CASCADE,
            issuer_schema_id  INTEGER NOT NULL,
            PRIMARY KEY (entry_id, issuer_schema_id)
        );

        CREATE INDEX IF NOT EXISTS idx_activity_issuer_schema_ids_issuer
        ON activity_issuer_schema_ids (issuer_schema_id);",
    )?;

    let has_legacy_column = tx
        .query_row_optional(
            "SELECT 1 FROM pragma_table_info('activity_entries')
             WHERE name = 'issuer_schema_ids'",
            &[],
            |_| Ok(()),
        )?
        .is_some();

    if has_legacy_column {
        {
            let mut stmt =
                tx.prepare("SELECT entry_id, issuer_schema_ids FROM activity_entries")?;
            while let StepResult::Row(row) = stmt.step()? {
                let entry_id = row.column_i64(0);
                let issuer_schema_ids =
                    decode_legacy_issuer_schema_ids(&row.column_blob(1))?;
                for issuer_schema_id in issuer_schema_ids {
                    tx.execute(
                        "INSERT OR IGNORE INTO activity_issuer_schema_ids
                             (entry_id, issuer_schema_id)
                         VALUES (?1, ?2)",
                        params![entry_id, issuer_schema_id],
                    )?;
                }
            }
        }

        tx.execute_batch(
            "ALTER TABLE activity_entries DROP COLUMN issuer_schema_ids;",
        )?;
    }

    tx.commit()
}

/// Migration 5: stores an optional diagnostic challenge ID on the activity row.
fn migration_v5(conn: &Connection) -> DbResult<()> {
    let tx = conn.transaction_immediate()?;
    let has_column = tx
        .query_row_optional(
            "SELECT 1 FROM pragma_table_info('activity_entries')
             WHERE name = 'challenge_id'",
            &[],
            |_| Ok(()),
        )?
        .is_some();
    if !has_column {
        tx.execute_batch("ALTER TABLE activity_entries ADD COLUMN challenge_id TEXT;")?;
    }
    tx.commit()
}

/// `SQLite` primary result code for corrupt data (`SQLITE_CORRUPT`).
const SQLITE_CORRUPT: i32 = 11;

const fn corrupt(message: String) -> Error {
    Error {
        code: ErrorCode(SQLITE_CORRUPT),
        message,
    }
}

/// Decodes the legacy concatenated big-endian `u64` blob.
///
/// A length that is not a multiple of eight indicates corruption, so the
/// migration fails and the disposable cache is rebuilt rather than silently
/// dropping ids.
fn decode_legacy_issuer_schema_ids(bytes: &[u8]) -> DbResult<Vec<i64>> {
    let (chunks, remainder) = bytes.as_chunks::<8>();
    if !remainder.is_empty() {
        return Err(corrupt(format!(
            "invalid issuer_schema_ids blob length: {}",
            bytes.len()
        )));
    }

    Ok(chunks
        .iter()
        .map(|chunk| i64::from_be_bytes(*chunk))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::cache::activity;
    use crate::storage::types::ActivityQuery;

    #[test]
    fn challenge_id_migration_preserves_v4_history_and_resumes_after_interruption() {
        let conn = Connection::open(":memory:", false).expect("open database");
        conn.execute_batch(
            "CREATE TABLE cache_meta (
                schema_version INTEGER NOT NULL, created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
             );
             INSERT INTO cache_meta VALUES (4, 1000, 1000);
             CREATE TABLE cache_entries (
                key_bytes BLOB PRIMARY KEY, value_bytes BLOB NOT NULL,
                inserted_at INTEGER NOT NULL, expires_at INTEGER NOT NULL
             );
             CREATE TABLE activity_entries (
                entry_id INTEGER PRIMARY KEY, client_id TEXT NOT NULL,
                protocol INTEGER NOT NULL, created_at INTEGER NOT NULL,
                outcome TEXT NOT NULL, rp_id INTEGER NOT NULL,
                app_identifier TEXT NOT NULL, failure_reason TEXT NOT NULL
             );
             CREATE TABLE activity_issuer_schema_ids (
                entry_id INTEGER NOT NULL REFERENCES activity_entries(entry_id) ON DELETE CASCADE,
                issuer_schema_id INTEGER NOT NULL, PRIMARY KEY (entry_id, issuer_schema_id)
             );
             INSERT INTO activity_entries VALUES (7, 'session', 4, 1000, 'completed', 42, 'app_test', '');
             INSERT INTO activity_issuer_schema_ids VALUES (7, 10);",
        ).expect("seed frozen v4 schema");

        ensure_schema(&conn).expect("migrate v4");
        let entries = activity::list(&conn, &ActivityQuery::new(), 10, 0)
            .expect("read migrated history");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id, Some(7));
        assert_eq!(entries[0].client_id, "session");
        assert_eq!(entries[0].issuer_schema_ids, vec![10]);
        assert_eq!(entries[0].challenge_id, None);

        conn.execute_batch(
            "UPDATE activity_entries SET challenge_id = 'challenge';
             UPDATE cache_meta SET schema_version = 4;",
        )
        .expect("simulate a missing version stamp after adding the column");
        ensure_schema(&conn).expect("resume migration");
        ensure_schema(&conn).expect("reopen current schema");
        let entries =
            activity::list(&conn, &ActivityQuery::new(), 10, 0).expect("read history");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id, Some(7));
        assert_eq!(entries[0].challenge_id.as_deref(), Some("challenge"));
    }
}
