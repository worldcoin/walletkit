use std::collections::BTreeSet;

use crate::storage::error::{StorageError, StorageResult};
use crate::storage::types::{
    ActivityEntry, ActivityMetadata, ActivityOutcome, ActivityQuery, ProtocolVersion,
};
use crate::storage::ActivityFailureReason;
use walletkit_sqlite::{params, Connection, Row, StepResult, Transaction, Value};

use super::util::{map_db_err, to_i64, to_u64};

pub(super) fn record(
    conn: &Connection,
    entry: &ActivityEntry,
    now: u64,
) -> StorageResult<u64> {
    match (entry.outcome, entry.failure_reason) {
        (ActivityOutcome::Failed, None) => {
            return Err(StorageError::ActivityInvalidRecord(
                "failure_reason must be present when outcome is Failed".to_string(),
            ));
        }
        (outcome, Some(_)) if outcome != ActivityOutcome::Failed => {
            return Err(StorageError::ActivityInvalidRecord(
                "failure_reason must be absent unless outcome is Failed".to_string(),
            ));
        }
        _ => {}
    }

    let now_i64 = to_i64(now, "now")?;
    let tx = conn
        .transaction_immediate()
        .map_err(|err| map_db_err(&err))?;

    let entry_id = tx
        .query_row(
            "INSERT INTO activity_entries (
                client_id, protocol, created_at,
                outcome, rp_id, app_identifier, failure_reason, challenge_id
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
            RETURNING entry_id",
            params![
                entry.client_id.as_str(),
                entry.protocol.as_i64(),
                now_i64,
                entry.outcome.to_string(),
                entry.rp_id.cast_signed(),
                entry.app_identifier.as_str(),
                entry
                    .failure_reason
                    .map(|v| v.to_string())
                    .unwrap_or_default(),
                entry.challenge_id.clone().map_or(Value::Null, Value::Text),
            ],
            |stmt| Ok(stmt.column_i64(0)),
        )
        .map_err(|err| map_db_err(&err))?;

    for issuer_schema_id in &entry.issuer_schema_ids {
        tx.execute(
            "INSERT OR IGNORE INTO activity_issuer_schema_ids (entry_id, issuer_schema_id)
             VALUES (?1, ?2)",
            params![entry_id, issuer_schema_id.cast_signed()],
        )
        .map_err(|err| map_db_err(&err))?;
    }

    tx.commit().map_err(|err| map_db_err(&err))?;

    to_u64(entry_id, "entry_id")
}

/// Lists activity entries, most recent first.
///
/// Rows that cannot be read are skipped and do not count towards `offset` or
/// `limit`. [`prune_corrupted`] removes them.
pub(super) fn list(
    conn: &Connection,
    query: &ActivityQuery,
    limit: u32,
    offset: u32,
) -> StorageResult<Vec<ActivityEntry>> {
    let issuer_schema_ids = query
        .issuer_schema_ids
        .as_ref()
        .map(encode_issuer_schema_ids);

    let sql = if issuer_schema_ids.is_some() {
        format!(
            "{SELECT_ACTIVITY_ENTRIES}
             WHERE e.entry_id IN (
                 SELECT entry_id FROM activity_issuer_schema_ids
                 WHERE issuer_schema_id IN (SELECT value FROM json_each(?1))
             )
             ORDER BY e.created_at DESC, e.entry_id DESC"
        )
    } else {
        format!(
            "{SELECT_ACTIVITY_ENTRIES}
             ORDER BY e.created_at DESC, e.entry_id DESC"
        )
    };

    let mut stmt = conn.prepare(&sql).map_err(|err| map_db_err(&err))?;

    if let Some(issuer_schema_ids) = issuer_schema_ids {
        stmt.bind_values(params![issuer_schema_ids])
            .map_err(|err| map_db_err(&err))?;
    }

    let mut entries = Vec::new();
    let mut skipped = 0;

    while entries.len() < limit as usize {
        let StepResult::Row(row) = stmt.step().map_err(|err| map_db_err(&err))? else {
            break;
        };

        match map_entry(&row) {
            Ok(_) if skipped < offset => skipped += 1,
            Ok(entry) => entries.push(entry),
            Err(err) => tracing::warn!(
                "skipping unreadable activity entry {}: {err}",
                row.column_i64(0)
            ),
        }
    }

    Ok(entries)
}

/// Deletes every activity entry that cannot be read and returns how many were
/// deleted.
///
/// This includes entries written by a newer version with values this version
/// does not recognize.
pub(super) fn prune_corrupted(conn: &Connection) -> StorageResult<u64> {
    let tx = conn
        .transaction_immediate()
        .map_err(|err| map_db_err(&err))?;

    let mut stmt = tx
        .prepare(SELECT_ACTIVITY_ENTRIES)
        .map_err(|err| map_db_err(&err))?;

    let mut corrupted_entry_ids = Vec::new();

    while let StepResult::Row(row) = stmt.step().map_err(|err| map_db_err(&err))? {
        let Err(err) = map_entry(&row) else {
            continue;
        };

        let entry_id = row.column_i64(0);
        if entry_id < 0 {
            tracing::warn!("cannot prune unreadable activity entry {entry_id}: {err}");
        } else {
            corrupted_entry_ids.push(Value::Integer(entry_id));
        }
    }

    drop(stmt);

    let deleted = delete_within(&tx, &corrupted_entry_ids)?;
    tx.commit().map_err(|err| map_db_err(&err))?;

    Ok(deleted)
}

/// Returns aggregate activity metadata.
pub(super) fn metadata(conn: &Connection) -> StorageResult<ActivityMetadata> {
    let total_count = conn
        .query_row("SELECT COUNT(*) FROM activity_entries", &[], |stmt| {
            Ok(stmt.column_i64(0))
        })
        .map_err(|err| map_db_err(&err))?;

    Ok(ActivityMetadata {
        total_count: to_u64(total_count, "total_count")?,
    })
}

/// Deletes the provided `entry_ids` and returns the count of the deleted entries.
pub(super) fn delete(conn: &Connection, entry_ids: &[u64]) -> StorageResult<u64> {
    if entry_ids.is_empty() {
        return Ok(0);
    }

    let values = entry_ids
        .iter()
        .copied()
        .map(|id| to_i64(id, "entry_id").map(Value::Integer))
        .collect::<StorageResult<Vec<_>>>()?;

    let tx = conn
        .transaction_immediate()
        .map_err(|err| map_db_err(&err))?;

    let deleted = delete_within(&tx, &values)?;
    tx.commit().map_err(|err| map_db_err(&err))?;

    Ok(deleted)
}

fn delete_within(tx: &Transaction<'_>, entry_ids: &[Value]) -> StorageResult<u64> {
    let mut deleted = 0;
    for batch in entry_ids.chunks(MAX_IDS_PER_DELETE) {
        let placeholders = vec!["?"; batch.len()].join(", ");
        let sql =
            format!("DELETE FROM activity_entries WHERE entry_id IN ({placeholders})");

        deleted += tx.execute(&sql, batch).map_err(|err| map_db_err(&err))?;
    }

    Ok(deleted as u64)
}

pub(super) fn clear(conn: &Connection) -> StorageResult<u64> {
    let deleted = conn
        .execute("DELETE FROM activity_entries", &[])
        .map_err(|err| map_db_err(&err))?;

    Ok(deleted as u64)
}

const MAX_IDS_PER_DELETE: usize = 1000;

/// The columns of an activity entry, with its issuer schema ids reassembled in
/// a normalized order.
const SELECT_ACTIVITY_ENTRIES: &str =
    "SELECT e.entry_id, e.client_id, e.protocol, e.created_at, e.outcome,
            e.rp_id, e.app_identifier, e.failure_reason,
            (SELECT GROUP_CONCAT(s.issuer_schema_id)
             FROM activity_issuer_schema_ids s
             WHERE s.entry_id = e.entry_id), e.challenge_id
     FROM activity_entries e";

fn encode_issuer_schema_ids(issuer_schema_ids: &BTreeSet<u64>) -> String {
    let ids = issuer_schema_ids
        .iter()
        .map(|id| id.cast_signed().to_string())
        .collect::<Vec<_>>()
        .join(",");
    format!("[{ids}]")
}

/// Parses the reassembled issuer schema ids.
///
/// The ids are a set: the result is sorted ascending and duplicates are
/// dropped.
fn decode_issuer_schema_ids(joined: &str) -> StorageResult<Vec<u64>> {
    if joined.is_empty() {
        return Ok(Vec::new());
    }

    let mut ids = joined
        .split(',')
        .map(|value| {
            value.parse::<i64>().map(i64::cast_unsigned).map_err(|_| {
                StorageError::ActivityDb(format!("invalid issuer_schema_id: {value}"))
            })
        })
        .collect::<StorageResult<Vec<_>>>()?;

    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}

fn map_entry(row: &Row<'_, '_>) -> StorageResult<ActivityEntry> {
    let id = to_u64(row.column_i64(0), "entry_id")?;
    let client_id = row.column_text(1);
    let protocol = ProtocolVersion::try_from(row.column_i64(2))?;
    let timestamp = to_u64(row.column_i64(3), "created_at")?;
    let outcome_text = row.column_text(4);
    let outcome: ActivityOutcome = outcome_text.parse().map_err(|_| {
        StorageError::ActivityDb(format!("invalid outcome: {outcome_text}"))
    })?;
    let rp_id = row.column_i64(5).cast_unsigned();
    let app_identifier = row.column_text(6);
    let failure_reason_text = row.column_text(7);
    let issuer_schema_ids = decode_issuer_schema_ids(&row.column_text(8))?;

    let failure_reason = if failure_reason_text.is_empty() {
        None
    } else {
        Some(
            failure_reason_text
                .parse::<ActivityFailureReason>()
                .map_err(|_| {
                    StorageError::ActivityDb("invalid failure_reason in db".to_string())
                })?,
        )
    };

    Ok(ActivityEntry {
        id: Some(id),
        client_id,
        protocol,
        timestamp: Some(timestamp),
        outcome,
        rp_id,
        app_identifier,
        issuer_schema_ids,
        failure_reason,
        challenge_id: (!row.is_column_null(9)).then(|| row.column_text(9)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::cache::CacheDb;
    use secrecy::SecretBox;
    use std::collections::HashSet;
    use std::fs;
    use std::path::{Path, PathBuf};
    use uuid::Uuid;

    fn temp_cache_path() -> PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "walletkit-cache-activity-{}.sqlite",
            Uuid::new_v4()
        ));
        path
    }

    fn cleanup_cache_files(path: &Path) {
        let _ = fs::remove_file(path);
        let _ = fs::remove_file(path.with_extension("sqlite-wal"));
        let _ = fs::remove_file(path.with_extension("sqlite-shm"));
    }

    fn sample_entry() -> ActivityEntry {
        ActivityEntry {
            id: None,
            rp_id: 1,
            app_identifier: "app_test".to_string(),
            client_id: "request-uuid-1".to_string(),
            protocol: ProtocolVersion::V3,
            timestamp: None,
            issuer_schema_ids: vec![10],
            outcome: ActivityOutcome::Completed,
            failure_reason: None,
            challenge_id: None,
        }
    }

    #[test]
    fn test_challenge_ids_survive_reopen_and_follow_activity_deletion() {
        let path = temp_cache_path();
        let key = SecretBox::init_with(|| [0x43u8; 32]);
        let db = CacheDb::new(&path, &key).expect("create cache");
        let entry = ActivityEntry {
            challenge_id: Some("diagnostic-'challenge-α".to_string()),
            ..sample_entry()
        };
        assert!(!format!("{entry:?}").contains("diagnostic-"));
        let id = db.record_activity(&entry, 1000).expect("record challenge");
        db.record_activity(&sample_entry(), 1001)
            .expect("record without challenge");
        drop(db);

        let db = CacheDb::new(&path, &key).expect("reopen cache");
        let entries = db
            .list_activities(&ActivityQuery::new(), 10, 0)
            .expect("list");
        assert_eq!(entries[0].challenge_id, None);
        assert_eq!(entries[1].challenge_id, entry.challenge_id);

        assert_eq!(db.delete_activities(&[id]).expect("delete challenge"), 1);
        let entries = db
            .list_activities(&ActivityQuery::new(), 10, 0)
            .expect("list");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].challenge_id, None);

        db.record_activity(&entry, 1002)
            .expect("record challenge again");
        assert_eq!(db.clear_activities().expect("clear history"), 2);
        db.record_activity(&sample_entry(), 1003)
            .expect("record after clear");
        let entries = db
            .list_activities(&ActivityQuery::new(), 10, 0)
            .expect("list");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].challenge_id, None);
        drop(db);
        cleanup_cache_files(&path);
    }

    #[test]
    fn test_record_and_list_activity() {
        let path = temp_cache_path();
        let key = SecretBox::init_with(|| [0x42u8; 32]);
        let db = CacheDb::new(&path, &key).expect("create cache");

        let entry_id = db
            .record_activity(&sample_entry(), 1000)
            .expect("record activity");

        let entries = db
            .list_activities(&ActivityQuery::new(), 10, 0)
            .expect("list activities");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id, Some(entry_id));
        assert_eq!(entries[0].outcome, ActivityOutcome::Completed);
        assert_eq!(entries[0].issuer_schema_ids.len(), 1);

        cleanup_cache_files(&path);
    }

    #[test]
    fn test_clear_activities_removes_issuer_schema_associations() {
        let path = temp_cache_path();
        let key = SecretBox::init_with(|| [0x08u8; 32]);
        let db = CacheDb::new(&path, &key).expect("create cache");

        db.record_activity(&sample_entry(), 1000)
            .expect("record activity");
        db.clear_activities().expect("clear activities");
        drop(db);

        let conn = walletkit_sqlite::cipher::open_encrypted(&path, &key)
            .expect("open raw connection");
        let associations = conn
            .query_row(
                "SELECT COUNT(*) FROM activity_issuer_schema_ids",
                &[],
                |stmt| Ok(stmt.column_i64(0)),
            )
            .expect("count associations");
        drop(conn);

        assert_eq!(
            associations, 0,
            "clearing activity must cascade to issuer-schema associations"
        );

        cleanup_cache_files(&path);
    }

    #[test]
    fn test_list_activities_filters_by_issuer_schema_id() {
        let path = temp_cache_path();
        let key = SecretBox::init_with(|| [0x04u8; 32]);
        let db = CacheDb::new(&path, &key).expect("create cache");

        let with_schemas = |ids: Vec<u64>| ActivityEntry {
            issuer_schema_ids: ids,
            ..sample_entry()
        };

        db.record_activity(&with_schemas(vec![10]), 1000)
            .expect("record");
        db.record_activity(&with_schemas(vec![20]), 1001)
            .expect("record");
        db.record_activity(&with_schemas(vec![10, 20]), 1002)
            .expect("record");
        db.record_activity(&with_schemas(vec![]), 1003)
            .expect("record");

        let schema_10 = db
            .list_activities(
                &ActivityQuery::new().with_issuer_schema_ids(HashSet::from([10])),
                10,
                0,
            )
            .expect("list filtered");
        assert_eq!(schema_10.len(), 2);
        assert!(schema_10.iter().all(|e| e.issuer_schema_ids.contains(&10)));

        let schema_20 = db
            .list_activities(
                &ActivityQuery::new().with_issuer_schema_ids(HashSet::from([20])),
                10,
                0,
            )
            .expect("list filtered");
        assert_eq!(schema_20.len(), 2);

        let schema_30 = db
            .list_activities(
                &ActivityQuery::new().with_issuer_schema_ids(HashSet::from([30])),
                10,
                0,
            )
            .expect("list filtered");
        assert!(schema_30.is_empty());

        let all = db
            .list_activities(&ActivityQuery::new(), 10, 0)
            .expect("list all");
        assert_eq!(all.len(), 4, "an unset filter returns every entry");

        cleanup_cache_files(&path);
    }

    #[test]
    fn test_list_activities_filters_by_multiple_issuer_schema_ids() {
        let path = temp_cache_path();
        let key = SecretBox::init_with(|| [0x0Bu8; 32]);
        let db = CacheDb::new(&path, &key).expect("create cache");

        let with_schemas = |ids: Vec<u64>| ActivityEntry {
            issuer_schema_ids: ids,
            ..sample_entry()
        };

        let only_10 = db
            .record_activity(&with_schemas(vec![10]), 1000)
            .expect("record");
        let only_20 = db
            .record_activity(&with_schemas(vec![20]), 1001)
            .expect("record");
        let both = db
            .record_activity(&with_schemas(vec![10, 20]), 1002)
            .expect("record");

        db.record_activity(&with_schemas(vec![30]), 1003)
            .expect("record");

        db.record_activity(&with_schemas(vec![]), 1004)
            .expect("record");

        let ids = |entries: Vec<ActivityEntry>| {
            entries.into_iter().map(|e| e.id).collect::<Vec<_>>()
        };

        let filtered = db
            .list_activities(
                &ActivityQuery::new().with_issuer_schema_ids(HashSet::from([20, 10])),
                10,
                0,
            )
            .expect("list filtered");

        assert_eq!(
            ids(filtered),
            vec![Some(both), Some(only_20), Some(only_10)],
            "an entry matching several ids is returned once, most recent first"
        );

        let first_page = db
            .list_activities(
                &ActivityQuery::new().with_issuer_schema_ids(HashSet::from([10, 20])),
                2,
                0,
            )
            .expect("list first page");

        let second_page = db
            .list_activities(
                &ActivityQuery::new().with_issuer_schema_ids(HashSet::from([10, 20])),
                2,
                2,
            )
            .expect("list second page");

        assert_eq!(ids(first_page), vec![Some(both), Some(only_20)]);
        assert_eq!(ids(second_page), vec![Some(only_10)]);

        let none = db
            .list_activities(
                &ActivityQuery::new().with_issuer_schema_ids(HashSet::new()),
                10,
                0,
            )
            .expect("list empty filter");

        assert!(none.is_empty(), "an empty id set matches no entries");

        cleanup_cache_files(&path);
    }

    #[test]
    fn test_issuer_schema_ids_are_a_set() {
        let path = temp_cache_path();
        let key = SecretBox::init_with(|| [0x0Au8; 32]);
        let db = CacheDb::new(&path, &key).expect("create cache");

        let entry = ActivityEntry {
            issuer_schema_ids: vec![20, 10, 10],
            ..sample_entry()
        };
        db.record_activity(&entry, 1000).expect("record activity");

        let entries = db
            .list_activities(&ActivityQuery::new(), 10, 0)
            .expect("list all");
        assert_eq!(entries[0].issuer_schema_ids, vec![10, 20]);

        let filtered = db
            .list_activities(
                &ActivityQuery::new().with_issuer_schema_ids(HashSet::from([10])),
                10,
                0,
            )
            .expect("list filtered");
        assert_eq!(filtered.len(), 1);

        cleanup_cache_files(&path);
    }

    #[test]
    fn test_issuer_schema_id_above_i64_max_round_trips() {
        let path = temp_cache_path();
        let key = SecretBox::init_with(|| [0x09u8; 32]);
        let db = CacheDb::new(&path, &key).expect("create cache");

        let entry = ActivityEntry {
            issuer_schema_ids: vec![u64::MAX],
            ..sample_entry()
        };
        db.record_activity(&entry, 1000).expect("record activity");

        let entries = db
            .list_activities(
                &ActivityQuery::new().with_issuer_schema_ids(HashSet::from([u64::MAX])),
                10,
                0,
            )
            .expect("list filtered");

        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].issuer_schema_ids, vec![u64::MAX]);

        cleanup_cache_files(&path);
    }

    #[test]
    fn test_record_activity_failed_requires_failure_reason() {
        let path = temp_cache_path();
        let key = SecretBox::init_with(|| [0x02u8; 32]);
        let db = CacheDb::new(&path, &key).expect("create cache");

        let entry = ActivityEntry {
            outcome: ActivityOutcome::Failed,
            failure_reason: None,
            ..sample_entry()
        };

        let err = db
            .record_activity(&entry, 1000)
            .expect_err("Failed without failure_reason should be rejected");

        assert!(matches!(err, StorageError::ActivityInvalidRecord(_)));

        cleanup_cache_files(&path);
    }

    #[test]
    fn test_record_activity_rejects_failure_reason_without_failed_outcome() {
        let path = temp_cache_path();
        let key = SecretBox::init_with(|| [0x03u8; 32]);
        let db = CacheDb::new(&path, &key).expect("create cache");

        let entry = ActivityEntry {
            outcome: ActivityOutcome::Completed,
            failure_reason: Some(ActivityFailureReason::NetworkError),
            ..sample_entry()
        };

        let err = db
            .record_activity(&entry, 1000)
            .expect_err("failure_reason without Failed outcome should be rejected");

        assert!(matches!(err, StorageError::ActivityInvalidRecord(_)));

        cleanup_cache_files(&path);
    }

    #[test]
    fn test_list_activities_paginates_with_offset() {
        let path = temp_cache_path();
        let key = SecretBox::init_with(|| [0x05u8; 32]);
        let db = CacheDb::new(&path, &key).expect("create cache");

        for i in 0..5u64 {
            db.record_activity(&sample_entry(), 1000 + i)
                .expect("record activity");
        }

        let page1 = db
            .list_activities(&ActivityQuery::new(), 2, 0)
            .expect("list page 1");
        let page2 = db
            .list_activities(&ActivityQuery::new(), 2, 2)
            .expect("list page 2");
        let page3 = db
            .list_activities(&ActivityQuery::new(), 2, 4)
            .expect("list page 3");

        assert_eq!(page1.len(), 2);
        assert_eq!(page2.len(), 2);
        assert_eq!(page3.len(), 1);

        assert_eq!(page1[0].timestamp, Some(1004));
        assert_eq!(page1[1].timestamp, Some(1003));
        assert_eq!(page2[0].timestamp, Some(1002));
        assert_eq!(page3[0].timestamp, Some(1000));

        cleanup_cache_files(&path);
    }

    fn corrupt_outcome(path: &Path, key: &SecretBox<[u8; 32]>, entry_id: u64) {
        let conn = walletkit_sqlite::cipher::open_encrypted(path, key)
            .expect("open raw connection");

        conn.execute(
            "UPDATE activity_entries SET outcome = 'bogus' WHERE entry_id = ?1",
            params![entry_id.cast_signed()],
        )
        .expect("corrupt entry");
    }

    #[test]
    fn test_list_activities_skips_corrupted_entries_without_deleting_them() {
        let path = temp_cache_path();
        let key = SecretBox::init_with(|| [0x0Eu8; 32]);
        let db = CacheDb::new(&path, &key).expect("create cache");

        let first = db
            .record_activity(&sample_entry(), 1000)
            .expect("record activity");
        let corrupted = db
            .record_activity(&sample_entry(), 1001)
            .expect("record activity");
        let last = db
            .record_activity(&sample_entry(), 1002)
            .expect("record activity");

        drop(db);

        corrupt_outcome(&path, &key, corrupted);

        let db = CacheDb::new(&path, &key).expect("reopen cache");
        let entries = db
            .list_activities(&ActivityQuery::new(), 10, 0)
            .expect("a corrupted entry must not fail the whole listing");

        let ids: Vec<_> = entries.iter().filter_map(|e| e.id).collect();
        assert_eq!(ids, vec![last, first]);

        assert_eq!(
            db.activity_metadata().expect("metadata").total_count,
            3,
            "listing must not delete entries"
        );

        cleanup_cache_files(&path);
    }

    #[test]
    fn test_prune_corrupted_activities_deletes_only_corrupted_entries() {
        let path = temp_cache_path();
        let key = SecretBox::init_with(|| [0x11u8; 32]);
        let db = CacheDb::new(&path, &key).expect("create cache");

        let first = db
            .record_activity(&sample_entry(), 1000)
            .expect("record activity");
        let corrupted = db
            .record_activity(&sample_entry(), 1001)
            .expect("record activity");
        let last = db
            .record_activity(&sample_entry(), 1002)
            .expect("record activity");

        drop(db);

        corrupt_outcome(&path, &key, corrupted);

        let db = CacheDb::new(&path, &key).expect("reopen cache");
        assert_eq!(db.prune_corrupted_activities().expect("prune"), 1);
        assert_eq!(
            db.prune_corrupted_activities().expect("prune again"),
            0,
            "a second prune has nothing left to delete"
        );

        let ids: Vec<_> = db
            .list_activities(&ActivityQuery::new(), 10, 0)
            .expect("list activities")
            .iter()
            .filter_map(|e| e.id)
            .collect();
        assert_eq!(ids, vec![last, first]);
        assert_eq!(db.activity_metadata().expect("metadata").total_count, 2);

        drop(db);

        let conn = walletkit_sqlite::cipher::open_encrypted(&path, &key)
            .expect("open raw connection");

        let associations = conn
            .query_row(
                "SELECT COUNT(*) FROM activity_issuer_schema_ids WHERE entry_id = ?1",
                params![corrupted.cast_signed()],
                |stmt| Ok(stmt.column_i64(0)),
            )
            .expect("count associations");

        drop(conn);
        assert_eq!(associations, 0);

        cleanup_cache_files(&path);
    }

    #[test]
    fn test_list_activities_fills_page_after_skipping_corrupted_entries() {
        let path = temp_cache_path();
        let key = SecretBox::init_with(|| [0x0Fu8; 32]);
        let db = CacheDb::new(&path, &key).expect("create cache");

        let mut ids = Vec::new();
        for i in 0..5u64 {
            ids.push(
                db.record_activity(&sample_entry(), 1000 + i)
                    .expect("record activity"),
            );
        }

        drop(db);

        corrupt_outcome(&path, &key, ids[4]);
        corrupt_outcome(&path, &key, ids[2]);

        let db = CacheDb::new(&path, &key).expect("reopen cache");
        let page1 = db
            .list_activities(&ActivityQuery::new(), 2, 0)
            .expect("list page 1");

        let page2 = db
            .list_activities(&ActivityQuery::new(), 2, 2)
            .expect("list page 2");

        let timestamps = |page: &[ActivityEntry]| {
            page.iter().filter_map(|e| e.timestamp).collect::<Vec<_>>()
        };

        assert_eq!(timestamps(&page1), vec![1003, 1001]);
        assert_eq!(timestamps(&page2), vec![1000]);

        cleanup_cache_files(&path);
    }

    #[test]
    fn test_list_activities_skips_corrupted_entries_before_offset() {
        let path = temp_cache_path();
        let key = SecretBox::init_with(|| [0x10u8; 32]);
        let db = CacheDb::new(&path, &key).expect("create cache");

        let mut ids = Vec::new();
        for i in 0..5u64 {
            ids.push(
                db.record_activity(&sample_entry(), 1000 + i)
                    .expect("record activity"),
            );
        }

        drop(db);

        corrupt_outcome(&path, &key, ids[4]);

        let db = CacheDb::new(&path, &key).expect("reopen cache");
        let page2 = db
            .list_activities(&ActivityQuery::new(), 2, 2)
            .expect("list page 2");

        let page1 = db
            .list_activities(&ActivityQuery::new(), 2, 0)
            .expect("list page 1");

        let timestamps = |page: &[ActivityEntry]| {
            page.iter().filter_map(|e| e.timestamp).collect::<Vec<_>>()
        };

        assert_eq!(timestamps(&page2), vec![1001, 1000]);
        assert_eq!(timestamps(&page1), vec![1003, 1002]);

        cleanup_cache_files(&path);
    }

    #[test]
    fn test_activity_metadata_total_count() {
        let path = temp_cache_path();
        let key = SecretBox::init_with(|| [0x06u8; 32]);
        let db = CacheDb::new(&path, &key).expect("create cache");

        assert_eq!(db.activity_metadata().expect("metadata").total_count, 0);

        db.record_activity(&sample_entry(), 1000)
            .expect("record activity");
        db.record_activity(&sample_entry(), 1001)
            .expect("record activity");

        assert_eq!(db.activity_metadata().expect("metadata").total_count, 2);

        cleanup_cache_files(&path);
    }

    #[test]
    fn test_activity_delete_empty_ids() {
        let path = temp_cache_path();
        let key = SecretBox::init_with(|| [0x06u8; 32]);
        let db = CacheDb::new(&path, &key).expect("create cache");

        db.record_activity(&sample_entry(), 1000)
            .expect("record activity");

        assert_eq!(db.delete_activities(&[]).expect("delete activities"), 0);
        assert_eq!(db.activity_metadata().expect("metadata").total_count, 1);

        cleanup_cache_files(&path);
    }

    #[test]
    fn test_delete_activities_removes_only_given_ids() {
        let path = temp_cache_path();
        let key = SecretBox::init_with(|| [0x0Bu8; 32]);
        let db = CacheDb::new(&path, &key).expect("create cache");

        let first = db
            .record_activity(&sample_entry(), 1000)
            .expect("record activity");
        let second = db
            .record_activity(&sample_entry(), 1001)
            .expect("record activity");
        let third = db
            .record_activity(&sample_entry(), 1002)
            .expect("record activity");
        let deleted = db
            .delete_activities(&[first, third, third + 100])
            .expect("delete activities");

        assert_eq!(deleted, 2, "unknown ids are not counted");

        let remaining = db
            .list_activities(&ActivityQuery::new(), 10, 0)
            .expect("list activities");

        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].id, Some(second));

        cleanup_cache_files(&path);
    }

    #[test]
    fn test_delete_activities_spans_multiple_batches() {
        let path = temp_cache_path();
        let key = SecretBox::init_with(|| [0x0Eu8; 32]);
        let db = CacheDb::new(&path, &key).expect("create cache");

        let mut entry_ids = (0..=MAX_IDS_PER_DELETE as u64)
            .map(|i| {
                db.record_activity(&sample_entry(), 1000 + i)
                    .expect("record activity")
            })
            .collect::<Vec<_>>();
        let kept = entry_ids.pop().expect("at least one entry");
        let unknown = kept + 1;
        entry_ids.push(unknown);

        let deleted = db.delete_activities(&entry_ids).expect("delete activities");
        assert_eq!(deleted, MAX_IDS_PER_DELETE as u64);

        let remaining = db
            .list_activities(&ActivityQuery::new(), 10, 0)
            .expect("list activities");
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].id, Some(kept));

        cleanup_cache_files(&path);
    }

    #[test]
    fn test_delete_activities_removes_issuer_schema_associations() {
        let path = temp_cache_path();
        let key = SecretBox::init_with(|| [0x0Cu8; 32]);
        let db = CacheDb::new(&path, &key).expect("create cache");

        let with_schemas = |ids: Vec<u64>| ActivityEntry {
            issuer_schema_ids: ids,
            ..sample_entry()
        };

        let deleted_id = db
            .record_activity(&with_schemas(vec![10, 20]), 1000)
            .expect("record activity");

        let retained_id = db
            .record_activity(&with_schemas(vec![30]), 1001)
            .expect("record activity");

        db.delete_activities(&[deleted_id])
            .expect("delete activities");

        drop(db);

        let conn = walletkit_sqlite::cipher::open_encrypted(&path, &key)
            .expect("open raw connection");

        let mut stmt = conn
            .prepare(
                "SELECT entry_id, issuer_schema_id FROM activity_issuer_schema_ids",
            )
            .expect("prepare associations query");

        let mut associations = Vec::new();

        while let StepResult::Row(row) = stmt.step().expect("step associations") {
            associations.push((row.column_i64(0), row.column_i64(1)));
        }

        drop(stmt);
        drop(conn);

        assert_eq!(
            associations,
            vec![(
                i64::try_from(retained_id).expect("retained id fits in i64"),
                30
            )],
            "deleting an activity must cascade to only its issuer-schema associations"
        );

        cleanup_cache_files(&path);
    }

    #[test]
    fn test_delete_activities_rejects_id_above_i64_max_without_deleting() {
        let path = temp_cache_path();
        let key = SecretBox::init_with(|| [0x0Du8; 32]);
        let db = CacheDb::new(&path, &key).expect("create cache");

        let entry_id = db
            .record_activity(&sample_entry(), 1000)
            .expect("record activity");

        let err = db
            .delete_activities(&[entry_id, u64::MAX])
            .expect_err("an id above i64::MAX should be rejected");

        assert!(matches!(err, StorageError::CacheDb(_)));
        assert_eq!(
            db.activity_metadata().expect("metadata").total_count,
            1,
            "a rejected batch must not delete any entries"
        );

        cleanup_cache_files(&path);
    }

    #[test]
    fn test_activity_survives_cache_reopen() {
        let path = temp_cache_path();
        let key = SecretBox::init_with(|| [0x07u8; 32]);
        let db = CacheDb::new(&path, &key).expect("create cache");
        db.record_activity(&sample_entry(), 1000)
            .expect("record activity");
        drop(db);

        let db = CacheDb::new(&path, &key).expect("reopen cache");
        let entries = db
            .list_activities(&ActivityQuery::new(), 10, 0)
            .expect("list after reopen");
        assert_eq!(
            entries.len(),
            1,
            "activity history must survive a cache reopen"
        );

        cleanup_cache_files(&path);
    }
}
