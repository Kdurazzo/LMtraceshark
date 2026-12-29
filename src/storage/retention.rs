// Copyright 2026 Ken@Durazzo.us
// SPDX-License-Identifier: Apache-2.0

//! Retention & Cold-Tier Archival Compaction.
//!
//! Balances bounded local disk footprint with cryptographic tamper-evidence:
//! 1. **Hot SQLite Cache Compaction**: Prunes old rows from the derived SQLite hot index
//!    (`index.db`) beyond `hot_days` or `max_hot_records`, checkpoints WAL, and runs `VACUUM`.
//! 2. **Cold-Tier Segment Archival & Signed Continuity Anchor**: Before retiring any completed
//!    local `.tslog` segment, archives it to remote S3/WORM cold storage (unless explicitly
//!    overridden with `allow_local_prune_without_s3`), writes an Ed25519-signed
//!    `ledger/anchor.json` pinning `(retired_up_to_seq, retired_head_hash, archived_segments)`,
//!    and removes only the archived cold segments—never the active hot segment!

use crate::config::{RemoteConfig, RetentionConfig};
use crate::storage::ledger::ColdTierAnchor;
use crate::storage::{remote, TraceStore};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::fs;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetentionStatus {
    pub hot_days: u64,
    pub max_hot_records: u64,
    pub compact_interval_secs: u64,
    pub archive_to_s3: bool,
    pub prune_archived_segments: bool,
    pub s3_ready_for_cold_tier: bool,
    pub hot_indexed_records: u64,
    pub local_segment_count: usize,
    pub local_ledger_bytes: u64,
    pub sqlite_index_bytes: u64,
    pub cold_anchor: Option<ColdTierAnchor>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompactionReport {
    pub executed_at: DateTime<Utc>,
    pub hot_rows_pruned: u64,
    pub sqlite_bytes_before: u64,
    pub sqlite_bytes_after: u64,
    pub archived_to_s3: bool,
    pub cold_segments_retired: Vec<String>,
    pub cold_anchor: Option<ColdTierAnchor>,
    pub notes: Vec<String>,
}

pub fn get_retention_status(
    store: &TraceStore,
    ret_cfg: &RetentionConfig,
    remote_cfg: &RemoteConfig,
) -> Result<RetentionStatus, String> {
    let segs = store.segment_files().map_err(|e| e.to_string())?;
    let mut local_ledger_bytes = 0u64;
    for (_, path) in &segs {
        if let Ok(meta) = fs::metadata(path) {
            local_ledger_bytes += meta.len();
        }
    }
    let sqlite_index_bytes = store.sqlite_file_bytes();
    let hot_indexed_records = store.count().map_err(|e| e.to_string())?;
    let cold_anchor = store.load_cold_anchor().map_err(|e| e.to_string())?;

    Ok(RetentionStatus {
        hot_days: ret_cfg.hot_days,
        max_hot_records: ret_cfg.max_hot_records,
        compact_interval_secs: ret_cfg.compact_interval_secs,
        archive_to_s3: ret_cfg.archive_to_s3,
        prune_archived_segments: ret_cfg.prune_archived_segments,
        s3_ready_for_cold_tier: remote_cfg.s3_configured(),
        hot_indexed_records,
        local_segment_count: segs.len(),
        local_ledger_bytes,
        sqlite_index_bytes,
        cold_anchor,
    })
}

/// Execute one retention & cold-tier compaction cycle safely.
pub async fn run_compaction(
    client: &reqwest::Client,
    store: &TraceStore,
    ret_cfg: &RetentionConfig,
    remote_cfg: &RemoteConfig,
) -> Result<CompactionReport, String> {
    if store.is_read_only() {
        return Err("Compaction is disabled in read-only local mirror mode".to_string());
    }

    let mut notes = Vec::new();
    let sqlite_bytes_before = store.sqlite_file_bytes();
    let mut archived_to_s3 = false;

    // 1. Archive immutable segments to remote S3/WORM cold tier first if enabled & configured
    if ret_cfg.archive_to_s3 && remote_cfg.s3_configured() {
        let sync = remote::push_to_s3(client, store, remote_cfg).await?;
        archived_to_s3 = true;
        notes.push(format!(
            "Archived {} segment(s) up to seq #{} to cold S3 backend {}",
            sync.segments_transferred, sync.head_seq, sync.backend
        ));
    } else if ret_cfg.archive_to_s3 {
        notes.push(
            "Remote S3 not configured; skipping cold-tier S3 archival (local immutable segments preserved)"
                .to_string(),
        );
    }

    // 2. Compact derived hot SQLite cache (prunes rows older than hot_days or exceeding max_hot_records)
    let cutoff_ms = if ret_cfg.hot_days > 0 {
        Some((Utc::now() - Duration::days(ret_cfg.hot_days as i64)).timestamp_millis())
    } else {
        None
    };
    let max_rows = if ret_cfg.max_hot_records > 0 {
        Some(ret_cfg.max_hot_records)
    } else {
        None
    };

    let hot_rows_pruned = store
        .compact_hot_index(cutoff_ms, max_rows)
        .map_err(|e| e.to_string())?;
    let sqlite_bytes_after = store.sqlite_file_bytes();

    // 3. Optionally retire completed local cold `.tslog` segments (NEVER the active hot segment!)
    //    and write an Ed25519-signed Cold-Tier Continuity Anchor so `verify` remains unbroken.
    let mut cold_segments_retired = Vec::new();
    let mut cold_anchor = store.load_cold_anchor().map_err(|e| e.to_string())?;

    if ret_cfg.prune_archived_segments {
        let safe_to_prune = archived_to_s3 || ret_cfg.allow_local_prune_without_s3;
        if !safe_to_prune {
            notes.push(
                "Refused pruning local .tslog segments because remote S3 archival did not succeed (safety guard)"
                    .to_string(),
            );
        } else {
            let backend_label = if archived_to_s3 {
                format!(
                    "s3://{}/{}",
                    remote_cfg.s3_bucket.as_deref().unwrap_or(""),
                    remote_cfg.s3_prefix
                )
            } else {
                "local-pruned-without-s3".to_string()
            };
            let (retired, anchor) = store
                .retire_cold_segments(cutoff_ms, &backend_label)
                .map_err(|e| e.to_string())?;
            cold_segments_retired = retired;
            if anchor.is_some() {
                cold_anchor = anchor;
            }
            if !cold_segments_retired.is_empty() {
                notes.push(format!(
                    "Retired {} cold segment(s) with Ed25519-signed Cold-Tier Anchor",
                    cold_segments_retired.len()
                ));
            }
        }
    }

    Ok(CompactionReport {
        executed_at: Utc::now(),
        hot_rows_pruned,
        sqlite_bytes_before,
        sqlite_bytes_after,
        archived_to_s3,
        cold_segments_retired,
        cold_anchor,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::demo;

    #[tokio::test]
    async fn compacts_hot_sqlite_index_while_refusing_unarchived_segment_prune() {
        let dir = tempfile::tempdir().unwrap();
        let store = TraceStore::open(dir.path(), true, false, false).unwrap();
        for f in demo::generate_demo_frames() {
            store.append_frame(f).unwrap();
        }
        assert_eq!(store.count().unwrap(), 11);

        let ret_cfg = RetentionConfig {
            hot_days: 0,
            max_hot_records: 5,
            compact_interval_secs: 0,
            archive_to_s3: true,
            prune_archived_segments: true,
            allow_local_prune_without_s3: false,
        };
        let remote_cfg = RemoteConfig::default(); // No S3 configured
        let client = reqwest::Client::new();

        let report = run_compaction(&client, &store, &ret_cfg, &remote_cfg)
            .await
            .unwrap();
        // Hot SQLite cache compacted from 11 -> 5 rows
        assert_eq!(report.hot_rows_pruned, 6);
        assert_eq!(store.count().unwrap(), 5);
        // Safety guard refused pruning local .tslog segments without verified S3 archival
        assert!(report.cold_segments_retired.is_empty());
        assert!(report
            .notes
            .iter()
            .any(|n| n.contains("Refused pruning local .tslog segments")));
        // Immutable ledger still intact & cryptographically valid for all 11 records
        let verify = store.verify_ledger().unwrap();
        assert!(verify.valid);
        assert_eq!(verify.verified_records, 11);
    }
}
