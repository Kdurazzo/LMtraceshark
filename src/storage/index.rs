// Copyright 2026 Ken@Durazzo.us
// SPDX-License-Identifier: Apache-2.0

use crate::model::SealedRecord;
use crate::storage::ledger::ImmutableLedger;
use crate::storage::TraceFlowOverview;
use chrono::{DateTime, TimeZone, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Mutex;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum IndexError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Ledger error during reindex: {0}")]
    Ledger(#[from] crate::storage::ledger::LedgerError),
    #[error("Index lock poisoned")]
    LockPoisoned,
}

/// Derived SQLite search and flow index.
///
/// The immutable `.tslog` ledger is always the authoritative source of truth;
/// this index exists strictly for fast querying and can be deterministically rebuilt.
pub struct TraceIndex {
    db_path: std::path::PathBuf,
    conn: Mutex<Connection>,
}

impl TraceIndex {
    pub fn open(db_path: &Path) -> Result<Self, IndexError> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        let conn = Connection::open(db_path)?;
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA temp_store = MEMORY;
            CREATE TABLE IF NOT EXISTS traces (
                seq INTEGER PRIMARY KEY,
                frame_id TEXT NOT NULL UNIQUE,
                trace_id TEXT NOT NULL,
                span_id TEXT NOT NULL,
                timestamp_ms INTEGER NOT NULL,
                provider TEXT NOT NULL,
                model TEXT NOT NULL,
                dest_host TEXT NOT NULL,
                frame_kind TEXT NOT NULL,
                status TEXT NOT NULL,
                latency_ms INTEGER NOT NULL,
                tokens_total INTEGER NOT NULL,
                tokens_reasoning INTEGER NOT NULL,
                cost_usd REAL NOT NULL,
                agent_name TEXT NOT NULL,
                record_hash TEXT NOT NULL,
                record_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_traces_trace_id ON traces(trace_id, seq);
            CREATE INDEX IF NOT EXISTS idx_traces_timestamp ON traces(timestamp_ms DESC);
            CREATE INDEX IF NOT EXISTS idx_traces_provider_model ON traces(provider, model);
            "#,
        )?;
        Ok(Self {
            db_path: db_path.to_path_buf(),
            conn: Mutex::new(conn),
        })
    }

    pub fn file_bytes(&self) -> u64 {
        let mut total = std::fs::metadata(&self.db_path).map(|m| m.len()).unwrap_or(0);
        for suffix in ["-wal", "-shm"] {
            let mut p = self.db_path.as_os_str().to_os_string();
            p.push(suffix);
            total += std::fs::metadata(Path::new(&p)).map(|m| m.len()).unwrap_or(0);
        }
        total
    }

    /// Prune expired/excess rows from the derived hot SQLite index and reclaim disk space via
    /// WAL checkpoint + `VACUUM`. Never touches the immutable `.tslog` ledger segments.
    pub fn compact_hot_cache(
        &self,
        cutoff_ms: Option<i64>,
        max_rows: Option<u64>,
    ) -> Result<u64, IndexError> {
        let conn = self.conn.lock().map_err(|_| IndexError::LockPoisoned)?;
        let mut pruned = 0u64;

        if let Some(cut) = cutoff_ms {
            let n = conn.execute("DELETE FROM traces WHERE timestamp_ms < ?1", params![cut])?;
            pruned += n as u64;
        }

        if let Some(limit) = max_rows {
            if limit > 0 {
                let n = conn.execute(
                    r#"
                    DELETE FROM traces
                    WHERE seq NOT IN (
                        SELECT seq FROM traces ORDER BY seq DESC LIMIT ?1
                    )
                    "#,
                    params![limit as i64],
                )?;
                pruned += n as u64;
            }
        }

        if pruned > 0 {
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;");
        }
        Ok(pruned)
    }

    pub fn insert(&self, rec: &SealedRecord) -> Result<(), IndexError> {
        let conn = self.conn.lock().map_err(|_| IndexError::LockPoisoned)?;
        let json = serde_json::to_string(rec)?;
        let f = &rec.frame;
        conn.execute(
            r#"
            INSERT OR REPLACE INTO traces (
                seq, frame_id, trace_id, span_id, timestamp_ms,
                provider, model, dest_host, frame_kind, status,
                latency_ms, tokens_total, tokens_reasoning, cost_usd,
                agent_name, record_hash, record_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
            "#,
            params![
                rec.seq as i64,
                f.frame_id,
                f.trace_id,
                f.span_id,
                f.timestamp.timestamp_millis(),
                f.provider,
                f.model,
                f.dest_host,
                f.frame_kind.as_str(),
                f.status.as_str(),
                f.latency_ms as i64,
                f.tokens.total as i64,
                f.tokens.reasoning as i64,
                f.cost_usd,
                f.agent.agent_name,
                rec.record_hash,
                json,
            ],
        )?;
        Ok(())
    }

    pub fn max_seq(&self) -> Result<u64, IndexError> {
        let conn = self.conn.lock().map_err(|_| IndexError::LockPoisoned)?;
        let max: Option<i64> =
            conn.query_row("SELECT MAX(seq) FROM traces", [], |row| row.get(0))?;
        Ok(max.unwrap_or(0) as u64)
    }

    pub fn count(&self) -> Result<u64, IndexError> {
        let conn = self.conn.lock().map_err(|_| IndexError::LockPoisoned)?;
        let c: i64 = conn.query_row("SELECT COUNT(*) FROM traces", [], |row| row.get(0))?;
        Ok(c as u64)
    }

    pub fn get_by_seq(&self, seq: u64) -> Result<Option<SealedRecord>, IndexError> {
        let conn = self.conn.lock().map_err(|_| IndexError::LockPoisoned)?;
        let json: Option<String> = conn
            .query_row(
                "SELECT record_json FROM traces WHERE seq = ?1",
                params![seq as i64],
                |row| row.get(0),
            )
            .optional()?;
        match json {
            Some(raw) => Ok(Some(serde_json::from_str(&raw)?)),
            None => Ok(None),
        }
    }

    pub fn get_by_trace_id(&self, trace_id: &str) -> Result<Vec<SealedRecord>, IndexError> {
        let conn = self.conn.lock().map_err(|_| IndexError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "SELECT record_json FROM traces WHERE trace_id = ?1 ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map(params![trace_id], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    pub fn list_all(&self, limit: usize, offset: usize) -> Result<Vec<SealedRecord>, IndexError> {
        let conn = self.conn.lock().map_err(|_| IndexError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "SELECT record_json FROM traces ORDER BY seq ASC LIMIT ?1 OFFSET ?2",
        )?;
        let rows = stmt.query_map(params![limit as i64, offset as i64], |row| {
            row.get::<_, String>(0)
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    pub fn list_trace_flows(&self, limit: usize) -> Result<Vec<TraceFlowOverview>, IndexError> {
        let conn = self.conn.lock().map_err(|_| IndexError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            r#"
            SELECT
                trace_id,
                COUNT(*) AS frame_count,
                MIN(timestamp_ms) AS start_ms,
                MAX(timestamp_ms) AS end_ms,
                SUM(latency_ms) AS total_latency_ms,
                SUM(tokens_total) AS total_tokens,
                SUM(tokens_reasoning) AS reasoning_tokens,
                SUM(cost_usd) AS total_cost_usd,
                GROUP_CONCAT(DISTINCT provider) AS providers,
                GROUP_CONCAT(DISTINCT model) AS models,
                MAX(CASE WHEN status = 'error' OR status = 'rate_limited' THEN 1 ELSE 0 END) AS has_error
            FROM traces
            GROUP BY trace_id
            ORDER BY MAX(seq) DESC
            LIMIT ?1
            "#,
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            let trace_id: String = row.get(0)?;
            let frame_count: i64 = row.get(1)?;
            let start_ms: i64 = row.get(2)?;
            let end_ms: i64 = row.get(3)?;
            let total_latency_ms: i64 = row.get(4)?;
            let total_tokens: i64 = row.get(5)?;
            let reasoning_tokens: i64 = row.get(6)?;
            let total_cost_usd: f64 = row.get(7)?;
            let providers_csv: String = row.get::<_, Option<String>>(8)?.unwrap_or_default();
            let models_csv: String = row.get::<_, Option<String>>(9)?.unwrap_or_default();
            let has_error: i64 = row.get(10)?;

            let providers: Vec<String> = providers_csv
                .split(',')
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let models: Vec<String> = models_csv
                .split(',')
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();

            Ok(TraceFlowOverview {
                trace_id,
                frame_count: frame_count as u64,
                start_timestamp: ms_to_utc(start_ms),
                end_timestamp: ms_to_utc(end_ms),
                total_latency_ms: total_latency_ms as u64,
                total_tokens: total_tokens as u64,
                reasoning_tokens: reasoning_tokens as u64,
                total_cost_usd,
                providers,
                models,
                has_error: has_error != 0,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn rebuild_from_ledger(&self, ledger: &ImmutableLedger) -> Result<u64, IndexError> {
        let records = ledger.read_from_seq(1)?;
        let mut conn = self.conn.lock().map_err(|_| IndexError::LockPoisoned)?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM traces", [])?;
        let mut count = 0u64;
        {
            let mut stmt = tx.prepare(
                r#"
                INSERT INTO traces (
                    seq, frame_id, trace_id, span_id, timestamp_ms,
                    provider, model, dest_host, frame_kind, status,
                    latency_ms, tokens_total, tokens_reasoning, cost_usd,
                    agent_name, record_hash, record_json
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
                "#,
            )?;
            for rec in &records {
                let json = serde_json::to_string(rec)?;
                let f = &rec.frame;
                stmt.execute(params![
                    rec.seq as i64,
                    f.frame_id,
                    f.trace_id,
                    f.span_id,
                    f.timestamp.timestamp_millis(),
                    f.provider,
                    f.model,
                    f.dest_host,
                    f.frame_kind.as_str(),
                    f.status.as_str(),
                    f.latency_ms as i64,
                    f.tokens.total as i64,
                    f.tokens.reasoning as i64,
                    f.cost_usd,
                    f.agent.agent_name,
                    rec.record_hash,
                    json,
                ])?;
                count += 1;
            }
        }
        tx.commit()?;
        Ok(count)
    }
}

fn ms_to_utc(ms: i64) -> DateTime<Utc> {
    Utc.timestamp_millis_opt(ms).single().unwrap_or_else(Utc::now)
}
