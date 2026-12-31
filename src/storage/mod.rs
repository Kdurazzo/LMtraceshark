// Copyright 2026 Ken@Durazzo.us
// SPDX-License-Identifier: Apache-2.0

pub mod index;
pub mod ledger;
pub mod remote;
pub mod retention;

use crate::model::{LedgerVerificationReport, SealedRecord, TraceFrame};
use crate::security::crypto::LedgerSigner;
use crate::security::redact::redact_frame_with_options;
use index::TraceIndex;
use ledger::{ColdTierAnchor, ImmutableLedger};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use thiserror::Error;
use tokio::sync::broadcast;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("Ledger error: {0}")]
    Ledger(#[from] ledger::LedgerError),
    #[error("Index error: {0}")]
    Index(#[from] index::IndexError),
    #[error("Crypto error: {0}")]
    Crypto(#[from] crate::security::crypto::CryptoError),
}

/// Unified tamper-proof trace store combining the append-only cryptographic ledger
/// (source of truth) with a derived SQLite search index and live broadcast channel.
#[derive(Clone)]
pub struct TraceStore {
    ledger: Arc<ImmutableLedger>,
    index: Arc<TraceIndex>,
    redact_secrets: Arc<AtomicBool>,
    redact_pii: Arc<AtomicBool>,
    tx: broadcast::Sender<SealedRecord>,
}

impl TraceStore {
    pub fn open(
        data_dir: &Path,
        redact_secrets: bool,
        redact_pii: bool,
        read_only: bool,
    ) -> Result<Self, StorageError> {
        let key_dir = data_dir.join("keys");
        let key_path = key_dir.join("ledger.key");
        let pub_path = key_dir.join("ledger.key.pub");

        let signer = if read_only {
            if pub_path.exists() {
                LedgerSigner::load_public_only(&pub_path)?
            } else if key_path.exists() {
                let rw = LedgerSigner::load_or_generate(&key_path)?;
                LedgerSigner::from_public_hex(&rw.public_key_hex())?
            } else {
                LedgerSigner::ephemeral_read_only()
            }
        } else {
            LedgerSigner::load_or_generate(&key_path)?
        };

        let ledger = ImmutableLedger::open(&data_dir.join("ledger"), &key_dir, signer)?;
        let index = TraceIndex::open(&data_dir.join("index.db"))?;

        let indexed_seq = index.max_seq()?;
        let ledger_head = ledger.head_seq();
        if indexed_seq < ledger_head {
            let missing = ledger.read_from_seq(indexed_seq + 1)?;
            for rec in &missing {
                index.insert(rec)?;
            }
        } else if indexed_seq > ledger_head {
            index.rebuild_from_ledger(&ledger)?;
        }

        let (tx, _) = broadcast::channel(1024);

        Ok(Self {
            ledger: Arc::new(ledger),
            index: Arc::new(index),
            redact_secrets: Arc::new(AtomicBool::new(redact_secrets)),
            redact_pii: Arc::new(AtomicBool::new(redact_pii)),
            tx,
        })
    }

    /// Hot-reload pre-seal redaction toggles from the Settings menu.
    pub fn set_redaction(&self, secrets: bool, pii: bool) {
        self.redact_secrets.store(secrets, Ordering::Relaxed);
        self.redact_pii.store(pii, Ordering::Relaxed);
    }

    /// Subscribe to live newly-sealed trace records (for WebSocket streaming).
    pub fn subscribe(&self) -> broadcast::Receiver<SealedRecord> {
        self.tx.subscribe()
    }

    pub fn is_read_only(&self) -> bool {
        self.ledger.is_read_only()
    }

    /// Redact, cryptographically seal, durably append to the immutable ledger, index, and broadcast.
    pub fn append_frame(&self, mut frame: TraceFrame) -> Result<SealedRecord, StorageError> {
        frame.tokens.normalize();
        if frame.cost_usd == 0.0 && frame.tokens.total > 0 {
            frame.cost_usd = crate::model::estimate_cost_usd(&frame.model, &frame.tokens);
        }
        frame.infer_frame_kind();
        let do_sec = self.redact_secrets.load(Ordering::Relaxed);
        let do_pii = self.redact_pii.load(Ordering::Relaxed);
        if do_sec || do_pii {
            redact_frame_with_options(&mut frame, do_sec, do_pii);
        }

        let sealed = self.ledger.append(frame)?;
        self.index.insert(&sealed)?;
        let _ = self.tx.send(sealed.clone());
        Ok(sealed)
    }

    /// Verify and durably append an already-sealed record mirrored from a remote collector.
    pub fn append_verified_remote_record(
        &self,
        record: SealedRecord,
    ) -> Result<SealedRecord, StorageError> {
        let verified = self.ledger.append_verified_remote(record)?;
        self.index.insert(&verified)?;
        let _ = self.tx.send(verified.clone());
        Ok(verified)
    }

    pub fn pin_remote_public_key(&self, public_key_hex: &str) -> Result<(), StorageError> {
        Ok(self.ledger.pin_remote_public_key(public_key_hex)?)
    }

    pub fn install_remote_segment(&self, filename: &str, bytes: &[u8]) -> Result<(), StorageError> {
        Ok(self.ledger.install_remote_segment(filename, bytes)?)
    }

    pub fn segment_files(&self) -> Result<Vec<(String, PathBuf)>, StorageError> {
        Ok(self.ledger.segment_files()?)
    }

    pub fn read_ledger_range(
        &self,
        from_seq: u64,
        limit: usize,
    ) -> Result<Vec<SealedRecord>, StorageError> {
        Ok(self.ledger.read_range(from_seq, Some(limit))?)
    }

    /// Run full cryptographic verification across every segment in the immutable ledger.
    pub fn verify_ledger(&self) -> Result<LedgerVerificationReport, StorageError> {
        Ok(self.ledger.verify_all()?)
    }

    /// Rebuild the derived SQLite search index strictly from the immutable ledger files.
    pub fn reindex(&self) -> Result<u64, StorageError> {
        Ok(self.index.rebuild_from_ledger(&self.ledger)?)
    }

    pub fn sqlite_file_bytes(&self) -> u64 {
        self.index.file_bytes()
    }

    pub fn compact_hot_index(
        &self,
        cutoff_ms: Option<i64>,
        max_rows: Option<u64>,
    ) -> Result<u64, StorageError> {
        Ok(self.index.compact_hot_cache(cutoff_ms, max_rows)?)
    }

    pub fn load_cold_anchor(&self) -> Result<Option<ColdTierAnchor>, StorageError> {
        Ok(self.ledger.load_cold_anchor()?)
    }

    pub fn retire_cold_segments(
        &self,
        cutoff_ms: Option<i64>,
        cold_backend: &str,
    ) -> Result<(Vec<String>, Option<ColdTierAnchor>), StorageError> {
        Ok(self
            .ledger
            .retire_cold_segments(cutoff_ms, cold_backend)?)
    }

    pub fn head_seq(&self) -> u64 {
        self.ledger.head_seq()
    }

    pub fn head_hash(&self) -> String {
        self.ledger.head_hash()
    }

    pub fn signer_key_id(&self) -> String {
        self.ledger.signer_key_id()
    }

    pub fn public_key_hex(&self) -> String {
        self.ledger.public_key_hex()
    }

    pub fn get_by_seq(&self, seq: u64) -> Result<Option<SealedRecord>, StorageError> {
        Ok(self.index.get_by_seq(seq)?)
    }

    pub fn get_by_trace_id(&self, trace_id: &str) -> Result<Vec<SealedRecord>, StorageError> {
        Ok(self.index.get_by_trace_id(trace_id)?)
    }

    pub fn list_all(&self, limit: usize, offset: usize) -> Result<Vec<SealedRecord>, StorageError> {
        Ok(self.index.list_all(limit, offset)?)
    }

    pub fn count(&self) -> Result<u64, StorageError> {
        Ok(self.index.count()?)
    }

    pub fn list_trace_ids(&self, limit: usize) -> Result<Vec<TraceFlowOverview>, StorageError> {
        Ok(self.index.list_trace_flows(limit)?)
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct TraceFlowOverview {
    pub trace_id: String,
    pub frame_count: u64,
    pub start_timestamp: chrono::DateTime<chrono::Utc>,
    pub end_timestamp: chrono::DateTime<chrono::Utc>,
    pub total_latency_ms: u64,
    pub total_tokens: u64,
    pub reasoning_tokens: u64,
    pub total_cost_usd: f64,
    pub providers: Vec<String>,
    pub models: Vec<String>,
    pub has_error: bool,
}
