// Copyright 2026 TraceShark Contributors
// SPDX-License-Identifier: Apache-2.0

pub mod index;
pub mod ledger;

use crate::model::{LedgerVerificationReport, SealedRecord, TraceFrame};
use crate::security::crypto::LedgerSigner;
use crate::security::redact::redact_frame;
use index::TraceIndex;
use ledger::ImmutableLedger;
use std::path::Path;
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
    redact_secrets: bool,
    tx: broadcast::Sender<SealedRecord>,
}

impl TraceStore {
    pub fn open(data_dir: &Path, redact_secrets: bool) -> Result<Self, StorageError> {
        let key_path = data_dir.join("keys").join("ledger.key");
        let signer = LedgerSigner::load_or_generate(&key_path)?;
        let ledger = ImmutableLedger::open(&data_dir.join("ledger"), signer)?;
        let index = TraceIndex::open(&data_dir.join("index.db"))?;

        // Ensure derived SQLite index is fully caught up with the immutable ledger.
        let indexed_seq = index.max_seq()?;
        let ledger_head = ledger.head_seq();
        if indexed_seq < ledger_head {
            let missing = ledger.read_from_seq(indexed_seq + 1)?;
            for rec in &missing {
                index.insert(rec)?;
            }
        } else if indexed_seq > ledger_head {
            // Index has stale entries not present in the authoritative ledger; rebuild cleanly.
            index.rebuild_from_ledger(&ledger)?;
        }

        let (tx, _) = broadcast::channel(1024);

        Ok(Self {
            ledger: Arc::new(ledger),
            index: Arc::new(index),
            redact_secrets,
            tx,
        })
    }

    /// Subscribe to live newly-sealed trace records (for WebSocket streaming).
    pub fn subscribe(&self) -> broadcast::Receiver<SealedRecord> {
        self.tx.subscribe()
    }

    /// Redact, cryptographically seal, durably append to the immutable ledger, index, and broadcast.
    pub fn append_frame(&self, mut frame: TraceFrame) -> Result<SealedRecord, StorageError> {
        frame.tokens.normalize();
        if frame.cost_usd == 0.0 && frame.tokens.total > 0 {
            frame.cost_usd = crate::model::estimate_cost_usd(&frame.model, &frame.tokens);
        }
        frame.infer_frame_kind();
        if self.redact_secrets {
            redact_frame(&mut frame);
        }

        let sealed = self.ledger.append(frame)?;
        self.index.insert(&sealed)?;
        let _ = self.tx.send(sealed.clone());
        Ok(sealed)
    }

    /// Run full cryptographic verification across every segment in the immutable ledger.
    pub fn verify_ledger(&self) -> Result<LedgerVerificationReport, StorageError> {
        Ok(self.ledger.verify_all()?)
    }

    /// Rebuild the derived SQLite search index strictly from the immutable ledger files.
    pub fn reindex(&self) -> Result<u64, StorageError> {
        Ok(self.index.rebuild_from_ledger(&self.ledger)?)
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
