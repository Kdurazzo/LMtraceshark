// Copyright 2026 TraceShark Contributors
// SPDX-License-Identifier: Apache-2.0

use crate::model::{
    LedgerVerificationReport, SealedRecord, TraceFrame, VerificationFailure,
};
use crate::security::crypto::{verify_record, CryptoError, LedgerSigner, GENESIS_HASH};
use chrono::Utc;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;
use thiserror::Error;

/// Maximum size of an individual immutable ledger segment before rolling to the next segment (64 MiB).
const MAX_SEGMENT_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum LedgerError {
    #[error("Ledger I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Ledger JSON parse error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Ledger crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("Ledger lock poisoned")]
    LockPoisoned,
}

struct LedgerHead {
    seq: u64,
    hash: String,
    current_segment_num: u32,
    current_segment_bytes: u64,
}

/// Append-only, tamper-evident, hash-chained & Ed25519-signed immutable trace ledger.
///
/// Once a record is sealed and fsynced into a `.tslog` segment, it is never mutated or deleted.
pub struct ImmutableLedger {
    dir: PathBuf,
    signer: LedgerSigner,
    head: Mutex<LedgerHead>,
}

impl ImmutableLedger {
    pub fn open(dir: &Path, signer: LedgerSigner) -> Result<Self, LedgerError> {
        fs::create_dir_all(dir)?;

        let segments = list_segments(dir)?;
        let mut seq = 0u64;
        let mut hash = GENESIS_HASH.to_string();
        let mut current_segment_num = 1u32;
        let mut current_segment_bytes = 0u64;

        if let Some((last_num, last_path)) = segments.last() {
            current_segment_num = *last_num;
            current_segment_bytes = fs::metadata(last_path)?.len();
            // Recover head seq & hash from the last non-empty record across segments.
            for (_, path) in segments.iter().rev() {
                let file = File::open(path)?;
                let reader = BufReader::new(file);
                let mut last_line: Option<String> = None;
                for line in reader.lines() {
                    let l = line?;
                    if !l.trim().is_empty() {
                        last_line = Some(l);
                    }
                }
                if let Some(raw) = last_line {
                    let rec: SealedRecord = serde_json::from_str(&raw)?;
                    seq = rec.seq;
                    hash = rec.record_hash;
                    break;
                }
            }
        }

        Ok(Self {
            dir: dir.to_path_buf(),
            signer,
            head: Mutex::new(LedgerHead {
                seq,
                hash,
                current_segment_num,
                current_segment_bytes,
            }),
        })
    }

    pub fn head_seq(&self) -> u64 {
        self.head.lock().map(|h| h.seq).unwrap_or(0)
    }

    pub fn head_hash(&self) -> String {
        self.head
            .lock()
            .map(|h| h.hash.clone())
            .unwrap_or_else(|_| GENESIS_HASH.to_string())
    }

    pub fn signer_key_id(&self) -> String {
        self.signer.key_id().to_string()
    }

    pub fn public_key_hex(&self) -> String {
        self.signer.public_key_hex()
    }

    /// Seal and durably append a TraceFrame to the active immutable segment.
    pub fn append(&self, frame: TraceFrame) -> Result<SealedRecord, LedgerError> {
        let mut head = self.head.lock().map_err(|_| LedgerError::LockPoisoned)?;

        let next_seq = head.seq + 1;
        let sealed = self.signer.seal(next_seq, &head.hash, frame)?;
        let mut encoded = serde_json::to_string(&sealed)?;
        encoded.push('\n');
        let bytes = encoded.as_bytes();

        if head.current_segment_bytes + (bytes.len() as u64) > MAX_SEGMENT_BYTES
            && head.current_segment_bytes > 0
        {
            head.current_segment_num += 1;
            head.current_segment_bytes = 0;
        }

        let seg_path = segment_path(&self.dir, head.current_segment_num);
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&seg_path)?;

        file.write_all(bytes)?;
        file.flush()?;
        file.sync_data()?;

        head.seq = next_seq;
        head.hash = sealed.record_hash.clone();
        head.current_segment_bytes += bytes.len() as u64;

        Ok(sealed)
    }

    /// Stream all records starting from `min_seq` inclusive in strict ledger order.
    pub fn read_from_seq(&self, min_seq: u64) -> Result<Vec<SealedRecord>, LedgerError> {
        let _guard = self.head.lock().map_err(|_| LedgerError::LockPoisoned)?;
        let mut out = Vec::new();
        for (_, path) in list_segments(&self.dir)? {
            let file = File::open(&path)?;
            let reader = BufReader::new(file);
            for line in reader.lines() {
                let l = line?;
                if l.trim().is_empty() {
                    continue;
                }
                let rec: SealedRecord = serde_json::from_str(&l)?;
                if rec.seq >= min_seq {
                    out.push(rec);
                }
            }
        }
        Ok(out)
    }

    /// Cryptographically verify every record across all immutable segments from genesis to head.
    pub fn verify_all(&self) -> Result<LedgerVerificationReport, LedgerError> {
        let started = Instant::now();
        let _guard = self.head.lock().map_err(|_| LedgerError::LockPoisoned)?;
        let vk = self.signer.verifying_key();

        let mut expected_seq = 1u64;
        let mut expected_prev = GENESIS_HASH.to_string();
        let mut total_records = 0u64;
        let mut verified_records = 0u64;
        let mut head_seq = 0u64;
        let mut head_hash = GENESIS_HASH.to_string();
        let mut failures = Vec::new();

        for (_, path) in list_segments(&self.dir)? {
            let seg_name = path
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default();
            let file = File::open(&path)?;
            let reader = BufReader::new(file);

            for (idx, line_res) in reader.lines().enumerate() {
                let line_no = idx + 1;
                let line = line_res?;
                if line.trim().is_empty() {
                    continue;
                }
                total_records += 1;
                match serde_json::from_str::<SealedRecord>(&line) {
                    Ok(rec) => {
                        match verify_record(&rec, expected_seq, &expected_prev, &vk) {
                            Ok(()) => {
                                verified_records += 1;
                                head_seq = rec.seq;
                                head_hash = rec.record_hash.clone();
                                expected_prev = rec.record_hash;
                                expected_seq += 1;
                            }
                            Err(reason) => {
                                failures.push(VerificationFailure {
                                    seq: rec.seq,
                                    segment: seg_name.clone(),
                                    line: line_no,
                                    reason,
                                });
                                // Advance chain cursor using the stored record so downstream
                                // failures vs single-record tampering are clearly distinguishable.
                                expected_prev = rec.record_hash;
                                expected_seq = rec.seq + 1;
                            }
                        }
                    }
                    Err(err) => {
                        failures.push(VerificationFailure {
                            seq: expected_seq,
                            segment: seg_name.clone(),
                            line: line_no,
                            reason: format!("corrupt JSON record: {}", err),
                        });
                        expected_seq += 1;
                    }
                }
            }
        }

        Ok(LedgerVerificationReport {
            valid: failures.is_empty(),
            total_records,
            verified_records,
            head_seq,
            head_hash,
            signer_key_id: self.signer.key_id().to_string(),
            public_key_hex: self.signer.public_key_hex(),
            checked_at: Utc::now(),
            duration_ms: started.elapsed().as_millis() as u64,
            failures,
        })
    }
}

fn segment_path(dir: &Path, num: u32) -> PathBuf {
    dir.join(format!("segment-{:06}.tslog", num))
}

fn list_segments(dir: &Path) -> Result<Vec<(u32, PathBuf)>, LedgerError> {
    let mut segments = Vec::new();
    if !dir.exists() {
        return Ok(segments);
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
            if let Some(rest) = name.strip_prefix("segment-") {
                if let Some(num_str) = rest.strip_suffix(".tslog") {
                    if let Ok(num) = num_str.parse::<u32>() {
                        segments.push((num, path));
                    }
                }
            }
        }
    }
    segments.sort_by_key(|(num, _)| *num);
    Ok(segments)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::*;
    use std::collections::BTreeMap;

    fn mk_frame(id: &str) -> TraceFrame {
        TraceFrame {
            frame_id: id.into(),
            trace_id: "trace-test".into(),
            span_id: format!("span-{}", id),
            parent_span_id: None,
            timestamp: Utc::now(),
            ingestion_source: IngestionSource::Demo,
            source_host: "worker-1".into(),
            dest_host: "api.openai.com".into(),
            endpoint: "/v1/responses".into(),
            provider: "openai".into(),
            model: "o3-mini".into(),
            protocol: "openai.responses".into(),
            frame_kind: FrameKind::Reasoning,
            status: FrameStatus::Ok,
            http_status: Some(200),
            latency_ms: 420,
            time_to_first_token_ms: Some(90),
            tokens: TokenUsage {
                input: 120,
                output: 80,
                reasoning: 300,
                cached: 0,
                total: 500,
            },
            cost_usd: 0.001,
            agent: AgentContext::default(),
            reasoning_blocks: vec![],
            tool_calls: vec![],
            skills: vec![],
            messages: vec![],
            response_text: format!("answer {}", id),
            error_message: None,
            tags: vec![],
            attributes: BTreeMap::new(),
            redaction_count: 0,
            raw_payload: None,
        }
    }

    #[test]
    fn ledger_appends_verifies_and_catches_disk_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let signer = LedgerSigner::load_or_generate(&dir.path().join("ledger.key")).unwrap();
        let ledger = ImmutableLedger::open(&dir.path().join("ledger"), signer.clone()).unwrap();

        let r1 = ledger.append(mk_frame("1")).unwrap();
        let r2 = ledger.append(mk_frame("2")).unwrap();
        assert_eq!(r1.seq, 1);
        assert_eq!(r2.seq, 2);
        assert_eq!(r2.prev_hash, r1.record_hash);

        let report = ledger.verify_all().unwrap();
        assert!(report.valid);
        assert_eq!(report.verified_records, 2);

        // Simulate an attacker editing the immutable segment file on disk!
        let seg = dir.path().join("ledger").join("segment-000001.tslog");
        let content = fs::read_to_string(&seg).unwrap();
        let tampered = content.replace("answer 1", "answer X");
        fs::write(&seg, tampered).unwrap();

        let bad_report = ledger.verify_all().unwrap();
        assert!(!bad_report.valid);
        assert_eq!(bad_report.failures.len(), 1);
        assert_eq!(bad_report.failures[0].seq, 1);
        assert!(bad_report.failures[0].reason.contains("payload tampered"));
    }
}
