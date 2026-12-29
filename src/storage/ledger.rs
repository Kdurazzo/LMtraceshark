// Copyright 2026 Ken@Durazzo.us
// SPDX-License-Identifier: Apache-2.0

use crate::model::{LedgerVerificationReport, SealedRecord, TraceFrame, VerificationFailure};
use crate::security::crypto::{
    verify_detached_sig, verify_record, CryptoError, LedgerSigner, GENESIS_HASH,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;
use thiserror::Error;

/// Maximum size of an individual immutable ledger segment before rolling to the next segment (64 MiB).
const MAX_SEGMENT_BYTES: u64 = 64 * 1024 * 1024;

/// Ed25519-signed Cold-Tier Continuity Anchor written when completed `.tslog` segments are
/// retired to cold S3/WORM storage, preserving unbroken chain verification across hot segments.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ColdTierAnchor {
    pub version: u32,
    pub retired_up_to_seq: u64,
    pub retired_head_hash: String,
    pub retired_segments: Vec<String>,
    pub cold_backend: String,
    pub anchored_at: DateTime<Utc>,
    pub signer_key_id: String,
    pub signature: String,
}

impl ColdTierAnchor {
    pub fn canonical_digest(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"TRACESHARK_COLD_ANCHOR_V1|");
        h.update(self.retired_up_to_seq.to_be_bytes());
        h.update(b"|");
        h.update(self.retired_head_hash.as_bytes());
        h.update(b"|");
        h.update(self.cold_backend.as_bytes());
        h.update(b"|");
        h.update(self.retired_segments.join(",").as_bytes());
        hex::encode(h.finalize())
    }
}

#[derive(Debug, Error)]
pub enum LedgerError {
    #[error("Ledger I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Ledger JSON parse error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Ledger crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("Remote record failed cryptographic verification: {0}")]
    RemoteVerificationFailed(String),
    #[error("Invalid ledger segment filename: {0}")]
    InvalidSegmentName(String),
    #[error("Ledger lock poisoned")]
    LockPoisoned,
}

struct LedgerState {
    signer: LedgerSigner,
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
    key_dir: PathBuf,
    state: Mutex<LedgerState>,
}

impl ImmutableLedger {
    pub fn open(dir: &Path, key_dir: &Path, signer: LedgerSigner) -> Result<Self, LedgerError> {
        fs::create_dir_all(dir)?;
        fs::create_dir_all(key_dir)?;

        let (mut seq, mut hash, current_segment_num, current_segment_bytes) = scan_head(dir)?;

        // If all earlier segments were retired to cold storage, seed head from anchor.json
        if seq == 0 {
            if let Some(anchor) = read_anchor_file(dir)? {
                seq = anchor.retired_up_to_seq;
                hash = anchor.retired_head_hash;
            }
        }

        Ok(Self {
            dir: dir.to_path_buf(),
            key_dir: key_dir.to_path_buf(),
            state: Mutex::new(LedgerState {
                signer,
                seq,
                hash,
                current_segment_num,
                current_segment_bytes,
            }),
        })
    }

    pub fn is_read_only(&self) -> bool {
        self.state
            .lock()
            .map(|s| s.signer.is_read_only())
            .unwrap_or(true)
    }

    pub fn head_seq(&self) -> u64 {
        self.state.lock().map(|h| h.seq).unwrap_or(0)
    }

    pub fn head_hash(&self) -> String {
        self.state
            .lock()
            .map(|h| h.hash.clone())
            .unwrap_or_else(|_| GENESIS_HASH.to_string())
    }

    pub fn signer_key_id(&self) -> String {
        self.state
            .lock()
            .map(|s| s.signer.key_id().to_string())
            .unwrap_or_default()
    }

    pub fn public_key_hex(&self) -> String {
        self.state
            .lock()
            .map(|s| s.signer.public_key_hex())
            .unwrap_or_default()
    }

    pub fn load_cold_anchor(&self) -> Result<Option<ColdTierAnchor>, LedgerError> {
        let _guard = self.state.lock().map_err(|_| LedgerError::LockPoisoned)?;
        read_anchor_file(&self.dir)
    }

    /// List all immutable segment files `(filename, path)` in ascending order.
    pub fn segment_files(&self) -> Result<Vec<(String, PathBuf)>, LedgerError> {
        let _guard = self.state.lock().map_err(|_| LedgerError::LockPoisoned)?;
        let segs = list_segments(&self.dir)?;
        Ok(segs
            .into_iter()
            .map(|(n, p)| (format!("segment-{:06}.tslog", n), p))
            .collect())
    }

    /// Pin a remote Ed25519 verifying key when initializing a local mirror of a remote ledger.
    pub fn pin_remote_public_key(&self, public_key_hex: &str) -> Result<(), LedgerError> {
        let mut st = self.state.lock().map_err(|_| LedgerError::LockPoisoned)?;
        let remote_verifier = LedgerSigner::from_public_hex(public_key_hex)?;

        if st.seq > 0 && st.signer.public_key_hex() != remote_verifier.public_key_hex() {
            return Err(LedgerError::RemoteVerificationFailed(format!(
                "key mismatch: local ledger already anchored to key {}, refusing remote key {}",
                st.signer.key_id(),
                remote_verifier.key_id()
            )));
        }

        if st.signer.public_key_hex() != remote_verifier.public_key_hex() {
            let pub_path = self.key_dir.join("ledger.key.pub");
            fs::write(&pub_path, format!("{}\n", remote_verifier.public_key_hex()))?;
            st.signer = remote_verifier;
        }
        Ok(())
    }

    /// Seal and durably append a locally captured TraceFrame to the active immutable segment.
    pub fn append(&self, frame: TraceFrame) -> Result<SealedRecord, LedgerError> {
        let mut st = self.state.lock().map_err(|_| LedgerError::LockPoisoned)?;

        let next_seq = st.seq + 1;
        let sealed = st.signer.seal(next_seq, &st.hash, frame)?;
        write_record_locked(&self.dir, &mut st, &sealed)?;
        Ok(sealed)
    }

    /// Cryptographically verify an externally sealed record (replicated from a remote collector)
    /// against the pinned Ed25519 public key and local hash chain BEFORE durably appending it.
    pub fn append_verified_remote(&self, record: SealedRecord) -> Result<SealedRecord, LedgerError> {
        let mut st = self.state.lock().map_err(|_| LedgerError::LockPoisoned)?;
        let expected_seq = st.seq + 1;
        let vk = st.signer.verifying_key();

        verify_record(&record, expected_seq, &st.hash, &vk)
            .map_err(LedgerError::RemoteVerificationFailed)?;

        write_record_locked(&self.dir, &mut st, &record)?;
        Ok(record)
    }

    /// Install a verified remote `.tslog` segment downloaded from remote S3 object storage.
    pub fn install_remote_segment(&self, filename: &str, bytes: &[u8]) -> Result<(), LedgerError> {
        if !is_valid_segment_name(filename) {
            return Err(LedgerError::InvalidSegmentName(filename.to_string()));
        }
        let mut st = self.state.lock().map_err(|_| LedgerError::LockPoisoned)?;
        let target = self.dir.join(filename);
        let tmp = self.dir.join(format!(".{}.tmp", filename));
        {
            let mut f = File::create(&tmp)?;
            f.write_all(bytes)?;
            f.flush()?;
            f.sync_data()?;
        }
        fs::rename(&tmp, &target)?;

        let (seq, hash, seg_num, seg_bytes) = scan_head(&self.dir)?;
        st.seq = seq;
        st.hash = hash;
        st.current_segment_num = seg_num;
        st.current_segment_bytes = seg_bytes;
        Ok(())
    }

    /// Retire completed non-active `.tslog` segments older than `cutoff_ms` (never retiring the
    /// active latest segment) and atomically write an Ed25519-signed Cold-Tier Continuity Anchor.
    pub fn retire_cold_segments(
        &self,
        cutoff_ms: Option<i64>,
        cold_backend: &str,
    ) -> Result<(Vec<String>, Option<ColdTierAnchor>), LedgerError> {
        let st = self.state.lock().map_err(|_| LedgerError::LockPoisoned)?;
        if st.signer.is_read_only() {
            return Err(LedgerError::Crypto(CryptoError::ReadOnlyMode));
        }

        let segs = list_segments(&self.dir)?;
        if segs.len() <= 1 {
            // Never retire the single active hot segment
            return Ok((vec![], read_anchor_file(&self.dir)?));
        }

        // Only inspect completed segments strictly before the active tail segment
        let candidates = &segs[..segs.len() - 1];
        let mut existing = read_anchor_file(&self.dir)?;
        let mut retired_names: Vec<String> = existing
            .as_ref()
            .map(|a| a.retired_segments.clone())
            .unwrap_or_default();
        let mut new_retired = Vec::new();
        let mut last_seq = existing.as_ref().map(|a| a.retired_up_to_seq).unwrap_or(0);
        let mut last_hash = existing
            .as_ref()
            .map(|a| a.retired_head_hash.clone())
            .unwrap_or_else(|| GENESIS_HASH.to_string());

        let mut to_remove = Vec::new();

        for (num, path) in candidates {
            let file = File::open(path)?;
            let reader = BufReader::new(file);
            let mut seg_last: Option<SealedRecord> = None;
            for line in reader.lines() {
                let l = line?;
                if l.trim().is_empty() {
                    continue;
                }
                let rec: SealedRecord = serde_json::from_str(&l)?;
                seg_last = Some(rec);
            }
            let Some(tail_rec) = seg_last else {
                continue;
            };
            let eligible = match cutoff_ms {
                Some(cut) => tail_rec.frame.timestamp.timestamp_millis() < cut,
                None => true,
            };
            if eligible {
                let seg_name = format!("segment-{:06}.tslog", num);
                last_seq = tail_rec.seq;
                last_hash = tail_rec.record_hash;
                retired_names.push(seg_name.clone());
                new_retired.push(seg_name);
                to_remove.push(path.clone());
            } else {
                // Segments are strictly ordered; stop at first hot segment
                break;
            }
        }

        if to_remove.is_empty() {
            return Ok((vec![], existing));
        }

        // Write Ed25519-signed anchor BEFORE deleting retired cold segments (crash-safe!)
        let mut anchor = ColdTierAnchor {
            version: 1,
            retired_up_to_seq: last_seq,
            retired_head_hash: last_hash,
            retired_segments: retired_names,
            cold_backend: cold_backend.to_string(),
            anchored_at: Utc::now(),
            signer_key_id: st.signer.key_id().to_string(),
            signature: String::new(),
        };
        let digest = anchor.canonical_digest();
        anchor.signature = st.signer.sign_bytes(digest.as_bytes())?;

        let anchor_path = self.dir.join("anchor.json");
        let tmp_anchor = self.dir.join(".anchor.json.tmp");
        let encoded = serde_json::to_vec_pretty(&anchor)?;
        {
            let mut f = File::create(&tmp_anchor)?;
            f.write_all(&encoded)?;
            f.flush()?;
            f.sync_data()?;
        }
        fs::rename(&tmp_anchor, &anchor_path)?;

        for path in to_remove {
            fs::remove_file(path)?;
        }

        existing = Some(anchor);
        Ok((new_retired, existing))
    }

    /// Stream records starting from `min_seq` inclusive in strict ledger order (with optional limit).
    pub fn read_range(
        &self,
        min_seq: u64,
        limit: Option<usize>,
    ) -> Result<Vec<SealedRecord>, LedgerError> {
        let _guard = self.state.lock().map_err(|_| LedgerError::LockPoisoned)?;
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
                    if let Some(max) = limit {
                        if out.len() >= max {
                            return Ok(out);
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    pub fn read_from_seq(&self, min_seq: u64) -> Result<Vec<SealedRecord>, LedgerError> {
        self.read_range(min_seq, None)
    }

    /// Cryptographically verify every record across all hot immutable segments (and verify any
    /// Ed25519-signed Cold-Tier Continuity Anchor if earlier segments were retired to cold storage).
    pub fn verify_all(&self) -> Result<LedgerVerificationReport, LedgerError> {
        let started = Instant::now();
        let st = self.state.lock().map_err(|_| LedgerError::LockPoisoned)?;
        let vk = st.signer.verifying_key();

        let mut expected_seq = 1u64;
        let mut expected_prev = GENESIS_HASH.to_string();
        let mut total_records = 0u64;
        let mut verified_records = 0u64;
        let mut head_seq = 0u64;
        let mut head_hash = GENESIS_HASH.to_string();
        let mut failures = Vec::new();

        // Verify signed Cold-Tier Continuity Anchor if present
        if let Some(anchor) = read_anchor_file(&self.dir)? {
            let digest = anchor.canonical_digest();
            if let Err(err) = verify_detached_sig(digest.as_bytes(), &anchor.signature, &vk) {
                failures.push(VerificationFailure {
                    seq: anchor.retired_up_to_seq,
                    segment: "anchor.json".to_string(),
                    line: 1,
                    reason: format!("forged or tampered Cold-Tier Anchor signature: {}", err),
                });
            }
            expected_seq = anchor.retired_up_to_seq + 1;
            expected_prev = anchor.retired_head_hash.clone();
            head_seq = anchor.retired_up_to_seq;
            head_hash = anchor.retired_head_hash;
        }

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
                    Ok(rec) => match verify_record(&rec, expected_seq, &expected_prev, &vk) {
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
                            expected_prev = rec.record_hash;
                            expected_seq = rec.seq + 1;
                        }
                    },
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
            signer_key_id: st.signer.key_id().to_string(),
            public_key_hex: st.signer.public_key_hex(),
            checked_at: Utc::now(),
            duration_ms: started.elapsed().as_millis() as u64,
            failures,
        })
    }
}

fn read_anchor_file(dir: &Path) -> Result<Option<ColdTierAnchor>, LedgerError> {
    let path = dir.join("anchor.json");
    if !path.exists() {
        return Ok(None);
    }
    let bytes = fs::read(path)?;
    let anchor: ColdTierAnchor = serde_json::from_slice(&bytes)?;
    Ok(Some(anchor))
}

fn write_record_locked(
    dir: &Path,
    st: &mut LedgerState,
    sealed: &SealedRecord,
) -> Result<(), LedgerError> {
    let mut encoded = serde_json::to_string(sealed)?;
    encoded.push('\n');
    let bytes = encoded.as_bytes();

    if st.current_segment_bytes + (bytes.len() as u64) > MAX_SEGMENT_BYTES
        && st.current_segment_bytes > 0
    {
        st.current_segment_num += 1;
        st.current_segment_bytes = 0;
    }

    let seg_path = segment_path(dir, st.current_segment_num);
    let mut file = OpenOptions::new().create(true).append(true).open(&seg_path)?;

    file.write_all(bytes)?;
    file.flush()?;
    file.sync_data()?;

    st.seq = sealed.seq;
    st.hash = sealed.record_hash.clone();
    st.current_segment_bytes += bytes.len() as u64;
    Ok(())
}

fn scan_head(dir: &Path) -> Result<(u64, String, u32, u64), LedgerError> {
    let segments = list_segments(dir)?;
    let mut seq = 0u64;
    let mut hash = GENESIS_HASH.to_string();
    let mut current_segment_num = 1u32;
    let mut current_segment_bytes = 0u64;

    if let Some((last_num, last_path)) = segments.last() {
        current_segment_num = *last_num;
        current_segment_bytes = fs::metadata(last_path)?.len();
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

    Ok((seq, hash, current_segment_num, current_segment_bytes))
}

pub fn is_valid_segment_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("segment-") else {
        return false;
    };
    let Some(num) = rest.strip_suffix(".tslog") else {
        return false;
    };
    num.len() == 6 && num.bytes().all(|b| b.is_ascii_digit())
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
        let keys_dir = dir.path().join("keys");
        let signer = LedgerSigner::load_or_generate(&keys_dir.join("ledger.key")).unwrap();
        let ledger = ImmutableLedger::open(&dir.path().join("ledger"), &keys_dir, signer).unwrap();

        let r1 = ledger.append(mk_frame("1")).unwrap();
        let r2 = ledger.append(mk_frame("2")).unwrap();
        assert_eq!(r1.seq, 1);
        assert_eq!(r2.seq, 2);
        assert_eq!(r2.prev_hash, r1.record_hash);

        let report = ledger.verify_all().unwrap();
        assert!(report.valid);
        assert_eq!(report.verified_records, 2);

        // Simulate an attacker editing the immutable segment file on disk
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

    #[test]
    fn read_only_mirror_verifies_remote_records_and_rejects_forgery() {
        let remote_dir = tempfile::tempdir().unwrap();
        let remote_signer =
            LedgerSigner::load_or_generate(&remote_dir.path().join("keys/ledger.key")).unwrap();
        let remote_ledger = ImmutableLedger::open(
            &remote_dir.path().join("ledger"),
            &remote_dir.path().join("keys"),
            remote_signer.clone(),
        )
        .unwrap();

        let r1 = remote_ledger.append(mk_frame("remote-1")).unwrap();
        let mut r2 = remote_ledger.append(mk_frame("remote-2")).unwrap();

        // Local analyzer opens with ONLY the remote public key (no private key)
        let local_dir = tempfile::tempdir().unwrap();
        let pub_only = LedgerSigner::from_public_hex(&remote_signer.public_key_hex()).unwrap();
        let local_mirror = ImmutableLedger::open(
            &local_dir.path().join("ledger"),
            &local_dir.path().join("keys"),
            pub_only,
        )
        .unwrap();

        assert!(local_mirror.is_read_only());
        assert!(local_mirror.append(mk_frame("illegal-local")).is_err());
        assert!(local_mirror.append_verified_remote(r1).is_ok());

        // Forging r2 in transit must be rejected before disk write
        r2.frame.response_text = "mitm-tampered".into();
        assert!(local_mirror.append_verified_remote(r2).is_err());
        assert_eq!(local_mirror.head_seq(), 1);
        assert!(local_mirror.verify_all().unwrap().valid);
    }

    #[test]
    fn rejects_path_traversal_segment_names() {
        assert!(is_valid_segment_name("segment-000001.tslog"));
        assert!(!is_valid_segment_name("../segment-000001.tslog"));
        assert!(!is_valid_segment_name("segment-1.tslog"));
        assert!(!is_valid_segment_name("evil.sh"));
    }

    #[test]
    fn cold_tier_anchor_preserves_verification_and_detects_forgery() {
        let dir = tempfile::tempdir().unwrap();
        let keys_dir = dir.path().join("keys");
        let ledger_dir = dir.path().join("ledger");
        let signer = LedgerSigner::load_or_generate(&keys_dir.join("ledger.key")).unwrap();
        let ledger = ImmutableLedger::open(&ledger_dir, &keys_dir, signer.clone()).unwrap();

        // Append seq 1 into segment-000001.tslog
        let r1 = ledger.append(mk_frame("cold-1")).unwrap();
        // Force a second hot segment by sealing seq 2 directly into segment-000002.tslog
        let r2 = signer.seal(2, &r1.record_hash, mk_frame("hot-2")).unwrap();
        let r2_line = format!("{}\n", serde_json::to_string(&r2).unwrap());
        ledger
            .install_remote_segment("segment-000002.tslog", r2_line.as_bytes())
            .unwrap();

        // Retire completed cold segment-000001.tslog while keeping active segment-000002.tslog
        let (retired, anchor) = ledger
            .retire_cold_segments(None, "s3://worm-bucket/cold/")
            .unwrap();
        assert_eq!(retired, vec!["segment-000001.tslog"]);
        let anchor = anchor.unwrap();
        assert_eq!(anchor.retired_up_to_seq, 1);
        assert_eq!(anchor.retired_head_hash, r1.record_hash);
        assert!(!ledger_dir.join("segment-000001.tslog").exists());
        assert!(ledger_dir.join("segment-000002.tslog").exists());
        assert!(ledger_dir.join("anchor.json").exists());

        // Verification succeeds cleanly across the signed anchor -> hot segment-000002.tslog
        let ok_report = ledger.verify_all().unwrap();
        assert!(ok_report.valid);
        assert_eq!(ok_report.verified_records, 1);
        assert_eq!(ok_report.head_seq, 2);

        // Tampering with anchor.json must be caught immediately by Ed25519 signature check!
        let anchor_path = ledger_dir.join("anchor.json");
        let raw = fs::read_to_string(&anchor_path).unwrap();
        fs::write(&anchor_path, raw.replace("worm-bucket", "evil-bucket")).unwrap();

        let bad_report = ledger.verify_all().unwrap();
        assert!(!bad_report.valid);
        assert!(bad_report.failures[0]
            .reason
            .contains("forged or tampered Cold-Tier Anchor"));
    }
}
