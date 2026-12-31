// Copyright 2026 Ken@Durazzo.us
// SPDX-License-Identifier: Apache-2.0

use crate::model::{SealedRecord, TraceFrame};
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use thiserror::Error;

/// Genesis prev_hash for record seq == 1 (64 hex zeros).
pub const GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("I/O error accessing signing key: {0}")]
    Io(#[from] std::io::Error),
    #[error("Invalid Ed25519 key material: {0}")]
    InvalidKey(String),
    #[error("Serialization failure during canonical hashing: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("Ledger is opened in read-only mirror mode and cannot sign new records")]
    ReadOnlyMode,
}

/// Manages Ed25519 key material for sealing and verifying immutable ledger records.
///
/// Supports both:
/// - **Read-Write Collector Mode** (`signing_key: Some(_)`): can seal new records and verify all records.
/// - **Read-Only Local Analyzer / Mirror Mode** (`signing_key: None`): holds only the trusted remote
///   Ed25519 public key (`ledger.key.pub`), allowing full local cryptographic verification of remotely
///   captured logs without ever touching the remote collector's private signing key.
#[derive(Clone)]
pub struct LedgerSigner {
    signing_key: Option<SigningKey>,
    verifying_key: VerifyingKey,
    key_id: String,
}

impl LedgerSigner {
    /// Load an existing Ed25519 private key from disk (or environment), or generate a new one
    /// with restrictive Unix permissions (0600).
    pub fn load_or_generate(key_path: &Path) -> Result<Self, CryptoError> {
        if let Ok(hex_env) = std::env::var("TRACESHARK_SIGNING_KEY_HEX") {
            let bytes = hex::decode(hex_env.trim())
                .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
            return Self::from_secret_bytes(&bytes);
        }

        if key_path.exists() {
            let content = fs::read_to_string(key_path)?;
            let bytes = hex::decode(content.trim())
                .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
            let signer = Self::from_secret_bytes(&bytes)?;
            // Ensure companion public key exists on disk
            let pub_path = key_path.with_extension("pub");
            if !pub_path.exists() {
                let _ = fs::write(pub_path, format!("{}\n", signer.public_key_hex()));
            }
            return Ok(signer);
        }

        if let Some(parent) = key_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let signing_key = SigningKey::generate(&mut OsRng);
        let secret_hex = hex::encode(signing_key.to_bytes());
        {
            use std::io::Write;
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(key_path)?;
            f.write_all(format!("{}\n", secret_hex).as_bytes())?;
            f.sync_all()?;
        }

        let verifying_key = signing_key.verifying_key();
        let key_id = compute_key_id(&verifying_key);

        let pub_path = key_path.with_extension("pub");
        let _ = fs::write(pub_path, format!("{}\n", hex::encode(verifying_key.to_bytes())));

        Ok(Self {
            signing_key: Some(signing_key),
            verifying_key,
            key_id,
        })
    }

    /// Load a public-key-only verifier from `ledger.key.pub` (used in read-only local analyzer mode).
    pub fn load_public_only(pub_path: &Path) -> Result<Self, CryptoError> {
        let content = fs::read_to_string(pub_path)?;
        Self::from_public_hex(content.trim())
    }

    /// Construct a public-key-only verifier from 32-byte hex-encoded Ed25519 public key.
    pub fn from_public_hex(hex_str: &str) -> Result<Self, CryptoError> {
        let bytes =
            hex::decode(hex_str.trim()).map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
        let arr: [u8; 32] = bytes.try_into().map_err(|_| {
            CryptoError::InvalidKey("expected 32-byte Ed25519 public key".to_string())
        })?;
        let verifying_key = VerifyingKey::from_bytes(&arr)
            .map_err(|e| CryptoError::InvalidKey(format!("invalid Ed25519 public key: {}", e)))?;
        let key_id = compute_key_id(&verifying_key);
        Ok(Self {
            signing_key: None,
            verifying_key,
            key_id,
        })
    }

    /// Create an in-memory public-only placeholder verifier without writing any private key to disk
    /// (used for an empty `--read-only` local mirror before pinning the remote collector's key).
    pub fn ephemeral_read_only() -> Self {
        let sk = SigningKey::generate(&mut OsRng);
        let vk = sk.verifying_key();
        let key_id = compute_key_id(&vk);
        Self {
            signing_key: None,
            verifying_key: vk,
            key_id,
        }
    }

    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| CryptoError::InvalidKey("expected 32-byte Ed25519 seed".to_string()))?;
        let signing_key = SigningKey::from_bytes(&arr);
        let verifying_key = signing_key.verifying_key();
        let key_id = compute_key_id(&verifying_key);
        Ok(Self {
            signing_key: Some(signing_key),
            verifying_key,
            key_id,
        })
    }

    pub fn is_read_only(&self) -> bool {
        self.signing_key.is_none()
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.verifying_key.to_bytes())
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.verifying_key
    }

    /// Seal a TraceFrame into an immutable, hash-chained, Ed25519-signed SealedRecord.
    pub fn seal(
        &self,
        seq: u64,
        prev_hash: &str,
        frame: TraceFrame,
    ) -> Result<SealedRecord, CryptoError> {
        let signing_key = self
            .signing_key
            .as_ref()
            .ok_or(CryptoError::ReadOnlyMode)?;
        let sealed_at = Utc::now();
        let payload_hash = compute_payload_hash(&frame)?;
        let record_hash = compute_record_hash(seq, &sealed_at, prev_hash, &payload_hash);
        let sig: Signature = signing_key.sign(record_hash.as_bytes());
        Ok(SealedRecord {
            seq,
            sealed_at,
            prev_hash: prev_hash.to_string(),
            payload_hash,
            record_hash,
            signature: hex::encode(sig.to_bytes()),
            signer_key_id: self.key_id.clone(),
            frame,
        })
    }

    /// Sign an arbitrary canonical digest (e.g. a Cold-Tier Continuity Anchor) with Ed25519.
    pub fn sign_bytes(&self, msg: &[u8]) -> Result<String, CryptoError> {
        let signing_key = self
            .signing_key
            .as_ref()
            .ok_or(CryptoError::ReadOnlyMode)?;
        let sig: Signature = signing_key.sign(msg);
        Ok(hex::encode(sig.to_bytes()))
    }
}

/// Verify a hex-encoded Ed25519 detached signature over `msg`.
pub fn verify_detached_sig(
    msg: &[u8],
    sig_hex: &str,
    verifying_key: &VerifyingKey,
) -> Result<(), String> {
    let sig_bytes = hex::decode(sig_hex).map_err(|e| format!("malformed signature hex: {}", e))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "signature length must be 64 bytes".to_string())?;
    let sig = Signature::from_bytes(&sig_arr);
    verifying_key
        .verify(msg, &sig)
        .map_err(|_| "Ed25519 signature verification failed".to_string())
}

pub fn compute_key_id(vk: &VerifyingKey) -> String {
    let digest = Sha256::digest(vk.to_bytes());
    hex::encode(&digest[..8])
}

/// Compute canonical SHA-256 hash of a TraceFrame.
pub fn compute_payload_hash(frame: &TraceFrame) -> Result<String, CryptoError> {
    let canonical = serde_json::to_vec(frame)?;
    let digest = Sha256::digest(&canonical);
    Ok(hex::encode(digest))
}

/// Compute chained SHA-256 record hash linking seq, timestamp, prev_hash, and payload_hash.
pub fn compute_record_hash(
    seq: u64,
    sealed_at: &DateTime<Utc>,
    prev_hash: &str,
    payload_hash: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(seq.to_be_bytes());
    hasher.update(b"|");
    hasher.update(
        sealed_at
            .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
            .as_bytes(),
    );
    hasher.update(b"|");
    hasher.update(prev_hash.as_bytes());
    hasher.update(b"|");
    hasher.update(payload_hash.as_bytes());
    hex::encode(hasher.finalize())
}

/// Verify a single SealedRecord's payload hash, chain link, record hash, and Ed25519 signature.
pub fn verify_record(
    record: &SealedRecord,
    expected_seq: u64,
    expected_prev_hash: &str,
    verifying_key: &VerifyingKey,
) -> Result<(), String> {
    if record.seq != expected_seq {
        return Err(format!(
            "sequence gap or reorder: expected {}, found {}",
            expected_seq, record.seq
        ));
    }
    if record.prev_hash != expected_prev_hash {
        return Err(format!(
            "broken hash chain: expected prev_hash {}, found {}",
            expected_prev_hash, record.prev_hash
        ));
    }
    let recomputed_payload = compute_payload_hash(&record.frame)
        .map_err(|e| format!("payload canonicalization failed: {}", e))?;
    if recomputed_payload != record.payload_hash {
        return Err(format!(
            "payload tampered: expected payload_hash {}, recomputed {}",
            record.payload_hash, recomputed_payload
        ));
    }
    let recomputed_record = compute_record_hash(
        record.seq,
        &record.sealed_at,
        &record.prev_hash,
        &record.payload_hash,
    );
    if recomputed_record != record.record_hash {
        return Err(format!(
            "envelope tampered: expected record_hash {}, recomputed {}",
            record.record_hash, recomputed_record
        ));
    }
    let sig_bytes =
        hex::decode(&record.signature).map_err(|e| format!("malformed signature hex: {}", e))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "signature length must be 64 bytes".to_string())?;
    let sig = Signature::from_bytes(&sig_arr);
    verifying_key
        .verify(record.record_hash.as_bytes(), &sig)
        .map_err(|_| "Ed25519 signature verification failed".to_string())?;

    Ok(())
}

/// Constant-time comparison for API Bearer tokens to prevent timing side-channels.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    bool::from(ab.ct_eq(bb))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::*;
    use std::collections::BTreeMap;

    fn sample_frame() -> TraceFrame {
        TraceFrame {
            frame_id: "f-1".into(),
            trace_id: "t-1".into(),
            span_id: "s-1".into(),
            parent_span_id: None,
            timestamp: Utc::now(),
            ingestion_source: IngestionSource::Demo,
            source_host: "agent-01".into(),
            dest_host: "api.anthropic.com".into(),
            endpoint: "/v1/messages".into(),
            provider: "anthropic".into(),
            model: "claude-sonnet-4-20250514".into(),
            protocol: "anthropic.messages".into(),
            frame_kind: FrameKind::Reasoning,
            status: FrameStatus::Ok,
            http_status: Some(200),
            latency_ms: 850,
            time_to_first_token_ms: Some(120),
            tokens: TokenUsage {
                input: 100,
                output: 50,
                reasoning: 200,
                cached: 0,
                total: 350,
            },
            cost_usd: 0.004,
            agent: AgentContext::default(),
            reasoning_blocks: vec![],
            tool_calls: vec![],
            skills: vec![],
            messages: vec![],
            response_text: "ok".into(),
            error_message: None,
            tags: vec![],
            attributes: BTreeMap::new(),
            redaction_count: 0,
            raw_payload: None,
        }
    }

    #[test]
    fn seal_verify_and_detect_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let signer = LedgerSigner::load_or_generate(&dir.path().join("ledger.key")).unwrap();
        let mut rec = signer.seal(1, GENESIS_HASH, sample_frame()).unwrap();
        assert!(verify_record(&rec, 1, GENESIS_HASH, &signer.verifying_key()).is_ok());

        // Public-key-only verifier verifies remotely sealed records without private key,
        // and refuses sealing new records.
        let pub_only = LedgerSigner::from_public_hex(&signer.public_key_hex()).unwrap();
        assert!(pub_only.is_read_only());
        assert!(verify_record(&rec, 1, GENESIS_HASH, &pub_only.verifying_key()).is_ok());
        assert!(pub_only.seal(2, &rec.record_hash, sample_frame()).is_err());

        // Tamper with a single field
        rec.frame.response_text = "tampered".into();
        let err = verify_record(&rec, 1, GENESIS_HASH, &pub_only.verifying_key()).unwrap_err();
        assert!(err.contains("payload tampered"));
    }
}
