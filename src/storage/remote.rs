// Copyright 2026 Ken@Durazzo.us
// SPDX-License-Identifier: Apache-2.0

//! Remote Immutable Ledger Storage & Local Analysis Synchronization.
//!
//! Enables storing captured LLM traces remotely (AWS S3 / S3 Object Lock / MinIO / Cloudflare R2 /
//! Ceph, or a remote TraceShark collector running in Kubernetes) while analyzing and auditing them
//! locally with full offline SHA-256 + Ed25519 cryptographic verification.

use crate::config::RemoteConfig;
use crate::model::{LedgerVerificationReport, SealedRecord};
use crate::storage::ledger::is_valid_segment_name;
use crate::storage::TraceStore;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use url::Url;

type HmacSha256 = Hmac<Sha256>;

/// Remote checkpoint manifest stored alongside `.tslog` segments in S3-compatible buckets.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteCheckpoint {
    pub version: u32,
    pub pushed_at: DateTime<Utc>,
    pub head_seq: u64,
    pub head_hash: String,
    pub signer_key_id: String,
    pub public_key_hex: String,
    pub segments: Vec<String>,
}

/// Summary returned after pushing to or pulling from remote storage.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteSyncResult {
    pub direction: String,
    pub backend: String,
    pub records_synced: u64,
    pub segments_transferred: usize,
    pub head_seq: u64,
    pub head_hash: String,
    pub verified: Option<LedgerVerificationReport>,
}

/// Check whether an IP address belongs to a blocked cloud-metadata, link-local,
/// unspecified, or multicast range (SSRF defense for K8s, Docker, and cloud VMs).
pub fn is_blocked_ssrf_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.octets() == [100, 100, 100, 200] // Alibaba Cloud IMDS
        }
        std::net::IpAddr::V6(v6) => {
            let segs = v6.segments();
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            // AWS EC2 IPv6 IMDSv2 (`fd00:ec2::254`)
            let is_aws_imds_v6 = segs == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];
            let mapped_blocked = v6
                .to_ipv4_mapped()
                .map(|v4| is_blocked_ssrf_ip(std::net::IpAddr::V4(v4)))
                .unwrap_or(false);
            is_link_local
                || is_aws_imds_v6
                || mapped_blocked
                || v6.is_unspecified()
                || v6.is_multicast()
        }
    }
}

/// Validate a URL host string against cloud metadata hostnames (including trailing-dot FQDNs)
/// and blocked IP ranges.
pub fn check_ssrf_host(raw_host: &str) -> Result<(), String> {
    let normalized = raw_host
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if matches!(
        normalized.as_str(),
        "metadata.google.internal"
            | "metadata.goog"
            | "metadata.azure.com"
            | "instance-data"
            | "169.254.169.254"
            | "100.100.100.200"
    ) {
        return Err(format!(
            "refusing target '{}': cloud metadata endpoints are unconditionally blocked",
            normalized
        ));
    }

    let ip_candidate = normalized.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = ip_candidate.parse::<std::net::IpAddr>() {
        if is_blocked_ssrf_ip(ip) {
            return Err(format!(
                "refusing target '{}': cloud-metadata/link-local/unspecified IP blocked",
                ip
            ));
        }
    }
    Ok(())
}

/// Enforce HTTPS + SSRF protection for non-loopback remote endpoints unless explicitly overridden
/// for local/internal dev. Cloud metadata & link-local targets are unconditionally blocked.
pub fn validate_remote_url(raw: &str, allow_insecure_http: bool) -> Result<Url, String> {
    let url = Url::parse(raw.trim()).map_err(|e| format!("invalid remote URL '{}': {}", raw, e))?;
    let host = url
        .host_str()
        .ok_or("remote URL must contain a host")?
        .to_ascii_lowercase();
    check_ssrf_host(&host)?;

    match url.scheme() {
        "https" => Ok(url),
        "http" => {
            let clean_host = host.trim_end_matches('.');
            let is_loopback = clean_host == "127.0.0.1"
                || clean_host == "localhost"
                || clean_host == "::1"
                || clean_host == "[::1]";
            if is_loopback || allow_insecure_http {
                Ok(url)
            } else {
                Err(format!(
                    "refusing plain HTTP for non-loopback remote '{}'; use HTTPS or pass --allow-insecure-remote-http",
                    raw
                ))
            }
        }
        other => Err(format!("unsupported remote URL scheme '{}'", other)),
    }
}

/// Push local immutable `.tslog` segments, public verifying key, and checkpoint anchor to
/// an S3-compatible object store (AWS S3 / S3 Object Lock WORM / MinIO / Cloudflare R2 / Ceph).
pub async fn push_to_s3(
    client: &reqwest::Client,
    store: &TraceStore,
    cfg: &RemoteConfig,
) -> Result<RemoteSyncResult, String> {
    let endpoint = cfg
        .s3_endpoint
        .as_deref()
        .ok_or("TRACESHARK_S3_ENDPOINT is not configured")?;
    let bucket = cfg
        .s3_bucket
        .as_deref()
        .ok_or("TRACESHARK_S3_BUCKET is not configured")?;
    let access_key = cfg
        .s3_access_key_id
        .as_deref()
        .ok_or("TRACESHARK_S3_ACCESS_KEY_ID is not configured")?;
    let secret_key = cfg
        .s3_secret_access_key
        .as_deref()
        .ok_or("TRACESHARK_S3_SECRET_ACCESS_KEY is not configured")?;

    let base_url = validate_remote_url(endpoint, cfg.allow_insecure_http)?;
    let prefix = normalize_prefix(&cfg.s3_prefix);
    let region = if cfg.s3_region.is_empty() {
        "us-east-1"
    } else {
        &cfg.s3_region
    };

    let segments = store
        .segment_files()
        .map_err(|e| format!("failed listing local segments: {}", e))?;

    // 1. Upload public verifying key
    let pub_key_key = format!("{}ledger.key.pub", prefix);
    let pub_body = format!("{}\n", store.public_key_hex()).into_bytes();
    s3_put_object(
        client,
        &base_url,
        bucket,
        &pub_key_key,
        &pub_body,
        "text/plain",
        region,
        access_key,
        secret_key,
        cfg.s3_session_token.as_deref(),
    )
    .await?;

    // 2. Upload each immutable .tslog segment
    let mut seg_names = Vec::with_capacity(segments.len());
    for (seg_name, seg_path) in &segments {
        let data =
            fs::read(seg_path).map_err(|e| format!("failed reading {}: {}", seg_name, e))?;
        let obj_key = format!("{}ledger/{}", prefix, seg_name);
        s3_put_object(
            client,
            &base_url,
            bucket,
            &obj_key,
            &data,
            "application/x-ndjson",
            region,
            access_key,
            secret_key,
            cfg.s3_session_token.as_deref(),
        )
        .await?;
        seg_names.push(seg_name.clone());
    }

    // 3. Upload checkpoint anchor manifest
    let checkpoint = RemoteCheckpoint {
        version: 1,
        pushed_at: Utc::now(),
        head_seq: store.head_seq(),
        head_hash: store.head_hash(),
        signer_key_id: store.signer_key_id(),
        public_key_hex: store.public_key_hex(),
        segments: seg_names.clone(),
    };
    let ckpt_bytes =
        serde_json::to_vec_pretty(&checkpoint).map_err(|e| format!("json error: {}", e))?;
    let ckpt_key = format!("{}checkpoint.json", prefix);
    s3_put_object(
        client,
        &base_url,
        bucket,
        &ckpt_key,
        &ckpt_bytes,
        "application/json",
        region,
        access_key,
        secret_key,
        cfg.s3_session_token.as_deref(),
    )
    .await?;

    Ok(RemoteSyncResult {
        direction: "push".to_string(),
        backend: format!("s3://{}/{}", bucket, prefix),
        records_synced: checkpoint.head_seq,
        segments_transferred: seg_names.len(),
        head_seq: checkpoint.head_seq,
        head_hash: checkpoint.head_hash,
        verified: None,
    })
}

/// Pull remote immutable `.tslog` segments from an S3-compatible bucket into the local
/// TraceShark analyzer, pin the remote Ed25519 verifying key, cryptographically verify the
/// entire chain locally, and rebuild the derived SQLite index.
pub async fn pull_from_s3(
    client: &reqwest::Client,
    store: &TraceStore,
    cfg: &RemoteConfig,
) -> Result<RemoteSyncResult, String> {
    let endpoint = cfg
        .s3_endpoint
        .as_deref()
        .ok_or("TRACESHARK_S3_ENDPOINT is not configured")?;
    let bucket = cfg
        .s3_bucket
        .as_deref()
        .ok_or("TRACESHARK_S3_BUCKET is not configured")?;
    let access_key = cfg
        .s3_access_key_id
        .as_deref()
        .ok_or("TRACESHARK_S3_ACCESS_KEY_ID is not configured")?;
    let secret_key = cfg
        .s3_secret_access_key
        .as_deref()
        .ok_or("TRACESHARK_S3_SECRET_ACCESS_KEY is not configured")?;

    let base_url = validate_remote_url(endpoint, cfg.allow_insecure_http)?;
    let prefix = normalize_prefix(&cfg.s3_prefix);
    let region = if cfg.s3_region.is_empty() {
        "us-east-1"
    } else {
        &cfg.s3_region
    };

    // 1. Fetch checkpoint manifest
    let ckpt_bytes = s3_get_object(
        client,
        &base_url,
        bucket,
        &format!("{}checkpoint.json", prefix),
        region,
        access_key,
        secret_key,
        cfg.s3_session_token.as_deref(),
    )
    .await?;
    let checkpoint: RemoteCheckpoint = serde_json::from_slice(&ckpt_bytes)
        .map_err(|e| format!("invalid remote checkpoint.json: {}", e))?;

    // 2. Pin remote Ed25519 public verifying key
    store
        .pin_remote_public_key(&checkpoint.public_key_hex)
        .map_err(|e| e.to_string())?;

    // 3. Validate all segment names strictly before downloading (zero path traversal)
    for seg_name in &checkpoint.segments {
        if !is_valid_segment_name(seg_name) {
            return Err(format!("rejected invalid remote segment name '{}'", seg_name));
        }
    }

    // 4. Download & install segments atomically
    let mut transferred = 0usize;
    for seg_name in &checkpoint.segments {
        let seg_bytes = s3_get_object(
            client,
            &base_url,
            bucket,
            &format!("{}ledger/{}", prefix, seg_name),
            region,
            access_key,
            secret_key,
            cfg.s3_session_token.as_deref(),
        )
        .await?;
        store
            .install_remote_segment(seg_name, &seg_bytes)
            .map_err(|e| e.to_string())?;
        transferred += 1;
    }

    // 5. Rebuild derived SQLite index & run full local cryptographic audit
    let reindexed = store.reindex().map_err(|e| e.to_string())?;
    let report = store.verify_ledger().map_err(|e| e.to_string())?;

    Ok(RemoteSyncResult {
        direction: "pull".to_string(),
        backend: format!("s3://{}/{}", bucket, prefix),
        records_synced: reindexed,
        segments_transferred: transferred,
        head_seq: store.head_seq(),
        head_hash: store.head_hash(),
        verified: Some(report),
    })
}

/// Pull newly sealed immutable records incrementally from a remote TraceShark collector
/// (`GET /api/v1/ledger/pubkey` + `GET /api/v1/ledger/export?from_seq=N`), cryptographically
/// verifying every SHA-256 hash link and Ed25519 signature locally before writing to disk.
pub async fn pull_from_collector(
    client: &reqwest::Client,
    store: &TraceStore,
    cfg: &RemoteConfig,
) -> Result<RemoteSyncResult, String> {
    let raw_url = cfg
        .remote_collector_url
        .as_deref()
        .ok_or("TRACESHARK_REMOTE_COLLECTOR_URL is not configured")?;
    let base = validate_remote_url(raw_url, cfg.allow_insecure_http)?;
    let base_str = base.as_str().trim_end_matches('/');

    // 1. Fetch & pin remote collector Ed25519 verifying key
    let mut pub_req = client.get(format!("{}/api/v1/ledger/pubkey", base_str));
    if let Some(tok) = &cfg.remote_collector_token {
        pub_req = pub_req.bearer_auth(tok);
    }
    let pub_resp = pub_req
        .send()
        .await
        .map_err(|e| format!("failed reaching remote collector: {}", e))?;
    if !pub_resp.status().is_success() {
        return Err(format!(
            "remote collector /api/v1/ledger/pubkey returned HTTP {}",
            pub_resp.status()
        ));
    }
    let pub_json: serde_json::Value = pub_resp
        .json()
        .await
        .map_err(|e| format!("invalid pubkey JSON from remote collector: {}", e))?;
    let pub_hex = pub_json
        .get("public_key_hex")
        .and_then(|v| v.as_str())
        .ok_or("remote collector pubkey response missing public_key_hex")?;

    store
        .pin_remote_public_key(pub_hex)
        .map_err(|e| e.to_string())?;

    // 2. Incrementally fetch and cryptographically verify records in batches of 500
    let mut synced = 0u64;
    loop {
        let from_seq = store.head_seq() + 1;
        let url = format!(
            "{}/api/v1/ledger/export?from_seq={}&limit=500",
            base_str, from_seq
        );
        let mut req = client.get(&url);
        if let Some(tok) = &cfg.remote_collector_token {
            req = req.bearer_auth(tok);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("failed fetching remote ledger batch: {}", e))?;
        if !resp.status().is_success() {
            return Err(format!(
                "remote collector export returned HTTP {}",
                resp.status()
            ));
        }
        let batch: Vec<SealedRecord> = resp
            .json()
            .await
            .map_err(|e| format!("invalid remote ledger batch JSON: {}", e))?;

        if batch.is_empty() {
            break;
        }
        let batch_len = batch.len();
        for rec in batch {
            store
                .append_verified_remote_record(rec)
                .map_err(|e| e.to_string())?;
            synced += 1;
        }
        if batch_len < 500 {
            break;
        }
    }

    let report = store.verify_ledger().map_err(|e| e.to_string())?;

    Ok(RemoteSyncResult {
        direction: "pull".to_string(),
        backend: base_str.to_string(),
        records_synced: synced,
        segments_transferred: 0,
        head_seq: store.head_seq(),
        head_hash: store.head_hash(),
        verified: Some(report),
    })
}

fn normalize_prefix(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("{}/", trimmed)
    }
}

#[allow(clippy::too_many_arguments)]
async fn s3_put_object(
    client: &reqwest::Client,
    endpoint: &Url,
    bucket: &str,
    object_key: &str,
    body: &[u8],
    content_type: &str,
    region: &str,
    access_key: &str,
    secret_key: &str,
    session_token: Option<&str>,
) -> Result<(), String> {
    let path = format!("/{}/{}", bucket.trim_matches('/'), object_key.trim_start_matches('/'));
    let full_url = format!("{}{}", endpoint.as_str().trim_end_matches('/'), path);
    let host = url_host_header(endpoint);
    let now = Utc::now();

    let headers = sign_s3_v4(
        "PUT",
        &path,
        &host,
        body,
        region,
        access_key,
        secret_key,
        session_token,
        now,
    );

    let mut req = client
        .put(&full_url)
        .header("content-type", content_type)
        .body(body.to_vec());
    for (k, v) in headers {
        req = req.header(k, v);
    }

    let resp = req
        .send()
        .await
        .map_err(|e| format!("S3 PUT {} failed: {}", object_key, e))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let err_body = resp.text().await.unwrap_or_default();
        return Err(format!(
            "S3 PUT {} returned HTTP {}: {}",
            object_key,
            status,
            err_body.chars().take(240).collect::<String>()
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn s3_get_object(
    client: &reqwest::Client,
    endpoint: &Url,
    bucket: &str,
    object_key: &str,
    region: &str,
    access_key: &str,
    secret_key: &str,
    session_token: Option<&str>,
) -> Result<Vec<u8>, String> {
    let path = format!("/{}/{}", bucket.trim_matches('/'), object_key.trim_start_matches('/'));
    let full_url = format!("{}{}", endpoint.as_str().trim_end_matches('/'), path);
    let host = url_host_header(endpoint);
    let now = Utc::now();

    let headers = sign_s3_v4(
        "GET",
        &path,
        &host,
        b"",
        region,
        access_key,
        secret_key,
        session_token,
        now,
    );

    let mut req = client.get(&full_url);
    for (k, v) in headers {
        req = req.header(k, v);
    }

    let resp = req
        .send()
        .await
        .map_err(|e| format!("S3 GET {} failed: {}", object_key, e))?;
    if !resp.status().is_success() {
        return Err(format!(
            "S3 GET {} returned HTTP {}",
            object_key,
            resp.status()
        ));
    }
    resp.bytes()
        .await
        .map(|b| b.to_vec())
        .map_err(|e| format!("S3 GET body read failed: {}", e))
}

fn url_host_header(url: &Url) -> String {
    let host = url.host_str().unwrap_or("");
    match url.port() {
        Some(p) => format!("{}:{}", host, p),
        None => host.to_string(),
    }
}

/// Pure-Rust AWS Signature Version 4 (SigV4) request signer for S3-compatible object storage.
#[allow(clippy::too_many_arguments)]
pub fn sign_s3_v4(
    method: &str,
    canonical_uri: &str,
    host: &str,
    payload: &[u8],
    region: &str,
    access_key: &str,
    secret_key: &str,
    session_token: Option<&str>,
    now: DateTime<Utc>,
) -> Vec<(String, String)> {
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let payload_hash = hex::encode(Sha256::digest(payload));

    let mut canonical_headers = format!(
        "host:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\n",
        host, payload_hash, amz_date
    );
    let mut signed_headers = "host;x-amz-content-sha256;x-amz-date".to_string();

    if let Some(tok) = session_token {
        canonical_headers.push_str(&format!("x-amz-security-token:{}\n", tok));
        signed_headers.push_str(";x-amz-security-token");
    }

    let canonical_request = format!(
        "{}\n{}\n\n{}\n{}\n{}",
        method, canonical_uri, canonical_headers, signed_headers, payload_hash
    );
    let canonical_request_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));

    let scope = format!("{}/{}/s3/aws4_request", date_stamp, region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        amz_date, scope, canonical_request_hash
    );

    let k_date = hmac_sha256(format!("AWS4{}", secret_key).as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
        access_key, scope, signed_headers, signature
    );

    let mut out = vec![
        ("x-amz-date".to_string(), amz_date),
        ("x-amz-content-sha256".to_string(), payload_hash),
        ("authorization".to_string(), authorization),
    ];
    if let Some(tok) = session_token {
        out.push(("x-amz-security-token".to_string(), tok.to_string()));
    }
    out
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(msg);
    mac.finalize().into_bytes().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn enforces_https_for_non_loopback_remotes() {
        assert!(validate_remote_url("https://s3.us-east-1.amazonaws.com", false).is_ok());
        assert!(validate_remote_url("http://127.0.0.1:9000", false).is_ok());
        assert!(validate_remote_url("http://minio.prod.internal:9000", false).is_err());
        assert!(validate_remote_url("http://minio.prod.internal:9000", true).is_ok());
    }

    #[test]
    fn produces_deterministic_aws_sigv4_signature() {
        let ts = Utc.with_ymd_and_hms(2026, 12, 29, 0, 0, 0).unwrap();
        let headers = sign_s3_v4(
            "PUT",
            "/traceshark-worm/checkpoint.json",
            "s3.us-east-1.amazonaws.com",
            b"{\"head_seq\":1}",
            "us-east-1",
            "AKIAEXAMPLEKEY",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            None,
            ts,
        );
        let auth = headers
            .iter()
            .find(|(k, _)| k == "authorization")
            .map(|(_, v)| v.as_str())
            .unwrap();
        assert!(auth.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLEKEY/20261229/us-east-1/s3/aws4_request"
        ));
        assert!(auth.contains("Signature="));
        assert_eq!(auth.split("Signature=").nth(1).unwrap().len(), 64);
    }
}
