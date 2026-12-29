// Copyright 2026 TraceShark Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

/// Default port chosen outside the crowded 8080/3000/5000 range.
pub const DEFAULT_PORT: u16 = 9740;
pub const DEFAULT_HOST: &str = "127.0.0.1";

/// Remote ledger storage & synchronization configuration.
///
/// Supports two complementary modes for storing captured traces remotely while analyzing locally:
/// 1. **S3-Compatible Object Storage (WORM / Object Lock ready)**: push immutable `.tslog`
///    segments, `ledger.key.pub`, and `checkpoint.json` to AWS S3, MinIO, Cloudflare R2, or Ceph,
///    and pull them locally for offline/local analysis and verification.
/// 2. **Remote TraceShark Collector Sync**: continuously or on-demand mirror cryptographically
///    sealed records from a remote TraceShark collector (e.g., running in Kubernetes) into a
///    local analyzer instance, verifying every SHA-256 hash link and Ed25519 signature locally.
#[derive(Debug, Clone, Default)]
pub struct RemoteConfig {
    /// S3-compatible endpoint URL (e.g. `https://s3.us-east-1.amazonaws.com` or `https://minio.internal:9000`)
    pub s3_endpoint: Option<String>,
    /// Target bucket name
    pub s3_bucket: Option<String>,
    /// AWS/S3 region (default: `us-east-1`)
    pub s3_region: String,
    /// Object key prefix (default: `traceshark/`)
    pub s3_prefix: String,
    /// Access key ID (from `TRACESHARK_S3_ACCESS_KEY_ID` or `AWS_ACCESS_KEY_ID`)
    pub s3_access_key_id: Option<String>,
    /// Secret access key (from `TRACESHARK_S3_SECRET_ACCESS_KEY` or `AWS_SECRET_ACCESS_KEY`)
    pub s3_secret_access_key: Option<String>,
    /// Optional session token for STS / IRSA temporary credentials
    pub s3_session_token: Option<String>,
    /// Automatically push newly sealed segments to remote S3 storage on interval (seconds; 0 = manual only)
    pub s3_auto_push_secs: u64,
    /// Remote TraceShark collector URL to pull sealed records from for local analysis
    pub remote_collector_url: Option<String>,
    /// Bearer token for authenticating to the remote TraceShark collector
    pub remote_collector_token: Option<String>,
    /// Interval in seconds for background pull from remote collector or S3 (0 = manual only)
    pub remote_pull_interval_secs: u64,
    /// Allow plain `http://` for local dev / internal MinIO or collector (default false -> HTTPS required except loopback)
    pub allow_insecure_http: bool,
}

impl RemoteConfig {
    pub fn s3_configured(&self) -> bool {
        self.s3_endpoint.is_some()
            && self.s3_bucket.is_some()
            && self.s3_access_key_id.is_some()
            && self.s3_secret_access_key.is_some()
    }

    pub fn collector_configured(&self) -> bool {
        self.remote_collector_url.is_some()
    }
}

/// Runtime configuration for the TraceShark server and capture engine.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct Config {
    pub bind_addr: SocketAddr,
    pub data_dir: PathBuf,
    pub api_token: Option<String>,
    pub max_body_bytes: usize,
    pub redact_secrets: bool,
    pub redact_pii: bool,
    pub read_only: bool,
    pub seed_demo: bool,
    pub proxy_upstreams: HashMap<String, String>,
    pub allowed_proxy_hosts: Vec<String>,
    pub cors_origin: Option<String>,
    pub remote: RemoteConfig,
}

impl Config {
    /// Resolve the bind `SocketAddr` from explicit `--bind`, or `--host` + `--port` (default `127.0.0.1:9740`).
    pub fn resolve_bind_addr(
        explicit_bind: Option<SocketAddr>,
        host: &str,
        port: u16,
    ) -> Result<SocketAddr, String> {
        if let Some(addr) = explicit_bind {
            return Ok(addr);
        }
        let ip: IpAddr = host
            .parse()
            .map_err(|e| format!("invalid --host IP '{}': {}", host, e))?;
        Ok(SocketAddr::new(ip, port))
    }

    pub fn default_proxy_upstreams() -> HashMap<String, String> {
        let mut map = HashMap::new();
        map.insert(
            "openai".to_string(),
            std::env::var("TRACESHARK_UPSTREAM_OPENAI")
                .unwrap_or_else(|_| "https://api.openai.com".to_string()),
        );
        map.insert(
            "anthropic".to_string(),
            std::env::var("TRACESHARK_UPSTREAM_ANTHROPIC")
                .unwrap_or_else(|_| "https://api.anthropic.com".to_string()),
        );
        map.insert(
            "gemini".to_string(),
            std::env::var("TRACESHARK_UPSTREAM_GEMINI")
                .unwrap_or_else(|_| "https://generativelanguage.googleapis.com".to_string()),
        );
        map.insert(
            "deepseek".to_string(),
            std::env::var("TRACESHARK_UPSTREAM_DEEPSEEK")
                .unwrap_or_else(|_| "https://api.deepseek.com".to_string()),
        );
        map.insert(
            "ollama".to_string(),
            std::env::var("TRACESHARK_UPSTREAM_OLLAMA")
                .unwrap_or_else(|_| "http://127.0.0.1:11434".to_string()),
        );
        map
    }

    pub fn default_allowed_proxy_hosts() -> Vec<String> {
        if let Ok(raw) = std::env::var("TRACESHARK_ALLOWED_PROXY_HOSTS") {
            return raw
                .split(',')
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
        }
        vec![
            "api.openai.com".to_string(),
            "api.anthropic.com".to_string(),
            "generativelanguage.googleapis.com".to_string(),
            "api.deepseek.com".to_string(),
            "127.0.0.1".to_string(),
            "localhost".to_string(),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_host_and_custom_port() {
        let addr = Config::resolve_bind_addr(None, "0.0.0.0", 9876).unwrap();
        assert_eq!(addr.to_string(), "0.0.0.0:9876");
    }

    #[test]
    fn explicit_bind_overrides_host_and_port() {
        let explicit: SocketAddr = "127.0.0.1:19999".parse().unwrap();
        let addr = Config::resolve_bind_addr(Some(explicit), "0.0.0.0", 9740).unwrap();
        assert_eq!(addr.to_string(), "127.0.0.1:19999");
    }
}
