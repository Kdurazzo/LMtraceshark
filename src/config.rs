// Copyright 2026 Ken@Durazzo.us
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

/// Default HTTP port chosen outside the crowded 8080/3000/5000 range.
pub const DEFAULT_PORT: u16 = 9740;
pub const DEFAULT_HOST: &str = "127.0.0.1";
/// Standard OpenTelemetry OTLP/gRPC port (set to 0 to disable).
pub const DEFAULT_OTLP_GRPC_PORT: u16 = 4317;

/// Multi-user OIDC + RBAC configuration.
#[derive(Debug, Clone, Default)]
pub struct AuthConfig {
    /// Static admin Bearer token (full RBAC privileges)
    pub admin_token: Option<String>,
    /// Static collector service token (ingest / OTLP / proxy / S3 push only)
    pub collector_token: Option<String>,
    /// Static analyst token (read / filter / flow / stats / export / pull)
    pub analyst_token: Option<String>,
    /// Static auditor token (ledger verify / pubkey / range export / retention status)
    pub auditor_token: Option<String>,

    /// OIDC Issuer URL (e.g. `https://accounts.google.com`, `https://keycloak.internal/realms/prod`)
    pub oidc_issuer: Option<String>,
    /// Expected JWT `aud` claim (recommended in production)
    pub oidc_audience: Option<String>,
    /// Explicit JWKS URI override (discovered via `<issuer>/.well-known/openid-configuration` if omitted)
    pub oidc_jwks_uri: Option<String>,
    /// Dotted claim path carrying roles/groups (default: `roles`, also checks `groups` & `realm_access.roles`)
    pub oidc_role_claim: String,
    /// Group/role claim values mapped to Admin
    pub oidc_admin_groups: Vec<String>,
    /// Group/role claim values mapped to Collector
    pub oidc_collector_groups: Vec<String>,
    /// Group/role claim values mapped to Analyst
    pub oidc_analyst_groups: Vec<String>,
    /// Group/role claim values mapped to Auditor
    pub oidc_auditor_groups: Vec<String>,
    /// Optional fallback role if a valid OIDC JWT matches no explicit group (`none` = fail-closed)
    pub oidc_default_role: Option<String>,
    /// Allow plain HTTP OIDC discovery/JWKS on non-loopback hosts (dev only)
    pub allow_insecure_oidc_http: bool,
}

impl AuthConfig {
    pub fn is_enabled(&self) -> bool {
        self.admin_token.is_some()
            || self.collector_token.is_some()
            || self.analyst_token.is_some()
            || self.auditor_token.is_some()
            || self.oidc_issuer.is_some()
            || self.oidc_jwks_uri.is_some()
    }

    pub fn oidc_enabled(&self) -> bool {
        self.oidc_issuer.is_some() || self.oidc_jwks_uri.is_some()
    }
}

/// Retention & Cold-Tier Compaction policy.
#[derive(Debug, Clone)]
pub struct RetentionConfig {
    /// Days to retain records in the hot derived SQLite index (`0` = unlimited)
    pub hot_days: u64,
    /// Maximum records retained in the hot derived SQLite index (`0` = unlimited)
    pub max_hot_records: u64,
    /// Background compaction interval in seconds (`0` = manual/on-demand only)
    pub compact_interval_secs: u64,
    /// Archive cold immutable `.tslog` segments to configured S3/WORM bucket before retiring local copies
    pub archive_to_s3: bool,
    /// Prune retired local cold `.tslog` segments after S3 archival (writes signed Cold-Tier Anchor)
    pub prune_archived_segments: bool,
    /// Safety guard: refuse pruning local `.tslog` segments without verified S3 archival unless true
    pub allow_local_prune_without_s3: bool,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            hot_days: 30,
            max_hot_records: 0,
            compact_interval_secs: 0,
            archive_to_s3: true,
            prune_archived_segments: false,
            allow_local_prune_without_s3: false,
        }
    }
}

/// Remote ledger storage & synchronization configuration.
#[derive(Debug, Clone, Default)]
pub struct RemoteConfig {
    pub s3_endpoint: Option<String>,
    pub s3_bucket: Option<String>,
    pub s3_region: String,
    pub s3_prefix: String,
    pub s3_access_key_id: Option<String>,
    pub s3_secret_access_key: Option<String>,
    pub s3_session_token: Option<String>,
    pub s3_auto_push_secs: u64,
    pub remote_collector_url: Option<String>,
    pub remote_collector_token: Option<String>,
    pub remote_pull_interval_secs: u64,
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
    pub otlp_grpc_addr: Option<SocketAddr>,
    pub data_dir: PathBuf,
    pub auth: AuthConfig,
    pub max_body_bytes: usize,
    pub redact_secrets: bool,
    pub redact_pii: bool,
    pub read_only: bool,
    pub seed_demo: bool,
    pub proxy_upstreams: HashMap<String, String>,
    pub allowed_proxy_hosts: Vec<String>,
    pub cors_origin: Option<String>,
    pub remote: RemoteConfig,
    pub retention: RetentionConfig,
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

    pub fn resolve_grpc_addr(host: &str, grpc_port: u16) -> Result<Option<SocketAddr>, String> {
        if grpc_port == 0 {
            return Ok(None);
        }
        let ip: IpAddr = host
            .parse()
            .map_err(|e| format!("invalid --host IP '{}': {}", host, e))?;
        Ok(Some(SocketAddr::new(ip, grpc_port)))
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

pub fn split_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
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

    #[test]
    fn disables_grpc_when_port_zero() {
        assert!(Config::resolve_grpc_addr("127.0.0.1", 0).unwrap().is_none());
        assert_eq!(
            Config::resolve_grpc_addr("127.0.0.1", 4317)
                .unwrap()
                .unwrap()
                .to_string(),
            "127.0.0.1:4317"
        );
    }
}
