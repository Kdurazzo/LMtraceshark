// Copyright 2026 Ken@Durazzo.us
// SPDX-License-Identifier: Apache-2.0

//! Persistent Settings Store (`<data_dir>/settings.json`, chmod `0600`) with sanitized
//! secret-safe API views and live hot-reload support.

use crate::config::{
    AuthConfig, Config, PullSourceKind, RemoteConfig, RemotePullSource, RetentionConfig,
};
use crate::security::auth::Role;
use crate::storage::remote::{check_ssrf_host, validate_remote_url};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// Full settings persisted to `<data_dir>/settings.json` (restrictive Unix mode 0600).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PersistedSettings {
    pub version: u32,
    pub host: String,
    pub port: u16,
    pub otlp_grpc_port: u16,
    pub max_body_bytes: usize,
    pub redact_secrets: bool,
    pub redact_pii: bool,
    pub read_only: bool,
    pub cors_origin: Option<String>,
    pub proxy_upstreams: HashMap<String, String>,
    pub allowed_proxy_hosts: Vec<String>,
    pub auth: AuthConfig,
    pub remote: RemoteConfig,
    pub retention: RetentionConfig,
    pub pull_sources: Vec<RemotePullSource>,
}

impl Default for PersistedSettings {
    fn default() -> Self {
        Self {
            version: 1,
            host: crate::config::DEFAULT_HOST.to_string(),
            port: crate::config::DEFAULT_PORT,
            otlp_grpc_port: crate::config::DEFAULT_OTLP_GRPC_PORT,
            max_body_bytes: 16 * 1024 * 1024,
            redact_secrets: true,
            redact_pii: false,
            read_only: false,
            cors_origin: None,
            proxy_upstreams: Config::default_proxy_upstreams(),
            allowed_proxy_hosts: Config::default_allowed_proxy_hosts(),
            auth: AuthConfig::default(),
            remote: RemoteConfig::default(),
            retention: RetentionConfig::default(),
            pull_sources: Vec::new(),
        }
    }
}

impl PersistedSettings {
    pub fn from_config(cfg: &Config) -> Self {
        Self {
            version: 1,
            host: cfg.host.clone(),
            port: cfg.port,
            otlp_grpc_port: cfg.otlp_grpc_port,
            max_body_bytes: cfg.max_body_bytes,
            redact_secrets: cfg.redact_secrets,
            redact_pii: cfg.redact_pii,
            read_only: cfg.read_only,
            cors_origin: cfg.cors_origin.clone(),
            proxy_upstreams: cfg.proxy_upstreams.clone(),
            allowed_proxy_hosts: cfg.allowed_proxy_hosts.clone(),
            auth: cfg.auth.clone(),
            remote: cfg.remote.clone(),
            retention: cfg.retention.clone(),
            pull_sources: cfg.pull_sources.clone(),
        }
    }

    pub fn apply_into_config(&self, cfg: &mut Config) {
        cfg.host = self.host.clone();
        cfg.port = self.port;
        cfg.otlp_grpc_port = self.otlp_grpc_port;
        cfg.max_body_bytes = self.max_body_bytes;
        cfg.redact_secrets = self.redact_secrets;
        cfg.redact_pii = self.redact_pii;
        cfg.read_only = self.read_only;
        cfg.cors_origin = self.cors_origin.clone();
        cfg.proxy_upstreams = self.proxy_upstreams.clone();
        cfg.allowed_proxy_hosts = self.allowed_proxy_hosts.clone();
        cfg.auth = self.auth.clone();
        cfg.remote = self.remote.clone();
        cfg.retention = self.retention.clone();
        cfg.pull_sources = self.pull_sources.clone();
    }

    pub fn path(data_dir: &Path) -> PathBuf {
        data_dir.join("settings.json")
    }

    pub fn load_if_exists(data_dir: &Path) -> Result<Option<Self>, String> {
        let p = Self::path(data_dir);
        if !p.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&p)
            .map_err(|e| format!("failed reading {}: {}", p.display(), e))?;
        let parsed: Self = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid settings.json: {}", e))?;
        Ok(Some(parsed))
    }

    /// Atomically persist settings to `<data_dir>/settings.json` with restrictive mode `0600`
    /// created upfront (zero `0644 -> 0600` TOCTOU window and unique temp path).
    pub fn save(&self, data_dir: &Path) -> Result<(), String> {
        fs::create_dir_all(data_dir).map_err(|e| format!("mkdir failed: {}", e))?;
        let path = Self::path(data_dir);
        let tmp = data_dir.join(format!(".settings.{}.tmp", uuid::Uuid::new_v4()));
        let encoded =
            serde_json::to_vec_pretty(self).map_err(|e| format!("serialize failed: {}", e))?;

        {
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts
                .open(&tmp)
                .map_err(|e| format!("create 0600 tmp failed: {}", e))?;
            file.write_all(&encoded)
                .map_err(|e| format!("write failed: {}", e))?;
            file.flush().map_err(|e| format!("flush failed: {}", e))?;
            file.sync_data()
                .map_err(|e| format!("fsync failed: {}", e))?;
        }

        if let Err(e) = fs::rename(&tmp, &path) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("atomic rename failed: {}", e));
        }
        Ok(())
    }
}

/// Sanitized read-only DTO for `GET /api/v1/settings` — NEVER returns raw secrets or tokens!
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SanitizedSettings {
    pub locked: bool,
    pub restart_required: bool,
    pub running_bind_addr: String,
    pub running_otlp_grpc_addr: Option<String>,
    pub host: String,
    pub port: u16,
    pub otlp_grpc_port: u16,
    pub max_body_bytes: usize,
    pub redact_secrets: bool,
    pub redact_pii: bool,
    pub read_only: bool,
    pub cors_origin: Option<String>,
    pub proxy_upstreams: HashMap<String, String>,
    pub allowed_proxy_hosts: Vec<String>,
    pub auth: SanitizedAuthSettings,
    pub remote: SanitizedRemoteSettings,
    pub retention: RetentionConfig,
    pub pull_sources: Vec<SanitizedPullSource>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SanitizedAuthSettings {
    pub enabled: bool,
    pub admin_token_configured: bool,
    pub collector_token_configured: bool,
    pub analyst_token_configured: bool,
    pub auditor_token_configured: bool,
    pub oidc_issuer: Option<String>,
    pub oidc_audience: Option<String>,
    pub oidc_jwks_uri: Option<String>,
    pub oidc_role_claim: String,
    pub oidc_admin_groups: Vec<String>,
    pub oidc_collector_groups: Vec<String>,
    pub oidc_analyst_groups: Vec<String>,
    pub oidc_auditor_groups: Vec<String>,
    pub oidc_default_role: Option<String>,
    pub allow_insecure_oidc_http: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SanitizedRemoteSettings {
    pub s3_endpoint: Option<String>,
    pub s3_bucket: Option<String>,
    pub s3_region: String,
    pub s3_prefix: String,
    pub s3_access_key_configured: bool,
    pub s3_secret_key_configured: bool,
    pub s3_session_token_configured: bool,
    pub s3_auto_push_secs: u64,
    pub remote_collector_url: Option<String>,
    pub remote_collector_token_configured: bool,
    pub remote_pull_interval_secs: u64,
    pub allow_insecure_http: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SanitizedPullSource {
    pub id: String,
    pub name: String,
    pub kind: PullSourceKind,
    pub enabled: bool,
    pub endpoint_url: String,
    pub auth_header: String,
    pub auth_scheme: String,
    pub auth_secret_configured: bool,
    pub provider_hint: Option<String>,
    pub trace_id_prefix: Option<String>,
    pub poll_interval_secs: u64,
    pub batch_limit: usize,
    pub allow_insecure_http: bool,
    pub extra_headers: BTreeMap<String, String>,
}

/// Startup-bound settings snapshot used to accurately detect when a server restart is required.
#[derive(Debug, Clone)]
pub struct RunningSnapshot {
    pub bind_addr: String,
    pub otlp_grpc_addr: Option<String>,
    pub read_only: bool,
    pub cors_origin: Option<String>,
    pub max_body_bytes: usize,
}

impl SanitizedPullSource {
    pub fn from_source(src: &RemotePullSource) -> Self {
        let masked_headers = src
            .extra_headers
            .iter()
            .map(|(k, v)| {
                let lower = k.to_ascii_lowercase();
                let is_sensitive = lower.contains("auth")
                    || lower.contains("key")
                    || lower.contains("token")
                    || lower.contains("secret")
                    || lower.contains("cookie")
                    || lower.contains("password");
                let safe_val = if is_sensitive {
                    "[REDACTED]".to_string()
                } else {
                    v.clone()
                };
                (k.clone(), safe_val)
            })
            .collect();

        Self {
            id: src.id.clone(),
            name: src.name.clone(),
            kind: src.kind.clone(),
            enabled: src.enabled,
            endpoint_url: sanitize_url_for_display(&src.endpoint_url),
            auth_header: src.auth_header.clone(),
            auth_scheme: src.auth_scheme.clone(),
            auth_secret_configured: src
                .auth_secret
                .as_deref()
                .map(|s| !s.is_empty())
                .unwrap_or(false),
            provider_hint: src.provider_hint.clone(),
            trace_id_prefix: src.trace_id_prefix.clone(),
            poll_interval_secs: src.poll_interval_secs,
            batch_limit: src.batch_limit,
            allow_insecure_http: src.allow_insecure_http,
            extra_headers: masked_headers,
        }
    }
}

fn sanitize_url_for_display(raw: &str) -> String {
    match url::Url::parse(raw.trim()) {
        Ok(mut u) => {
            let _ = u.set_username("");
            let _ = u.set_password(None);
            u.set_query(None);
            u.set_fragment(None);
            u.to_string()
        }
        Err(_) => raw.to_string(),
    }
}

impl SanitizedSettings {
    pub fn from_config(cfg: &Config, running: &RunningSnapshot) -> Self {
        let configured_bind = format!("{}:{}", cfg.host, cfg.port);
        let configured_grpc = if cfg.otlp_grpc_port == 0 || cfg.read_only {
            None
        } else {
            Some(format!("{}:{}", cfg.host, cfg.otlp_grpc_port))
        };
        let restart_required = configured_bind != running.bind_addr
            || configured_grpc.as_deref() != running.otlp_grpc_addr.as_deref()
            || cfg.read_only != running.read_only
            || cfg.cors_origin != running.cors_origin
            || cfg.max_body_bytes != running.max_body_bytes;

        Self {
            locked: cfg.lock_config,
            restart_required,
            running_bind_addr: running.bind_addr.clone(),
            running_otlp_grpc_addr: running.otlp_grpc_addr.clone(),
            host: cfg.host.clone(),
            port: cfg.port,
            otlp_grpc_port: cfg.otlp_grpc_port,
            max_body_bytes: cfg.max_body_bytes,
            redact_secrets: cfg.redact_secrets,
            redact_pii: cfg.redact_pii,
            read_only: cfg.read_only,
            cors_origin: cfg.cors_origin.clone(),
            proxy_upstreams: cfg.proxy_upstreams.clone(),
            allowed_proxy_hosts: cfg.allowed_proxy_hosts.clone(),
            auth: SanitizedAuthSettings {
                enabled: cfg.auth.enabled,
                admin_token_configured: non_empty(&cfg.auth.admin_token),
                collector_token_configured: non_empty(&cfg.auth.collector_token),
                analyst_token_configured: non_empty(&cfg.auth.analyst_token),
                auditor_token_configured: non_empty(&cfg.auth.auditor_token),
                oidc_issuer: cfg.auth.oidc_issuer.clone(),
                oidc_audience: cfg.auth.oidc_audience.clone(),
                oidc_jwks_uri: cfg.auth.oidc_jwks_uri.clone(),
                oidc_role_claim: cfg.auth.oidc_role_claim.clone(),
                oidc_admin_groups: cfg.auth.oidc_admin_groups.clone(),
                oidc_collector_groups: cfg.auth.oidc_collector_groups.clone(),
                oidc_analyst_groups: cfg.auth.oidc_analyst_groups.clone(),
                oidc_auditor_groups: cfg.auth.oidc_auditor_groups.clone(),
                oidc_default_role: cfg.auth.oidc_default_role.clone(),
                allow_insecure_oidc_http: cfg.auth.allow_insecure_oidc_http,
            },
            remote: SanitizedRemoteSettings {
                s3_endpoint: cfg.remote.s3_endpoint.clone(),
                s3_bucket: cfg.remote.s3_bucket.clone(),
                s3_region: cfg.remote.s3_region.clone(),
                s3_prefix: cfg.remote.s3_prefix.clone(),
                s3_access_key_configured: non_empty(&cfg.remote.s3_access_key_id),
                s3_secret_key_configured: non_empty(&cfg.remote.s3_secret_access_key),
                s3_session_token_configured: non_empty(&cfg.remote.s3_session_token),
                s3_auto_push_secs: cfg.remote.s3_auto_push_secs,
                remote_collector_url: cfg.remote.remote_collector_url.clone(),
                remote_collector_token_configured: non_empty(&cfg.remote.remote_collector_token),
                remote_pull_interval_secs: cfg.remote.remote_pull_interval_secs,
                allow_insecure_http: cfg.remote.allow_insecure_http,
            },
            retention: cfg.retention.clone(),
            pull_sources: cfg
                .pull_sources
                .iter()
                .map(SanitizedPullSource::from_source)
                .collect(),
        }
    }
}

/// Update DTO accepted by `PUT /api/v1/settings`.
/// Omitting a secret preserves its existing stored value; passing `clear_* = true` removes it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SettingsUpdateRequest {
    pub host: Option<String>,
    pub port: Option<u16>,
    pub otlp_grpc_port: Option<u16>,
    pub max_body_bytes: Option<usize>,
    pub redact_secrets: Option<bool>,
    pub redact_pii: Option<bool>,
    pub read_only: Option<bool>,
    pub cors_origin: Option<String>,
    pub proxy_upstreams: Option<HashMap<String, String>>,
    pub allowed_proxy_hosts: Option<Vec<String>>,
    pub auth: Option<AuthSettingsUpdate>,
    pub remote: Option<RemoteSettingsUpdate>,
    pub retention: Option<RetentionConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthSettingsUpdate {
    pub enabled: Option<bool>,
    pub admin_token: Option<String>,
    pub clear_admin_token: bool,
    pub collector_token: Option<String>,
    pub clear_collector_token: bool,
    pub analyst_token: Option<String>,
    pub clear_analyst_token: bool,
    pub auditor_token: Option<String>,
    pub clear_auditor_token: bool,
    pub oidc_issuer: Option<String>,
    pub oidc_audience: Option<String>,
    pub oidc_jwks_uri: Option<String>,
    pub oidc_role_claim: Option<String>,
    pub oidc_admin_groups: Option<Vec<String>>,
    pub oidc_collector_groups: Option<Vec<String>>,
    pub oidc_analyst_groups: Option<Vec<String>>,
    pub oidc_auditor_groups: Option<Vec<String>>,
    pub oidc_default_role: Option<String>,
    pub allow_insecure_oidc_http: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RemoteSettingsUpdate {
    pub s3_endpoint: Option<String>,
    pub s3_bucket: Option<String>,
    pub s3_region: Option<String>,
    pub s3_prefix: Option<String>,
    pub s3_access_key_id: Option<String>,
    pub clear_s3_access_key_id: bool,
    pub s3_secret_access_key: Option<String>,
    pub clear_s3_secret_access_key: bool,
    pub s3_session_token: Option<String>,
    pub clear_s3_session_token: bool,
    pub s3_auto_push_secs: Option<u64>,
    pub remote_collector_url: Option<String>,
    pub remote_collector_token: Option<String>,
    pub clear_remote_collector_token: bool,
    pub remote_pull_interval_secs: Option<u64>,
    pub allow_insecure_http: Option<bool>,
}

/// Validate an explicit CORS origin strictly (`http(s)://host[:port]`, no wildcard `*` or `null`).
pub fn validate_cors_origin(raw: &str) -> Result<String, String> {
    let t = raw.trim();
    if t == "*" || t.eq_ignore_ascii_case("null") {
        return Err("wildcard '*' or 'null' CORS origin is not allowed; specify an explicit origin such as https://traceshark.internal".into());
    }
    if t.chars().any(|c| c.is_control()) {
        return Err("cors_origin cannot contain control characters".into());
    }
    let parsed =
        url::Url::parse(t).map_err(|e| format!("invalid cors_origin '{}': {}", t, e))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("cors_origin must use http:// or https://".into());
    }
    if parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || (parsed.path() != "/" && !parsed.path().is_empty())
    {
        return Err("cors_origin must be a bare origin (http(s)://host[:port]) without path, query, or credentials".into());
    }
    Ok(t.trim_end_matches('/').to_string())
}

/// Apply and validate a `SettingsUpdateRequest` onto a cloned `Config`, returning the validated
/// updated `Config` (or a clear validation error without mutating live state).
pub fn apply_settings_update(
    current: &Config,
    req: SettingsUpdateRequest,
) -> Result<Config, String> {
    if current.lock_config {
        return Err("Configuration is locked (--lock-config / TRACESHARK_LOCK_CONFIG=true)".into());
    }

    let mut next = current.clone();

    if let Some(host) = req.host {
        let trimmed = host.trim();
        trimmed
            .parse::<IpAddr>()
            .map_err(|e| format!("invalid host IP '{}': {}", trimmed, e))?;
        next.host = trimmed.to_string();
    }
    if let Some(port) = req.port {
        if port == 0 {
            return Err("HTTP port must be between 1 and 65535".into());
        }
        next.port = port;
    }
    if let Some(grpc_port) = req.otlp_grpc_port {
        next.otlp_grpc_port = grpc_port;
    }
    if let Some(max_bytes) = req.max_body_bytes {
        if !(65_536..=134_217_728).contains(&max_bytes) {
            return Err("max_body_bytes must be between 64 KiB and 128 MiB".into());
        }
        next.max_body_bytes = max_bytes;
    }
    if let Some(v) = req.redact_secrets {
        next.redact_secrets = v;
    }
    if let Some(v) = req.redact_pii {
        next.redact_pii = v;
    }
    if let Some(v) = req.read_only {
        next.read_only = v;
    }
    if let Some(origin) = req.cors_origin {
        let t = origin.trim();
        next.cors_origin = if t.is_empty() {
            None
        } else {
            Some(validate_cors_origin(t)?)
        };
    }
    if let Some(upstreams) = req.proxy_upstreams {
        if upstreams.len() > 64 {
            return Err("at most 64 proxy upstreams may be configured".into());
        }
        for (k, v) in &upstreams {
            let parsed = url::Url::parse(v)
                .map_err(|e| format!("invalid proxy upstream URL for '{}': {}", k, e))?;
            if !matches!(parsed.scheme(), "http" | "https") {
                return Err(format!(
                    "proxy upstream '{}' must use http:// or https://",
                    k
                ));
            }
            if let Some(host) = parsed.host_str() {
                check_ssrf_host(host)?;
            } else {
                return Err(format!("proxy upstream '{}' missing host", k));
            }
        }
        next.proxy_upstreams = upstreams;
    }
    if let Some(hosts) = req.allowed_proxy_hosts {
        if hosts.len() > 128 {
            return Err("at most 128 allowed_proxy_hosts may be configured".into());
        }
        let mut cleaned = Vec::with_capacity(hosts.len());
        for h in hosts {
            let t = h.trim().to_ascii_lowercase();
            if t.is_empty() {
                continue;
            }
            check_ssrf_host(&t)?;
            cleaned.push(t);
        }
        next.allowed_proxy_hosts = cleaned;
    }

    if let Some(a) = req.auth {
        apply_secret_field(&mut next.auth.admin_token, a.admin_token, a.clear_admin_token);
        apply_secret_field(
            &mut next.auth.collector_token,
            a.collector_token,
            a.clear_collector_token,
        );
        apply_secret_field(
            &mut next.auth.analyst_token,
            a.analyst_token,
            a.clear_analyst_token,
        );
        apply_secret_field(
            &mut next.auth.auditor_token,
            a.auditor_token,
            a.clear_auditor_token,
        );
        if let Some(v) = a.allow_insecure_oidc_http {
            next.auth.allow_insecure_oidc_http = v;
        }
        if let Some(v) = a.oidc_issuer {
            let opt = opt_non_empty(v);
            if let Some(ref iss) = opt {
                validate_remote_url(iss, next.auth.allow_insecure_oidc_http)
                    .map_err(|e| format!("invalid oidc_issuer: {}", e))?;
            }
            next.auth.oidc_issuer = opt;
        }
        if let Some(v) = a.oidc_audience {
            next.auth.oidc_audience = opt_non_empty(v);
        }
        if let Some(v) = a.oidc_jwks_uri {
            let opt = opt_non_empty(v);
            if let Some(ref uri) = opt {
                validate_remote_url(uri, next.auth.allow_insecure_oidc_http)
                    .map_err(|e| format!("invalid oidc_jwks_uri: {}", e))?;
            }
            next.auth.oidc_jwks_uri = opt;
        }
        if let Some(v) = a.oidc_role_claim {
            let t = v.trim();
            next.auth.oidc_role_claim = if t.is_empty() {
                "roles".to_string()
            } else {
                t.to_string()
            };
        }
        if let Some(v) = a.oidc_admin_groups {
            next.auth.oidc_admin_groups = clean_vec(v);
        }
        if let Some(v) = a.oidc_collector_groups {
            next.auth.oidc_collector_groups = clean_vec(v);
        }
        if let Some(v) = a.oidc_analyst_groups {
            next.auth.oidc_analyst_groups = clean_vec(v);
        }
        if let Some(v) = a.oidc_auditor_groups {
            next.auth.oidc_auditor_groups = clean_vec(v);
        }
        if let Some(v) = a.oidc_default_role {
            let opt = opt_non_empty(v);
            if let Some(ref role_str) = opt {
                if Role::parse(role_str).is_none() {
                    return Err(format!(
                        "invalid oidc_default_role '{}'; expected admin, analyst, collector, or auditor",
                        role_str
                    ));
                }
            }
            next.auth.oidc_default_role = opt;
        }
        if let Some(enabled) = a.enabled {
            next.auth.enabled = enabled;
        }

        // Lockout-prevention guardrail: refuse enabling RBAC/OIDC with zero valid Admin/OIDC credentials
        if next.auth.enabled && !next.auth.has_credentials_configured() {
            return Err(
                "Cannot enable RBAC/OIDC without configuring an Admin token or an OIDC Issuer/JWKS URI (lockout prevention)"
                    .into(),
            );
        }
    }

    if let Some(r) = req.remote {
        if let Some(v) = r.allow_insecure_http {
            next.remote.allow_insecure_http = v;
        }
        if let Some(v) = r.s3_endpoint {
            let opt = opt_non_empty(v);
            if let Some(ref ep) = opt {
                validate_remote_url(ep, next.remote.allow_insecure_http)
                    .map_err(|e| format!("invalid s3_endpoint: {}", e))?;
            }
            next.remote.s3_endpoint = opt;
        }
        if let Some(v) = r.s3_bucket {
            let opt = opt_non_empty(v);
            if let Some(ref b) = opt {
                if b.chars().any(|c| c.is_control() || c == '/') {
                    return Err("invalid s3_bucket name".into());
                }
            }
            next.remote.s3_bucket = opt;
        }
        if let Some(v) = r.s3_region {
            let t = v.trim();
            if t.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return Err("invalid s3_region".into());
            }
            next.remote.s3_region = if t.is_empty() {
                "us-east-1".to_string()
            } else {
                t.to_string()
            };
        }
        if let Some(v) = r.s3_prefix {
            if v.chars().any(|c| c.is_control()) {
                return Err("invalid s3_prefix".into());
            }
            next.remote.s3_prefix = v.trim().to_string();
        }
        apply_secret_field(
            &mut next.remote.s3_access_key_id,
            r.s3_access_key_id,
            r.clear_s3_access_key_id,
        );
        apply_secret_field(
            &mut next.remote.s3_secret_access_key,
            r.s3_secret_access_key,
            r.clear_s3_secret_access_key,
        );
        if let Some(ref tok) = r.s3_session_token {
            if tok.chars().any(|c| c.is_control()) {
                return Err("s3_session_token cannot contain control characters".into());
            }
        }
        apply_secret_field(
            &mut next.remote.s3_session_token,
            r.s3_session_token,
            r.clear_s3_session_token,
        );
        if let Some(v) = r.s3_auto_push_secs {
            next.remote.s3_auto_push_secs = v;
        }
        if let Some(v) = r.remote_collector_url {
            let opt = opt_non_empty(v);
            if let Some(ref u) = opt {
                validate_remote_url(u, next.remote.allow_insecure_http)
                    .map_err(|e| format!("invalid remote_collector_url: {}", e))?;
            }
            next.remote.remote_collector_url = opt;
        }
        apply_secret_field(
            &mut next.remote.remote_collector_token,
            r.remote_collector_token,
            r.clear_remote_collector_token,
        );
        if let Some(v) = r.remote_pull_interval_secs {
            next.remote.remote_pull_interval_secs = v;
        }
    }

    if let Some(ret) = req.retention {
        next.retention = ret;
    }

    Ok(next)
}

fn non_empty(opt: &Option<String>) -> bool {
    opt.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false)
}

fn opt_non_empty(s: String) -> Option<String> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

fn clean_vec(v: Vec<String>) -> Vec<String> {
    v.into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn apply_secret_field(target: &mut Option<String>, incoming: Option<String>, clear: bool) {
    if clear {
        *target = None;
    } else if let Some(val) = incoming {
        let t = val.trim();
        if !t.is_empty() {
            *target = Some(t.to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cfg() -> Config {
        Config {
            host: "127.0.0.1".into(),
            port: 9740,
            bind_addr: "127.0.0.1:9740".parse().unwrap(),
            otlp_grpc_port: 4317,
            otlp_grpc_addr: Some("127.0.0.1:4317".parse().unwrap()),
            data_dir: PathBuf::from("./data"),
            auth: AuthConfig::default(),
            max_body_bytes: 16 * 1024 * 1024,
            redact_secrets: true,
            redact_pii: false,
            read_only: false,
            lock_config: false,
            seed_demo: false,
            proxy_upstreams: Config::default_proxy_upstreams(),
            allowed_proxy_hosts: Config::default_allowed_proxy_hosts(),
            cors_origin: None,
            remote: RemoteConfig::default(),
            retention: RetentionConfig::default(),
            pull_sources: vec![],
        }
    }

    #[test]
    fn lockout_guardrail_prevents_enabling_rbac_without_credentials() {
        let cfg = sample_cfg();
        let req = SettingsUpdateRequest {
            auth: Some(AuthSettingsUpdate {
                enabled: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        };
        let err = apply_settings_update(&cfg, req).unwrap_err();
        assert!(err.contains("lockout prevention"));

        // Providing an admin token allows enabling RBAC cleanly
        let ok_req = SettingsUpdateRequest {
            auth: Some(AuthSettingsUpdate {
                enabled: Some(true),
                admin_token: Some("strong-admin-token".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let updated = apply_settings_update(&cfg, ok_req).unwrap();
        assert!(updated.auth.enabled);
        let running = RunningSnapshot {
            bind_addr: "127.0.0.1:9740".into(),
            otlp_grpc_addr: Some("127.0.0.1:4317".into()),
            read_only: false,
            cors_origin: None,
            max_body_bytes: 16 * 1024 * 1024,
        };
        let sanitized = SanitizedSettings::from_config(&updated, &running);
        assert!(sanitized.auth.admin_token_configured);
        let json = serde_json::to_string(&sanitized).unwrap();
        assert!(!json.contains("strong-admin-token"));
    }

    #[test]
    fn rejects_wildcard_cors_and_redacts_sensitive_puller_headers() {
        let cfg = sample_cfg();
        assert!(apply_settings_update(
            &cfg,
            SettingsUpdateRequest {
                cors_origin: Some("*".into()),
                ..Default::default()
            }
        )
        .is_err());
        assert!(apply_settings_update(
            &cfg,
            SettingsUpdateRequest {
                cors_origin: Some("https://traceshark.internal".into()),
                ..Default::default()
            }
        )
        .is_ok());

        let mut extra = BTreeMap::new();
        extra.insert("X-Custom-Api-Key".into(), "secret-val".into());
        extra.insert("OpenAI-Organization".into(), "org-123".into());
        let src = RemotePullSource {
            id: "test".into(),
            name: "Test".into(),
            endpoint_url: "https://user:pass@api.example.com/v1/traces?api_key=leak".into(),
            extra_headers: extra,
            ..RemotePullSource::default()
        };
        let sanitized = SanitizedPullSource::from_source(&src);
        assert_eq!(sanitized.endpoint_url, "https://api.example.com/v1/traces");
        assert_eq!(
            sanitized.extra_headers.get("X-Custom-Api-Key").map(String::as_str),
            Some("[REDACTED]")
        );
        assert_eq!(
            sanitized.extra_headers.get("OpenAI-Organization").map(String::as_str),
            Some("org-123")
        );
    }

    #[test]
    fn lock_config_blocks_runtime_settings_mutation() {
        let mut cfg = sample_cfg();
        cfg.lock_config = true;
        let req = SettingsUpdateRequest {
            redact_pii: Some(true),
            ..Default::default()
        };
        assert!(apply_settings_update(&cfg, req).is_err());
    }

    #[test]
    fn persists_and_reloads_settings_with_0600_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = sample_cfg();
        cfg.port = 9888;
        cfg.redact_pii = true;
        let persisted = PersistedSettings::from_config(&cfg);
        persisted.save(dir.path()).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(PersistedSettings::path(dir.path()))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let loaded = PersistedSettings::load_if_exists(dir.path())
            .unwrap()
            .unwrap();
        assert_eq!(loaded.port, 9888);
        assert!(loaded.redact_pii);
    }
}
