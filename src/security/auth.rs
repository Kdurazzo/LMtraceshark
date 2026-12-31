// Copyright 2026 Ken@Durazzo.us
// SPDX-License-Identifier: Apache-2.0

//! Multi-User OIDC JWT Verification & Role-Based Access Control (RBAC).
//!
//! Security properties:
//! - Enforces an explicit asymmetric JWT algorithm allowlist (`RS256`, `RS384`, `RS512`, `ES256`,
//!   `ES384`, `EdDSA`), blocking `alg: none` and HMAC algorithm-confusion attacks.
//! - Discovers JWKS via OIDC Discovery (`/.well-known/openid-configuration`) over HTTPS (with
//!   5-minute TTL caching and automatic single refresh on key-rotation `kid` misses).
//! - Validates `iss`, `aud` (when configured), `exp`, and `nbf`.
//! - Supports 4 least-privilege RBAC roles (`Admin`, `Collector`, `Analyst`, `Auditor`) via either
//!   OIDC group/role claims or constant-time role-scoped static service tokens.
//! - Fail-closed by default when an OIDC JWT matches no configured role mapping.

use crate::config::AuthConfig;
use crate::security::crypto::constant_time_eq;
use crate::storage::remote::validate_remote_url;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

const JWKS_TTL: Duration = Duration::from_secs(300);
/// Minimum cooldown between JWKS refreshes on unknown `kid` to prevent cache-miss DoS against IdPs.
const JWKS_MIN_REFRESH_COOLDOWN: Duration = Duration::from_secs(15);

/// Explicit asymmetric algorithm allowlist — rejects `none` and `HS*` confusion attacks.
const ALLOWED_OIDC_ALGS: &[Algorithm] = &[
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::EdDSA,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Auditor,
    Collector,
    Analyst,
    Admin,
}

impl Role {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "admin" | "administrator" => Some(Self::Admin),
            "analyst" | "viewer" | "reader" => Some(Self::Analyst),
            "collector" | "writer" | "ingest" => Some(Self::Collector),
            "auditor" | "compliance" => Some(Self::Auditor),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Analyst => "analyst",
            Self::Collector => "collector",
            Self::Auditor => "auditor",
        }
    }

    pub fn has_permission(&self, perm: Permission) -> bool {
        match self {
            Self::Admin => true,
            Self::Collector => matches!(
                perm,
                Permission::ReadStatus | Permission::WriteTraces | Permission::RemotePush
            ),
            Self::Analyst => matches!(
                perm,
                Permission::ReadStatus
                    | Permission::ReadTraces
                    | Permission::ExportTraces
                    | Permission::VerifyLedger
                    | Permission::ExportLedger
                    | Permission::RemotePull
            ),
            Self::Auditor => matches!(
                perm,
                Permission::ReadStatus | Permission::VerifyLedger | Permission::ExportLedger
            ),
        }
    }

    pub fn permissions(&self) -> Vec<&'static str> {
        let all = [
            (Permission::ReadStatus, "read_status"),
            (Permission::ReadTraces, "read_traces"),
            (Permission::ExportTraces, "export_traces"),
            (Permission::WriteTraces, "write_traces"),
            (Permission::VerifyLedger, "verify_ledger"),
            (Permission::ExportLedger, "export_ledger"),
            (Permission::RemotePush, "remote_push"),
            (Permission::RemotePull, "remote_pull"),
            (Permission::ManageRetention, "manage_retention"),
            (Permission::AdminAction, "admin"),
        ];
        all.into_iter()
            .filter(|(p, _)| self.has_permission(*p))
            .map(|(_, name)| name)
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permission {
    ReadStatus,
    ReadTraces,
    ExportTraces,
    WriteTraces,
    VerifyLedger,
    ExportLedger,
    RemotePush,
    RemotePull,
    ManageRetention,
    AdminAction,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Principal {
    pub subject: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub role: Role,
    pub auth_method: String,
    pub permissions: Vec<String>,
}

impl Principal {
    pub fn new(
        subject: impl Into<String>,
        email: Option<String>,
        display_name: Option<String>,
        role: Role,
        auth_method: impl Into<String>,
    ) -> Self {
        Self {
            subject: subject.into(),
            email,
            display_name,
            role,
            auth_method: auth_method.into(),
            permissions: role.permissions().into_iter().map(String::from).collect(),
        }
    }

    pub fn local_dev() -> Self {
        Self::new(
            "local-dev",
            None,
            Some("Local Developer".to_string()),
            Role::Admin,
            "local_dev",
        )
    }

    pub fn can(&self, perm: Permission) -> bool {
        self.role.has_permission(perm)
    }
}

#[derive(Debug, Clone)]
struct CachedJwks {
    jwks: JwkSet,
    fetched_at: Instant,
}

#[derive(Clone)]
pub struct AuthEngine {
    cfg: Arc<RwLock<AuthConfig>>,
    http: reqwest::Client,
    jwks_cache: Arc<RwLock<Option<CachedJwks>>>,
}

impl AuthEngine {
    pub fn new(cfg: AuthConfig, http: reqwest::Client) -> Self {
        Self {
            cfg: Arc::new(RwLock::new(cfg)),
            http,
            jwks_cache: Arc::new(RwLock::new(None)),
        }
    }

    /// Hot-reload RBAC / OIDC configuration at runtime (clears JWKS cache so new issuer/URI takes effect immediately).
    pub async fn reload(&self, new_cfg: AuthConfig) {
        {
            let mut guard = self.cfg.write().await;
            *guard = new_cfg;
        }
        let mut cache = self.jwks_cache.write().await;
        *cache = None;
    }

    /// Construct an AuthEngine pre-loaded with a static JWKS (primarily for deterministic testing).
    #[cfg(test)]
    pub fn with_static_jwks(cfg: AuthConfig, jwks: JwkSet) -> Self {
        Self {
            cfg: Arc::new(RwLock::new(cfg)),
            http: reqwest::Client::new(),
            jwks_cache: Arc::new(RwLock::new(Some(CachedJwks {
                jwks,
                fetched_at: Instant::now(),
            }))),
        }
    }

    pub async fn is_enabled(&self) -> bool {
        self.cfg.read().await.is_enabled()
    }

    pub async fn oidc_enabled(&self) -> bool {
        self.cfg.read().await.oidc_enabled()
    }

    pub async fn oidc_issuer(&self) -> Option<String> {
        self.cfg.read().await.oidc_issuer.clone()
    }

    /// Authenticate a raw Bearer / `X-TraceShark-Token` credential into an RBAC [`Principal`].
    pub async fn authenticate(&self, token: Option<&str>) -> Result<Principal, String> {
        let cfg = self.cfg.read().await.clone();
        if !cfg.is_enabled() {
            return Ok(Principal::local_dev());
        }

        let Some(raw) = token.map(str::trim).filter(|s| !s.is_empty()) else {
            return Err("missing authentication token".to_string());
        };

        // 1. Check constant-time static role-scoped service tokens
        if let Some(admin) = &cfg.admin_token {
            if constant_time_eq(raw, admin) {
                return Ok(Principal::new(
                    "token:admin",
                    None,
                    Some("Admin Token".to_string()),
                    Role::Admin,
                    "static_token",
                ));
            }
        }
        if let Some(collector) = &cfg.collector_token {
            if constant_time_eq(raw, collector) {
                return Ok(Principal::new(
                    "token:collector",
                    None,
                    Some("Collector Token".to_string()),
                    Role::Collector,
                    "static_token",
                ));
            }
        }
        if let Some(analyst) = &cfg.analyst_token {
            if constant_time_eq(raw, analyst) {
                return Ok(Principal::new(
                    "token:analyst",
                    None,
                    Some("Analyst Token".to_string()),
                    Role::Analyst,
                    "static_token",
                ));
            }
        }
        if let Some(auditor) = &cfg.auditor_token {
            if constant_time_eq(raw, auditor) {
                return Ok(Principal::new(
                    "token:auditor",
                    None,
                    Some("Auditor Token".to_string()),
                    Role::Auditor,
                    "static_token",
                ));
            }
        }

        // 2. OIDC JWT verification (RS256/RS384/RS512/ES256/ES384/EdDSA)
        if cfg.oidc_enabled() && raw.split('.').count() == 3 {
            return self.verify_oidc_jwt(&cfg, raw).await;
        }

        Err("invalid credentials".to_string())
    }

    async fn verify_oidc_jwt(&self, cfg: &AuthConfig, jwt: &str) -> Result<Principal, String> {
        let header =
            decode_header(jwt).map_err(|e| format!("malformed JWT header: {}", e))?;

        // Explicitly reject `alg: none` and symmetric HMAC algorithms (`HS256`/`HS384`/`HS512`)
        if !ALLOWED_OIDC_ALGS.contains(&header.alg) {
            return Err(format!(
                "disallowed JWT signing algorithm '{:?}'; only asymmetric OIDC algorithms are accepted",
                header.alg
            ));
        }

        let jwk = self.resolve_jwk(cfg, header.kid.as_deref()).await?;
        if matches!(
            jwk.common.public_key_use,
            Some(jsonwebtoken::jwk::PublicKeyUse::Encryption)
        ) {
            return Err("refusing JWK with use='enc' for JWT signature verification".to_string());
        }
        if let Some(jwk_alg) = jwk.common.key_algorithm {
            let expected = format!("{:?}", header.alg);
            let actual = format!("{:?}", jwk_alg);
            if actual != expected {
                return Err(format!(
                    "JWK key algorithm '{}' does not match JWT header algorithm '{}'",
                    actual, expected
                ));
            }
        }
        let decoding_key = DecodingKey::from_jwk(&jwk)
            .map_err(|e| format!("failed building decoding key from JWK: {}", e))?;

        let mut validation = Validation::new(header.alg);
        validation.leeway = 60;
        validation.validate_exp = true;
        validation.validate_nbf = true;
        if let Some(iss) = &cfg.oidc_issuer {
            validation.set_issuer(&[iss.trim()]);
        }
        if let Some(aud) = &cfg.oidc_audience {
            validation.set_audience(&[aud]);
        } else {
            validation.validate_aud = false;
        }

        let token_data = decode::<Value>(jwt, &decoding_key, &validation)
            .map_err(|e| format!("OIDC JWT verification failed: {}", e))?;

        let claims = token_data.claims;
        let sub = claims
            .get("sub")
            .and_then(Value::as_str)
            .ok_or("OIDC JWT missing required 'sub' claim")?;
        let email = claims
            .get("email")
            .and_then(Value::as_str)
            .map(String::from);
        let name = claims
            .get("name")
            .or_else(|| claims.get("preferred_username"))
            .and_then(Value::as_str)
            .map(String::from);

        let role = resolve_role_from_claims(cfg, &claims)?;

        Ok(Principal::new(
            format!("oidc:{}", sub),
            email,
            name,
            role,
            "oidc_jwt",
        ))
    }

    async fn resolve_jwk(
        &self,
        cfg: &AuthConfig,
        kid: Option<&str>,
    ) -> Result<jsonwebtoken::jwk::Jwk, String> {
        {
            let guard = self.jwks_cache.read().await;
            if let Some(cached) = guard.as_ref() {
                let age = cached.fetched_at.elapsed();
                if age < JWKS_TTL {
                    if let Some(found) = find_jwk(&cached.jwks, kid) {
                        return Ok(found);
                    }
                    if age < JWKS_MIN_REFRESH_COOLDOWN {
                        return Err(format!("no matching JWK found for kid {:?}", kid));
                    }
                }
            }
        }

        let fresh = self.fetch_jwks(cfg).await?;
        let found = find_jwk(&fresh, kid)
            .ok_or_else(|| format!("no matching JWK found for kid {:?}", kid))?;
        Ok(found)
    }

    async fn fetch_jwks(&self, cfg: &AuthConfig) -> Result<JwkSet, String> {
        const MAX_OIDC_BYTES: usize = 1024 * 1024;
        let jwks_uri = if let Some(explicit) = &cfg.oidc_jwks_uri {
            validate_remote_url(explicit, cfg.allow_insecure_oidc_http)?
                .as_str()
                .to_string()
        } else if let Some(issuer) = &cfg.oidc_issuer {
            let clean = issuer.trim_end_matches('/');
            let disc_url = format!("{}/.well-known/openid-configuration", clean);
            let validated = validate_remote_url(&disc_url, cfg.allow_insecure_oidc_http)?;
            let resp = self
                .http
                .get(validated)
                .send()
                .await
                .map_err(|e| format!("OIDC discovery request failed: {}", e.without_url()))?;
            if !resp.status().is_success() {
                return Err(format!("OIDC discovery returned HTTP {}", resp.status()));
            }
            let body = read_bounded_body(resp, MAX_OIDC_BYTES).await?;
            let doc: Value = serde_json::from_slice(&body)
                .map_err(|e| format!("invalid OIDC discovery JSON: {}", e))?;
            let uri = doc
                .get("jwks_uri")
                .and_then(Value::as_str)
                .ok_or("OIDC discovery document missing jwks_uri")?;
            validate_remote_url(uri, cfg.allow_insecure_oidc_http)?
                .as_str()
                .to_string()
        } else {
            return Err("OIDC issuer or JWKS URI not configured".to_string());
        };

        let resp = self
            .http
            .get(&jwks_uri)
            .send()
            .await
            .map_err(|e| format!("JWKS fetch failed: {}", e.without_url()))?;
        if !resp.status().is_success() {
            return Err(format!("JWKS endpoint returned HTTP {}", resp.status()));
        }
        let body = read_bounded_body(resp, MAX_OIDC_BYTES).await?;
        let jwks: JwkSet = serde_json::from_slice(&body)
            .map_err(|e| format!("invalid JWKS JSON: {}", e))?;

        let mut guard = self.jwks_cache.write().await;
        *guard = Some(CachedJwks {
            jwks: jwks.clone(),
            fetched_at: Instant::now(),
        });
        Ok(jwks)
    }
}

async fn read_bounded_body(mut resp: reqwest::Response, max_bytes: usize) -> Result<Vec<u8>, String> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(format!(
                "remote response Content-Length {} exceeds {} byte limit",
                len, max_bytes
            ));
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("failed reading response stream: {}", e.without_url()))?
    {
        if buf.len() + chunk.len() > max_bytes {
            return Err(format!("remote response exceeded {} byte limit", max_bytes));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

fn resolve_role_from_claims(cfg: &AuthConfig, claims: &Value) -> Result<Role, String> {
    let mut extracted = Vec::new();

    if !cfg.oidc_role_claim.is_empty() {
        extract_claim_strings(claims, &cfg.oidc_role_claim, &mut extracted);
    }
    for fallback in ["roles", "groups", "realm_access.roles", "traceshark_role"] {
        if fallback != cfg.oidc_role_claim {
            extract_claim_strings(claims, fallback, &mut extracted);
        }
    }

    let has_any = |configured: &[String], defaults: &[&str]| -> bool {
        let targets: Vec<String> = if configured.is_empty() {
            defaults.iter().map(|s| s.to_string()).collect()
        } else {
            configured.to_vec()
        };
        extracted.iter().any(|c| {
            let lc = c.to_ascii_lowercase();
            targets.iter().any(|t| t.to_ascii_lowercase() == lc)
        })
    };

    if has_any(&cfg.oidc_admin_groups, &["traceshark-admin", "admin"]) {
        return Ok(Role::Admin);
    }
    if has_any(&cfg.oidc_analyst_groups, &["traceshark-analyst", "analyst"]) {
        return Ok(Role::Analyst);
    }
    if has_any(
        &cfg.oidc_collector_groups,
        &["traceshark-collector", "collector"],
    ) {
        return Ok(Role::Collector);
    }
    if has_any(&cfg.oidc_auditor_groups, &["traceshark-auditor", "auditor"]) {
        return Ok(Role::Auditor);
    }

    if let Some(def) = &cfg.oidc_default_role {
        if let Some(r) = Role::parse(def) {
            return Ok(r);
        }
    }

    Err("authenticated OIDC identity is not mapped to any TraceShark RBAC role".to_string())
}

fn find_jwk(jwks: &JwkSet, kid: Option<&str>) -> Option<jsonwebtoken::jwk::Jwk> {
    if let Some(k) = kid {
        jwks.find(k).cloned()
    } else if jwks.keys.len() == 1 {
        jwks.keys.first().cloned()
    } else {
        None
    }
}

fn extract_claim_strings(claims: &Value, path: &str, out: &mut Vec<String>) {
    let mut cur = claims;
    for part in path.split('.') {
        match cur.get(part) {
            Some(next) => cur = next,
            None => return,
        }
    }
    match cur {
        Value::String(s) => out.push(s.clone()),
        Value::Array(arr) => {
            for item in arr {
                if let Some(s) = item.as_str() {
                    out.push(s.to_string());
                }
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use jsonwebtoken::{encode, EncodingKey, Header};
    use rand::rngs::OsRng;
    use serde_json::json;

    fn make_ed25519_jwk_and_encoding_key(kid: &str) -> (JwkSet, EncodingKey) {
        let sk = SigningKey::generate(&mut OsRng);
        let pk_bytes = sk.verifying_key().to_bytes();
        let x_b64 = base64_url_no_pad(&pk_bytes);

        // Build PKCS#8 v1 DER for Ed25519 (RFC 8410): 16-byte fixed prefix + 32-byte seed
        let mut pkcs8_der = Vec::with_capacity(48);
        pkcs8_der.extend_from_slice(&[
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ]);
        pkcs8_der.extend_from_slice(&sk.to_bytes());
        let enc = EncodingKey::from_ed_der(&pkcs8_der);

        let jwks: JwkSet = serde_json::from_value(json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "kid": kid,
                "use": "sig",
                "alg": "EdDSA",
                "x": x_b64
            }]
        }))
        .unwrap();
        (jwks, enc)
    }

    fn base64_url_no_pad(bytes: &[u8]) -> String {
        const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        let mut i = 0;
        while i < bytes.len() {
            let b0 = bytes[i] as u32;
            let b1 = if i + 1 < bytes.len() { bytes[i + 1] as u32 } else { 0 };
            let b2 = if i + 2 < bytes.len() { bytes[i + 2] as u32 } else { 0 };
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            if i + 1 < bytes.len() {
                out.push(TABLE[((n >> 6) & 63) as usize] as char);
            }
            if i + 2 < bytes.len() {
                out.push(TABLE[(n & 63) as usize] as char);
            }
            i += 3;
        }
        out
    }

    #[tokio::test]
    async fn verifies_oidc_eddsa_jwt_and_maps_rbac_roles() {
        let (jwks, enc) = make_ed25519_jwk_and_encoding_key("key-2026");
        let cfg = AuthConfig {
            enabled: true,
            oidc_issuer: Some("https://idp.example.com".into()),
            oidc_audience: Some("traceshark".into()),
            oidc_role_claim: "realm_access.roles".into(),
            ..AuthConfig::default()
        };
        let engine = AuthEngine::with_static_jwks(cfg, jwks);

        let now = chrono::Utc::now().timestamp();
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some("key-2026".into());

        // Analyst user
        let analyst_jwt = encode(
            &header,
            &json!({
                "iss": "https://idp.example.com",
                "aud": "traceshark",
                "sub": "user-42",
                "email": "alice@example.com",
                "name": "Alice Analyst",
                "exp": now + 600,
                "nbf": now - 10,
                "realm_access": { "roles": ["traceshark-analyst"] }
            }),
            &enc,
        )
        .unwrap();

        let p = engine.authenticate(Some(&analyst_jwt)).await.unwrap();
        assert_eq!(p.role, Role::Analyst);
        assert_eq!(p.email.as_deref(), Some("alice@example.com"));
        assert!(p.can(Permission::ReadTraces));
        assert!(p.can(Permission::ExportTraces));
        assert!(!p.can(Permission::WriteTraces));
        assert!(!p.can(Permission::ManageRetention));

        // Fail-closed when user has no mapped RBAC group
        let unmapped_jwt = encode(
            &header,
            &json!({
                "iss": "https://idp.example.com",
                "aud": "traceshark",
                "sub": "user-99",
                "exp": now + 600,
                "realm_access": { "roles": ["unrelated-group"] }
            }),
            &enc,
        )
        .unwrap();
        assert!(engine.authenticate(Some(&unmapped_jwt)).await.is_err());
    }

    #[tokio::test]
    async fn blocks_hmac_algorithm_confusion_attacks() {
        let (jwks, _) = make_ed25519_jwk_and_encoding_key("key-2026");
        let cfg = AuthConfig {
            enabled: true,
            oidc_issuer: Some("https://idp.example.com".into()),
            oidc_audience: Some("traceshark".into()),
            ..AuthConfig::default()
        };
        let engine = AuthEngine::with_static_jwks(cfg, jwks);

        let now = chrono::Utc::now().timestamp();
        let mut header = Header::new(Algorithm::HS256);
        header.kid = Some("key-2026".into());
        let forged = encode(
            &header,
            &json!({
                "iss": "https://idp.example.com",
                "aud": "traceshark",
                "sub": "attacker",
                "exp": now + 600,
                "roles": ["admin"]
            }),
            &EncodingKey::from_secret(b"attacker-secret"),
        )
        .unwrap();

        let err = engine.authenticate(Some(&forged)).await.unwrap_err();
        assert!(err.contains("disallowed JWT signing algorithm"));
    }

    #[tokio::test]
    async fn enforces_role_scoped_static_tokens() {
        let cfg = AuthConfig {
            enabled: true,
            admin_token: Some("adm-tok".into()),
            collector_token: Some("col-tok".into()),
            analyst_token: Some("ana-tok".into()),
            auditor_token: Some("aud-tok".into()),
            ..AuthConfig::default()
        };
        let engine = AuthEngine::new(cfg, reqwest::Client::new());

        let col = engine.authenticate(Some("col-tok")).await.unwrap();
        assert_eq!(col.role, Role::Collector);
        assert!(col.can(Permission::WriteTraces));
        assert!(!col.can(Permission::ReadTraces));

        let aud = engine.authenticate(Some("aud-tok")).await.unwrap();
        assert_eq!(aud.role, Role::Auditor);
        assert!(aud.can(Permission::VerifyLedger));
        assert!(aud.can(Permission::ExportLedger));
        assert!(!aud.can(Permission::ReadTraces));
        assert!(!aud.can(Permission::WriteTraces));
    }
}
