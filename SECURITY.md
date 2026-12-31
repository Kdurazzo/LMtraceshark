# Security Policy

Copyright 2026 Ken@Durazzo.us. Licensed under Apache-2.0.

## Security Architecture Highlights

TraceShark is engineered around defense-in-depth, least-privilege RBAC, and cryptographic tamper evidence:

1. **Memory-Safe Core (Rust)**: Eliminates buffer overflows, use-after-free, and format-string vulnerabilities when parsing untrusted LLM JSON, SSE streams, and OTLP/gRPC protobuf payloads.
2. **Opt-In Multi-User OIDC JWT & 4-Role RBAC (OFF by Default)**:
   - Disabled by default (`TRACESHARK_AUTH_ENABLED=false`) for frictionless onboarding; toggleable live via the Web UI Settings tab or enabled at startup with `--auth-enabled` / `TRACESHARK_AUTH_ENABLED=true`.
   - Built-in **lockout-prevention guardrail** refuses enabling RBAC/OIDC unless at least an Admin token or OIDC Issuer/JWKS URI is configured.
   - Verifies OIDC JWTs against an explicit asymmetric algorithm allowlist (`RS256`, `RS384`, `RS512`, `ES256`, `ES384`, `EdDSA`), rejecting `alg: none` and `HS256`/`HS384`/`HS512` algorithm-confusion attacks before key lookup.
   - Enforces HTTPS on OIDC Discovery and JWKS URIs (for non-loopback hosts), caches JWKS with a 5-minute TTL, and enforces a 15-second minimum refresh cooldown on unknown `kid`s to prevent IdP cache-miss amplification DoS.
   - Enforces least-privilege roles (`Admin`, `Collector`, `Analyst`, `Auditor`) consistently across HTTP REST, WebSocket, Reverse Proxy, and OTLP/gRPC (`:4317`). Fail-closed when an OIDC identity has no mapped group.
3. **Immutable Ledger & Signed Cold-Tier Anchors**:
   - Every captured trace is canonicalized, SHA-256 hash-chained, Ed25519-signed, and appended with `O_APPEND` + `fsync`. No `UPDATE` or `DELETE` endpoints exist for sealed ledger records.
   - When Retention Compaction retires archived local `.tslog` segments to cold S3/WORM storage, TraceShark atomically writes an Ed25519-signed `ledger/anchor.json` *before* removing retired segments. Both `anchor.json` tampering and anchor deletion are detected immediately by `traceshark verify`.
   - Safety guard refuses pruning local `.tslog` segments unless verified remote S3 archival succeeded in the same cycle.
4. **Zero-Private-Key Local Mirroring & Key Pinning**: `--read-only` local analyzers never write or hold a private signing key on disk—only the pinned remote Ed25519 public key (`ledger.key.pub`).
5. **Pre-Seal Secret & Optional PII Redaction**: Scrubs API keys, Bearer tokens, JWTs, private keys, sensitive headers, and optionally PII (`--redact-pii`: emails, US SSNs, Luhn-validated payment cards) *before* hashing or writing to disk (live hot-reloadable via Settings UI).
6. **Secret-Safe Runtime Settings & GitOps Configuration Lock**:
   - Web UI settings persist atomically to `<data_dir>/settings.json` created upfront with restrictive Unix mode `0600` (zero `0644 -> 0600` TOCTOU window); `ledger.key` and `<data_dir>/puller_state.json` likewise enforce upfront `0600` permissions.
   - `GET /api/v1/settings` and `GET /api/v1/pullers` never expose raw tokens, API keys, or secrets—returning only `*_configured: true/false` booleans, stripping URL userinfo/query parameters, and redacting sensitive `extra_headers`.
   - Security-critical CLI/env startup flags (`--auth-enabled`, `--read-only`, `--cors-origin`, and static/OIDC credentials) always take precedence over prior `settings.json` files.
   - Production and GitOps deployments can pass `--lock-config` (`TRACESHARK_LOCK_CONFIG=true`) to make Settings strictly read-only in the UI and ignore `settings.json`.
7. **DoS, SSRF, Redirect, CORS, Cloud-Metadata, Path-Traversal & Export Hardening**:
   - **Same-Origin Default CORS**: TraceShark never defaults to wildcard `Access-Control-Allow-Origin: *` (and rejects `*`/`null` in `TRACESHARK_CORS_ORIGIN`), preventing cross-origin localhost takeover even when auth is disabled locally.
   - **Zero Automatic HTTP Redirects**: All outbound HTTP clients (`reqwest`) enforce `redirect::Policy::none()`, eliminating redirect-based SSRF bypasses and cross-origin custom API key header leakage.
   - Bounded HTTP & OTLP/gRPC message sizes (`TRACESHARK_MAX_BODY_BYTES`, default 16 MiB), 1 MiB streaming cap on OIDC/JWKS fetches, 16 MiB streaming cap on puller responses, and 5,000-span cap per OTLP/gRPC request.
   - Reverse proxy enforces `TRACESHARK_ALLOWED_PROXY_HOSTS` allowlist, validates scheme + cloud-metadata hostnames, strips `X-TraceShark-Token`, and strips `Authorization` whenever it carried TraceShark's own RBAC/OIDC credential.
   - **Direct LLM Pullers** enforce HTTPS on non-loopback hosts by default, perform pre-connect DNS IP checks, reject hop-by-hop/`Host` header overrides, and unconditionally block cloud instance metadata and unsafe link-local targets (`169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`, `metadata.google.internal`, `metadata.goog`, `metadata.azure.com`, `instance-data` including trailing-dot FQDNs, IPv4/IPv6 link-local, IPv4-mapped IPv6, and unspecified/multicast addresses).
   - Query-string `?token=` auth is restricted strictly to `/api/v1/ws` (rejected on REST routes); Web UI keeps credentials strictly in `sessionStorage`.
   - CSV exports neutralize leading spreadsheet formula characters (`=`, `+`, `-`, `@`).
   - Strict `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and Pod Security Standards `restricted`.

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately to **Ken@Durazzo.us** rather than opening a public issue. Include reproduction steps, affected version, and impact assessment.
