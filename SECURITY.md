# Security Policy

## Security Architecture Highlights

TraceShark is engineered around defense-in-depth and cryptographic tamper evidence:

1. **Memory-Safe Core (Rust)**: Eliminates buffer overflows, use-after-free, and format-string vulnerabilities when parsing untrusted, deeply nested LLM JSON payloads (historically the largest CVE class in C/C++ packet dissectors).
2. **Immutable & Tamper-Evident Ledger**: Every trace record is canonicalized, SHA-256 hash-chained to its predecessor, signed with an Ed25519 keypair, and appended with `O_APPEND` + `fsync`. No `DELETE` or `UPDATE` routes exist.
3. **Pre-Seal Secret Redaction**: Upstream LLM API keys (`sk-ant-...`, `sk-...`, `AIza...`), Bearer tokens, JWTs, private key blocks, and sensitive header keys (`authorization`, `x-api-key`, `x-goog-api-key`, etc.) are scrubbed *before* hashing or persisting to disk.
4. **SSRF Protection**: The live reverse-proxy tap (`/proxy/{provider}/*`) validates every destination host against an explicit `TRACESHARK_ALLOWED_PROXY_HOSTS` allowlist.
5. **Constant-Time Authentication**: When `TRACESHARK_API_TOKEN` is configured, API and WebSocket tokens are compared in constant time via the `subtle` crate to prevent timing side-channels.
6. **Hardened HTTP & Container Posture**: Enforces strict `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, bounded request body sizes, non-root UID `10001`, dropped Linux capabilities (`ALL`), `seccompProfile: RuntimeDefault`, and `readOnlyRootFilesystem: true`.

## Secure Production Checklist

- Always set `TRACESHARK_API_TOKEN` (minimum 32 random bytes) before exposing TraceShark beyond `127.0.0.1`.
- Terminate TLS in front of TraceShark (Kubernetes Ingress, Envoy, Nginx, or Caddy).
- Restrict `TRACESHARK_ALLOWED_PROXY_HOSTS` to only the LLM provider hosts your organization permits.
- Back up `/data/keys/ledger.key.pub` (and protect `/data/keys/ledger.key` with mode `0600` or inject via Kubernetes Secret `TRACESHARK_SIGNING_KEY_HEX`).
- Schedule periodic offline integrity audits (`traceshark verify`) and archive ledger head hashes externally (e.g., to WORM object storage) to defend against full-volume replacement.

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately to the repository maintainers rather than opening a public issue. Include reproduction steps, affected version, and impact assessment.
