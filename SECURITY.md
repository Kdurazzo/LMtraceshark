# Security Policy

## Security Architecture Highlights

TraceShark is engineered around defense-in-depth and cryptographic tamper evidence:

1. **Memory-Safe Core (Rust)**: Eliminates buffer overflows, use-after-free, and format-string vulnerabilities when parsing untrusted, deeply nested LLM JSON and SSE streams (historically the largest CVE class in C/C++ packet dissectors).
2. **Immutable & Tamper-Evident Ledger**: Every trace record is canonicalized, SHA-256 hash-chained to its predecessor, signed with an Ed25519 keypair, and appended with `O_APPEND` + `fsync`. No `DELETE` or `UPDATE` routes exist.
3. **Zero-Private-Key Local Mirroring & Key Pinning**: In `--read-only` local analyzer mode, TraceShark never creates or loads a private signing key on disk. Remote sync pins the remote collector's Ed25519 public key (`ledger.key.pub`), rejects unexpected key swaps, and cryptographically verifies every record before writing it locally.
4. **Pre-Seal Secret & Optional PII Redaction**: Upstream LLM API keys (`sk-ant-...`, `sk-...`, `AIza...`), Bearer tokens, JWTs, private key blocks, and sensitive header keys (`authorization`, `x-api-key`, `x-goog-api-key`, etc.) are scrubbed *before* hashing or persisting to disk. Optional `--redact-pii` (`TRACESHARK_REDACT_PII=true`) additionally scrubs emails, US SSNs, and Luhn-validated payment card numbers.
5. **SSRF, Path-Traversal, & Transport Hardening**:
   - Reverse proxy (`/proxy/{provider}/*`) validates every upstream host against `TRACESHARK_ALLOWED_PROXY_HOSTS` and strips `X-TraceShark-Token` before forwarding upstream.
   - Remote S3 and collector sync enforce HTTPS for all non-loopback endpoints unless `--allow-insecure-remote-http` is explicitly enabled, and strictly validate segment filenames against `^segment-\d{6}\.tslog$`.
6. **Constant-Time Authentication & Safe Token Handling**: When `TRACESHARK_API_TOKEN` is set, API/proxy/OTLP endpoints require `Authorization: Bearer` or `X-TraceShark-Token` compared in constant time (`subtle`). Query-string `?token=` auth is strictly restricted to the WebSocket upgrade endpoint (`/api/v1/ws`) and rejected on REST routes to prevent token leakage into proxy access logs. The embedded Web UI stores tokens in `sessionStorage` only (never `localStorage`).
7. **CSV Export & HTTP Security Headers**: CSV exports neutralize leading spreadsheet formula characters (`=`, `+`, `-`, `@`). Every HTTP response sets strict `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Permissions-Policy`.
8. **Hardened Container & K8s Posture**: Non-root UID `10001`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`, `automountServiceAccountToken: false`, `NetworkPolicy`, and Pod Security Standards `restricted`.

## Secure Production Checklist

- Always set `TRACESHARK_API_TOKEN` (minimum 32 random bytes) before exposing TraceShark beyond `127.0.0.1`.
- Terminate TLS in front of TraceShark (Kubernetes Ingress, Envoy, Nginx, or Caddy).
- Restrict `TRACESHARK_ALLOWED_PROXY_HOSTS` to only the LLM provider hosts your organization permits.
- Archive immutable segments and `checkpoint.json` to an S3 Object Lock (WORM) bucket via `--s3-auto-push-secs` so even a full-volume host compromise cannot rewrite historical proofs.
- Run local incident analysis in `--read-only` mirror mode so analyst laptops never touch production Ed25519 private signing keys.

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately to the repository maintainers rather than opening a public issue. Include reproduction steps, affected version, and impact assessment.
