# Security & Immutability Architecture

TraceShark treats captured LLM reasoning traces as **security-sensitive audit evidence**. Once a trace is captured, it must be simultaneously **free of leaked credentials** and **cryptographically tamper-evident and immutable**.

---

## 1. Cryptographic Immutability Model

### Append-Only `.tslog` Ledger Segments

All authoritative trace data is stored in sequential, append-only NDJSON segment files under `<data_dir>/ledger/`:

```text
<data_dir>/
├── keys/
│   ├── ledger.key          # Ed25519 private signing seed (chmod 0600, or injected via TRACESHARK_SIGNING_KEY_HEX)
│   └── ledger.key.pub      # Ed25519 public verifying key (share freely with external auditors)
├── ledger/
│   ├── segment-000001.tslog  # Authoritative immutable ledger (rolls cleanly at 64 MiB)
│   └── segment-000002.tslog
└── index.db                # Derived SQLite WAL index (cache only; deterministically rebuildable)
```

### Sealing Pipeline (Executed Atomically per Frame)

1. **Pre-Seal Secret Redaction**: Before any bytes are hashed or persisted, `src/security/redact.rs` scrubs secrets from prompts, thinking blocks, tool arguments/results, attributes, error strings, and raw wire payloads.
2. **Canonical Payload Hash**: The redacted `TraceFrame` (using `BTreeMap` for deterministic attribute key ordering) is serialized to canonical JSON bytes and hashed with **SHA-256** (`payload_hash`).
3. **Cryptographic Hash Chaining**: Each record links to the previous record's hash (`prev_hash`, initialized to 64 hex zeros `GENESIS_HASH` at `seq = 1`):
   ```text
   record_hash = SHA-256( big_endian_u64(seq) || "|" || rfc3339_nanos(sealed_at) || "|" || prev_hash || "|" || payload_hash )
   ```
4. **Ed25519 Digital Signature**: The active Ed25519 signing key (`ed25519-dalek`) signs `record_hash`, producing a 64-byte detached signature stored alongside `signer_key_id`.
5. **Durable Append-Only Write**: The sealed JSON line is written using `O_APPEND`, flushed, and committed with `sync_data()` (`fsync`) before returning success to the caller.
6. **Zero Mutation Surface**: TraceShark exposes **no `DELETE`, `PUT`, or `PATCH` endpoints** and implements no ledger truncation or record modification code paths.

### Tamper Detection & Offline Verification

Modifying even a single byte of any historical record (changing a prompt, editing a reasoning step, deleting a middle line, or reordering two frames) immediately invalidates:
- `payload_hash` (payload tamper),
- `record_hash` and Ed25519 `signature` (envelope forgery), and
- every subsequent record's `prev_hash` chain link!

Run verification from the UI (**Capture & Audit -> Run Full Cryptographic Audit**) or offline from CLI:

```bash
traceshark --data-dir /data verify --json
# Exit code 0 = VALID (TAMPER-FREE)
# Exit code 2 = TAMPER DETECTED (exact seq, segment, line, and reason reported)
```

> **Enterprise WORM Recommendation**: To defend against a root-level attacker who compromises the host and replaces the *entire* PVC + private key, periodically export `head_seq`, `head_hash`, and `ledger.key.pub` to an external write-once anchor (e.g., S3 Object Lock, immutable SIEM, or hardware KMS).

---

## 2. Pre-Seal Secret & Optional PII Redaction

By default (`redact_secrets = true`), TraceShark scrubs sensitive credentials *before* hashing so secrets never enter the immutable log:

- **Provider API Keys**: Anthropic (`sk-ant-...`), OpenAI (`sk-...`, `sk-proj-...`), Google (`AIza...`), GitHub (`ghp_...`, `gho_...`, `ghs_...`), AWS (`AKIA...`)
- **Tokens & Keys**: `Bearer <token>`, JWTs (`eyJ...`), PEM `-----BEGIN ... PRIVATE KEY-----` blocks
- **Sensitive JSON / Header Keys**: `authorization`, `x-api-key`, `api_key`, `x-goog-api-key`, `proxy-authorization`, `cookie`, `set-cookie`, `access_token`, `refresh_token`, `client_secret`, `password`, `secret`
- **Optional PII Redaction (`--redact-pii` / `TRACESHARK_REDACT_PII=true`)**: Scrubs email addresses (`[REDACTED:PII_EMAIL]`), US SSNs (`[REDACTED:PII_SSN]`), and Luhn-validated 13–19 digit payment card numbers (`[REDACTED:PII_CARD]`) without false-positiving on trace IDs or timestamps.

Every scrubbing event increments `frame.redaction_count`, which you can filter with `security.redactions > 0` without ever exposing the original secret value.

---

## 3. Application, Remote Sync, Network & Container Hardening

| Layer | Control Implemented |
| --- | --- |
| **Memory Safety** | 100% safe Rust core (`serde_json`, linear-time ReDoS-proof `regex`, pure-Rust `rustls`, `tonic`/`prost`) |
| **Multi-User OIDC & RBAC** | Asymmetric-only JWT allowlist (`RS*`, `ES*`, `EdDSA` — blocks `none` & `HS*` confusion); OIDC Discovery + JWKS caching with 15s `kid`-miss cooldown (prevents IdP DoS); fail-closed 4-role RBAC (`Admin`, `Collector`, `Analyst`, `Auditor`) enforced across HTTP, WebSocket, Proxy, and OTLP/gRPC |
| **Cold-Tier Continuity Anchors** | Retiring archived cold `.tslog` segments writes an atomic Ed25519-signed `ledger/anchor.json` verified on every audit; deleting or forging `anchor.json` immediately fails `traceshark verify`; safety guard blocks pruning unarchived segments |
| **Remote Mirror Key Separation** | `--read-only` local analyzer never creates or stores a private signing key on disk; pins remote Ed25519 `ledger.key.pub` and rejects key substitution |
| **Remote Transport & Path Safety** | Enforces HTTPS on non-loopback S3/collector/OIDC endpoints (unless explicitly opted out) and validates remote segment names strictly against `^segment-\d{6}\.tslog$` |
| **SSRF Prevention** | Reverse proxy validates target hostnames against `TRACESHARK_ALLOWED_PROXY_HOSTS` and strips `X-TraceShark-Token` before forwarding upstream |
| **Authentication & Session Safety** | Constant-time token verification (`subtle::ConstantTimeEq`); `?token=` query auth strictly limited to `/api/v1/ws` (rejected on REST routes); Web UI stores session credential in `sessionStorage` only |
| **Export Hardening** | CSV exports neutralize leading spreadsheet formula characters (`=`, `+`, `-`, `@`) to prevent CSV formula injection |
| **DoS Limits** | Bounded HTTP & OTLP/gRPC message size (`TRACESHARK_MAX_BODY_BYTES`, default 16 MiB), 5,000-span cap per OTLP/gRPC request, and 120s upstream timeout |
| **HTTP Security Headers** | Strict `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy` |
| **Container & K8s** | Non-root UID `10001`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`, `automountServiceAccountToken: false`, `NetworkPolicy`, Pod Security Standards `restricted` |

---

## 4. RBAC Permission Matrix

| Capability / Endpoint | `Admin` | `Collector` | `Analyst` | `Auditor` |
| --- | :---: | :---: | :---: | :---: |
| `/healthz`, `/readyz` | Public | Public | Public | Public |
| `/api/v1/auth/me`, `/api/v1/info`, `/api/v1/fields`, `/api/v1/remote/status`, `/api/v1/retention/status` | ✅ | ✅ | ✅ | ✅ |
| `/api/v1/traces*`, `/api/v1/flows*`, `/api/v1/stats`, `/api/v1/filter/*`, `/api/v1/ws`, `/api/v1/export` | ✅ | ❌ | ✅ | ❌ |
| `/api/v1/ledger/verify`, `/api/v1/ledger/pubkey`, `/api/v1/ledger/export` | ✅ | ❌ | ✅ | ✅ |
| `/api/v1/ingest`, `/otlp/v1/traces`, OTLP/gRPC (`:4317`), `/proxy/*`, `/api/v1/remote/push` | ✅ | ✅ | ❌ | ❌ |
| `/api/v1/remote/pull` | ✅ | ❌ | ✅ | ❌ |
| `/api/v1/retention/compact`, `/api/v1/demo/seed` | ✅ | ❌ | ❌ | ❌ |
