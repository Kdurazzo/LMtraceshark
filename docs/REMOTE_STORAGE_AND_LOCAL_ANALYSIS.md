# Remote Storage & Local Analysis Guide

TraceShark separates **capture/storage** from **interactive local analysis**, allowing you to capture and archive immutable reasoning traces remotely (in Kubernetes, cloud VMs, or S3 Object Lock WORM buckets) while running a fast, read-only local TraceShark analyzer on your workstation.

---

## Three Supported Remote Architectures

### Pattern A: Remote S3-Compatible WORM Archive + Local Offline Analysis

Works with **AWS S3 (including S3 Object Lock WORM)**, **MinIO**, **Cloudflare R2**, **Ceph RGW**, and any SigV4 S3-compatible object store using TraceShark's built-in pure-Rust AWS SigV4 client.

```text
[Production Agents] -> [Remote TraceShark Collector (:9740)]
                              | (auto-push every 30s or `traceshark remote push`)
                              v
                  [S3-Compatible WORM Bucket]
                     ├── traceshark/ledger.key.pub
                     ├── traceshark/checkpoint.json
                     └── traceshark/ledger/segment-000001.tslog
                              | (`traceshark remote pull` or UI "Pull from Remote S3")
                              v
         [Local Workstation TraceShark (--read-only --port 9741)]
           * Pins remote Ed25519 public key (no private key locally!)
           * Verifies every SHA-256 chain link & Ed25519 signature
           * Rebuilds local SQLite index for microsecond Wireshark filtering
```

#### 1. Configure the Remote Collector to Archive to S3

Configure via environment variables/CLI flags, or live in the Web UI under **Settings -> Remote Archive & Mirror** (hot-reloaded immediately without restart, unless `--lock-config` is set):

```bash
export TRACESHARK_S3_ENDPOINT="https://s3.us-east-1.amazonaws.com"
export TRACESHARK_S3_BUCKET="my-org-traceshark-worm"
export TRACESHARK_S3_REGION="us-east-1"
export TRACESHARK_S3_PREFIX="prod-us-east/"
export TRACESHARK_S3_ACCESS_KEY_ID="..."
export TRACESHARK_S3_SECRET_ACCESS_KEY="..."
export TRACESHARK_S3_AUTO_PUSH_SECS=30

traceshark --data-dir /data serve --host 0.0.0.0 --port 9740
```

Or push on demand from CLI or the UI (**Capture, Sync & Audit -> Push to Remote S3**):

```bash
traceshark --data-dir /data remote push
```

#### 2. Pull & Analyze Locally (Read-Only, Cryptographically Verified)

```bash
# Pull segments from S3 into a local read-only mirror directory and verify signatures
traceshark --data-dir ./local-mirror remote pull --source s3 \
  --s3-endpoint https://s3.us-east-1.amazonaws.com \
  --s3-bucket my-org-traceshark-worm \
  --s3-prefix prod-us-east/

# Open local Web UI on your chosen port in strict read-only mirror mode
traceshark --data-dir ./local-mirror serve --port 9741 --read-only
```

---

### Pattern B: Live Remote Collector → Local Read-Only Mirror

Capture traces continuously in a remote cluster (e.g., Kubernetes) and stream/mirror verified sealed records incrementally to your local TraceShark UI:

```bash
# On your local workstation:
traceshark --data-dir ./k8s-mirror serve \
  --port 9741 \
  --read-only \
  --remote-collector-url https://traceshark.prod.internal:9740 \
  --remote-collector-token "$TRACESHARK_API_TOKEN" \
  --remote-pull-interval-secs 15
```

Or pull a point-in-time snapshot via CLI:

```bash
traceshark --data-dir ./k8s-mirror remote pull --source collector \
  --remote-collector-url https://traceshark.prod.internal:9740 \
  --remote-collector-token "$TRACESHARK_API_TOKEN"
```

---

### Pattern C: Direct LLM Remote Log Pullers (Zero-Inbound-Port Outbound HTTPS)

Pull reasoning traces directly from remote LLM APIs, observability stores, and gateways over **outbound HTTPS**—whether TraceShark runs on a developer laptop, inside Docker, or inside a private Kubernetes pod with **zero inbound ports, webhooks, or ingress**:

```text
[OpenAI / LiteLLM / Langfuse / LangSmith / vLLM / Generic HTTPS Feed]
                          ^
                          | (Outbound HTTPS :443 polling; cursor & dedup in puller_state.json)
[TraceShark (Local Laptop / Docker / Private K8s Pod — Zero Inbound Ports)]
   * Pre-seal Secret & PII Redaction -> SHA-256 Chain + Ed25519 Seal
   * Unconditional SSRF & Cloud Instance Metadata Blocking
```

- **6 Built-In Connectors**: `openai_stored_completions`, `litellm_logs`, `langfuse`, `langsmith`, `gateway_http`, and `generic_http`.
- **Incremental State & Deduplication**: Cursor/watermark checkpoints and bounded ID deduplication sets persist atomically to `<data_dir>/puller_state.json` (Unix mode `0600`) so restarts never duplicate already-sealed traces.
- **Configure & Trigger**: Manage pullers live in **Settings -> Direct LLM Pullers**, via REST (`GET/POST /api/v1/pullers`, `DELETE /api/v1/pullers/{id}`, `POST /api/v1/pullers/{id}/poll`, `POST /api/v1/pullers/poll-all`), or from the CLI:

```bash
# Pull once from all enabled pullers or a single source ID
traceshark --data-dir ./data pull --all
traceshark --data-dir ./data pull --source my-langfuse-prod
```

See [MULTI_LLM_INTEGRATION.md](MULTI_LLM_INTEGRATION.md) for connector details and API examples.

---

## Cryptographic Security Guarantees of Remote-to-Local Analysis

1. **Zero Private Key Exposure on Analyst Machines**: Local `--read-only` mirrors store **only** `keys/ledger.key.pub` (never `ledger.key`). Analysts can inspect, filter, follow flows, export, and cryptographically audit every trace without ever possessing signing authority.
2. **Key Pinning (Anti-Key-Substitution)**: On first sync, the local mirror pins the remote collector's Ed25519 verifying key. If a remote endpoint later attempts to present records signed by a different key against an already-populated local mirror, TraceShark refuses the sync.
3. **Verify-Before-Write**: Every record pulled from a remote collector is checked against `expected_seq`, `prev_hash`, canonical `payload_hash`, `record_hash`, and its Ed25519 signature *before* a single byte is appended to disk.
4. **HTTPS by Default, SSRF/Metadata & Path-Traversal Protection**: Plain HTTP is rejected for non-loopback remote endpoints unless `--allow-insecure-remote-http` is explicitly opted in (for internal dev/MinIO). Direct LLM Pullers additionally block cloud instance metadata endpoints (`169.254.169.254`, `100.100.100.200`, `metadata.google.internal`, `metadata.goog`, `metadata.azure.com`, `instance-data`, IPv4/IPv6 link-local, IPv4-mapped IPv6, and unspecified/multicast) unconditionally. Remote segment filenames are strictly validated against `^segment-\d{6}\.tslog$`.

---

## Retention & Cold-Tier Archival Compaction

To keep local disk usage bounded on high-volume production collectors without breaking cryptographic tamper-evidence (also live-configurable in **Settings -> Proxy & Retention**):

1. **Hot SQLite Index Compaction**: Prunes expired rows older than `--retention-hot-days` (or beyond `--retention-max-hot-records`) from the derived SQLite index (`index.db`) and runs `PRAGMA wal_checkpoint(TRUNCATE); VACUUM;` to reclaim disk space.
2. **Cold-Tier S3 Archival + Signed Continuity Anchor (`anchor.json`)**:
   - Archives completed immutable `.tslog` segments to remote S3/WORM storage first.
   - Atomically writes an **Ed25519-signed `ledger/anchor.json`** recording `(retired_up_to_seq, retired_head_hash, retired_segments, cold_backend, signature)` *before* deleting retired cold segments (never retires the active tail segment).
   - Safety guard refuses pruning local `.tslog` segments if S3 archival did not succeed.
   - `traceshark verify` validates the Ed25519 signature on `anchor.json` and then verifies every remaining hot segment sequentially from `retired_up_to_seq + 1`.

```bash
# Run on-demand via CLI
traceshark --data-dir /data retention status
traceshark --data-dir /data retention run \
  --retention-hot-days 30 \
  --retention-max-hot-records 100000 \
  --retention-archive-to-s3 \
  --retention-prune-archived-segments

# Or schedule automatically inside `traceshark serve` (every hour):
traceshark serve \
  --retention-hot-days 30 \
  --retention-compact-interval-secs 3600 \
  --retention-archive-to-s3 \
  --retention-prune-archived-segments
```
