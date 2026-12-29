# Installation & Deployment Guide

TraceShark compiles to a **single self-contained binary** (with the React/TypeScript Web UI embedded directly inside it) and deploys cleanly across local workstations, Docker, Docker Compose, and Kubernetes.

By default TraceShark listens on **`127.0.0.1:9740`** (intentionally avoiding `8080`, `3000`, and `5000`), and the port is fully configurable via `--port` / `TRACESHARK_PORT` or `--bind` / `TRACESHARK_BIND`.

---

## 1. Build & Run Locally from Source

### Prerequisites
- **Rust**: 1.82+ (`rustc`, `cargo`)
- **Node.js**: 20+ (`node`, `npm`) — required only at build time to compile `frontend/dist`

### Build & Launch

```bash
# Clone the repository
git clone https://github.com/Kdurazzo/traceshark.git
cd traceshark

# Build the embedded UI and compile release binary
make release

# Launch on default port 9740 with realistic multi-LLM demo traces
./target/release/traceshark --data-dir ./data serve --seed-demo

# Or choose any custom host and port
./target/release/traceshark --data-dir ./data serve --host 127.0.0.1 --port 9800 --seed-demo
```

Open **http://127.0.0.1:9740** (or your chosen port) in your browser.

### Environment Variables & CLI Flags

| Variable | CLI Flag | Default | Description |
| --- | --- | --- | --- |
| `TRACESHARK_HOST` | `--host` | `127.0.0.1` | Listen IP (`0.0.0.0` in containers) |
| `TRACESHARK_PORT` | `-p`, `--port` | `9740` | Listen HTTP/UI TCP port (avoids `8080` collisions) |
| `TRACESHARK_OTLP_GRPC_PORT` | `--otlp-grpc-port` | `4317` | OTLP/gRPC `TraceService` TCP port (`0` to disable) |
| `TRACESHARK_BIND` | `--bind` | *(unset)* | Explicit `host:port` override (takes precedence over `--host`/`--port`) |
| `TRACESHARK_DATA_DIR` | `--data-dir` | `./data` | Directory holding `ledger/`, `keys/`, and `index.db` |
| `TRACESHARK_API_TOKEN` | `--api-token` | *(unset)* | Static Admin RBAC Bearer token |
| `TRACESHARK_COLLECTOR_TOKEN` | `--collector-token` | *(unset)* | Static Collector service token (ingest/OTLP/proxy/S3 push only) |
| `TRACESHARK_ANALYST_TOKEN` | `--analyst-token` | *(unset)* | Static Analyst token (read/filter/stats/export/pull) |
| `TRACESHARK_AUDITOR_TOKEN` | `--auditor-token` | *(unset)* | Static Auditor token (verify/pubkey/ledger export/retention status) |
| `TRACESHARK_OIDC_ISSUER` | `--oidc-issuer` | *(unset)* | OIDC Issuer URL for multi-user JWT authentication |
| `TRACESHARK_OIDC_AUDIENCE` | `--oidc-audience` | *(unset)* | Expected JWT `aud` claim |
| `TRACESHARK_OIDC_JWKS_URI` | `--oidc-jwks-uri` | *(auto-discovered)* | Explicit JWKS endpoint override |
| `TRACESHARK_OIDC_ROLE_CLAIM` | `--oidc-role-claim` | `roles` | Dotted JWT claim path carrying groups/roles (e.g. `realm_access.roles`) |
| `TRACESHARK_OIDC_*_GROUPS` | `--oidc-*-groups` | `traceshark-*` | Comma-separated group mappings for `ADMIN`, `ANALYST`, `COLLECTOR`, `AUDITOR` |
| `TRACESHARK_RETENTION_HOT_DAYS` | `--retention-hot-days` | `30` | Days to retain rows in hot SQLite index (`0` = unlimited) |
| `TRACESHARK_RETENTION_MAX_HOT_RECORDS` | `--retention-max-hot-records` | `0` | Max hot SQLite rows (`0` = unlimited) |
| `TRACESHARK_RETENTION_COMPACT_INTERVAL_SECS` | `--retention-compact-interval-secs` | `0` | Background compaction schedule in seconds (`0` = manual) |
| `TRACESHARK_RETENTION_ARCHIVE_TO_S3` | `--retention-archive-to-s3` | `true` | Archive cold segments to S3 during compaction |
| `TRACESHARK_RETENTION_PRUNE_ARCHIVED_SEGMENTS` | `--retention-prune-archived-segments` | `false` | Retire archived local `.tslog` segments with signed Cold-Tier Anchor |
| `TRACESHARK_SIGNING_KEY_HEX` | — | *(auto-generated)* | Optional 32-byte hex Ed25519 signing seed |
| `TRACESHARK_REDACT_PII` | `--redact-pii` | `false` | Scrub emails, US SSNs, and Luhn-validated payment cards before sealing |
| `TRACESHARK_READ_ONLY` | `--read-only` | `false` | Read-only local analyzer/mirror mode (no private key created on disk) |
| `TRACESHARK_ALLOWED_PROXY_HOSTS` | — | OpenAI, Anthropic, Gemini, DeepSeek, localhost | Comma-separated SSRF allowlist for reverse-proxy tap |
| `TRACESHARK_MAX_BODY_BYTES` | `--max-body-bytes` | `16777216` (16 MiB) | Max HTTP request/stream buffer size |
| `TRACESHARK_SEED_DEMO` | `--seed-demo` | `false` | Seed realistic multi-LLM demo flows on empty ledger |
| `TRACESHARK_CORS_ORIGIN` | `--cors-origin` | *(permissive dev)* | Explicit allowed CORS origin for production |
| `TRACESHARK_S3_ENDPOINT` | `--s3-endpoint` | *(unset)* | S3-compatible remote storage URL (AWS S3, MinIO, R2, Ceph) |
| `TRACESHARK_S3_BUCKET` | `--s3-bucket` | *(unset)* | Target S3 bucket for remote immutable ledger storage |
| `TRACESHARK_S3_REGION` | `--s3-region` | `us-east-1` | S3 signing region |
| `TRACESHARK_S3_PREFIX` | `--s3-prefix` | `traceshark/` | Object key prefix inside S3 bucket |
| `TRACESHARK_S3_AUTO_PUSH_SECS` | `--s3-auto-push-secs` | `0` | Background S3 replication interval in seconds (`0` = manual) |
| `TRACESHARK_REMOTE_COLLECTOR_URL` | `--remote-collector-url` | *(unset)* | Remote TraceShark collector URL to mirror locally |
| `TRACESHARK_REMOTE_COLLECTOR_TOKEN` | `--remote-collector-token` | *(unset)* | Bearer token for the remote TraceShark collector |
| `TRACESHARK_REMOTE_PULL_INTERVAL_SECS` | `--remote-pull-interval-secs` | `0` | Background remote pull interval in seconds (`0` = manual) |
| `TRACESHARK_ALLOW_INSECURE_REMOTE_HTTP` | `--allow-insecure-remote-http` | `false` | Permit plain HTTP for non-loopback remotes (HTTPS enforced by default) |

---

## 2. Docker & Docker Compose

### Standalone Docker Build & Run (Custom Port Example)

```bash
docker build -t traceshark:local .

docker run -d --name traceshark \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  -p 127.0.0.1:9740:9740 \
  -v traceshark_data:/data \
  -v /tmp \
  -e TRACESHARK_PORT=9740 \
  -e TRACESHARK_API_TOKEN="$(openssl rand -hex 32)" \
  traceshark:local
```

### Docker Compose

```bash
# Uses default port 9740, or override with TRACESHARK_PORT=9800
TRACESHARK_PORT=9740 docker compose up --build -d
docker compose logs -f traceshark
```

---

## 3. Kubernetes Deployment

TraceShark ships with both **Kustomize manifests** (`deploy/k8s/`) and a **Helm chart** (`deploy/helm/traceshark/`). Both enforce Kubernetes Pod Security Standards (`restricted`), listen on port **`9740`** by default (customizable via ConfigMap or Helm values), use a `StatefulSet` backed by a 20 GiB `PersistentVolumeClaim`, and include a least-privilege `NetworkPolicy`.

### Option A: Deploy with Kustomize

```bash
docker build -t traceshark:latest .
kubectl apply -k deploy/k8s

kubectl -n traceshark create secret generic traceshark-secrets \
  --from-literal=TRACESHARK_API_TOKEN="$(openssl rand -hex 32)" \
  --from-literal=TRACESHARK_SIGNING_KEY_HEX="$(openssl rand -hex 32)"

kubectl -n traceshark rollout restart statefulset/traceshark
kubectl -n traceshark port-forward svc/traceshark 9740:9740
```

### Option B: Deploy with Helm (Custom Port + Remote S3 WORM Archival)

```bash
kubectl create namespace traceshark
kubectl -n traceshark create secret generic traceshark-secrets \
  --from-literal=TRACESHARK_API_TOKEN="$(openssl rand -hex 32)" \
  --from-literal=TRACESHARK_S3_ACCESS_KEY_ID="$AWS_ACCESS_KEY_ID" \
  --from-literal=TRACESHARK_S3_SECRET_ACCESS_KEY="$AWS_SECRET_ACCESS_KEY"

helm install traceshark deploy/helm/traceshark \
  --namespace traceshark \
  --set config.port=9740 \
  --set service.port=9740 \
  --set remote.s3Endpoint=https://s3.us-east-1.amazonaws.com \
  --set remote.s3Bucket=my-traceshark-worm \
  --set remote.s3AutoPushSecs=30 \
  --set existingSecret=traceshark-secrets
```

---

## 4. Zero Paid GitHub Services Policy

This repository is intentionally configured so you incur **$0 in GitHub paid services**:
- No GitHub Advanced Security, CodeQL, or paid runners.
- No automatic GitHub Actions pipelines consuming private-repo minutes on push.
- Run all quality and security checks locally via [`Makefile`](../Makefile):

```bash
make lint     # cargo clippy -D warnings + TypeScript strict typecheck
make test     # Rust unit, crypto tamper-detection, auth, SSE & remote-sync integration tests
make release  # Full embedded UI + optimized Rust release build
make docker   # Hardened multi-stage container build
```
