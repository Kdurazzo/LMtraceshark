# Installation & Deployment Guide

TraceShark compiles to a **single self-contained binary** (with the React/TypeScript Web UI embedded directly inside it) and deploys cleanly across local workstations, Docker, Docker Compose, and Kubernetes.

By default TraceShark listens on **`127.0.0.1:9740`** (intentionally avoiding `8080`, `3000`, and `5000`), exposes OTLP/gRPC on **`4317`**, and starts with **RBAC/OIDC enforcement OFF (`TRACESHARK_AUTH_ENABLED=false`)** for frictionless onboarding. All runtime settings can be managed live from the Web UI **Settings** tab (persisted atomically to `<data_dir>/settings.json` with mode `0600`) or locked read-only for GitOps deployments via `--lock-config` (`TRACESHARK_LOCK_CONFIG=true`).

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

# Launch on default port 9740 with realistic multi-LLM demo traces (RBAC/OIDC off by default)
./target/release/traceshark --data-dir ./data serve --seed-demo

# Or choose any custom host and port
./target/release/traceshark --data-dir ./data serve --host 127.0.0.1 --port 9800 --seed-demo
```

Open **http://127.0.0.1:9740** (or your chosen port) in your browser. Open the **Settings** tab anytime to configure RBAC/OIDC, privacy redaction, Direct LLM Pullers, remote S3/collector sync, proxy upstreams, and retention live.

### Runtime Settings (`settings.json`) vs. GitOps Lock (`--lock-config`)

- **Default Mode (`TRACESHARK_LOCK_CONFIG=false`)**: CLI flags and environment variables supply initial defaults. Changes saved in the Web UI **Settings** tab (or via `/api/v1/settings`) are persisted atomically to `<data_dir>/settings.json` (`0600`) and hot-reloaded immediately without restarting (RBAC/OIDC toggle & credentials, Secret/PII redaction, proxy upstreams & SSRF allowlist, remote S3/collector settings & schedules, retention policies, and Direct LLM Pullers). Network bind host/port and OTLP/gRPC port changes save cleanly and display a **Restart Required** banner.
- **GitOps / Locked Mode (`--lock-config` / `TRACESHARK_LOCK_CONFIG=true`)**: Ignores `<data_dir>/settings.json` completely and makes the Web UI **Settings** tab strictly read-only so CLI flags, ConfigMaps, and Kubernetes Secrets remain the single source of truth.

### Environment Variables & CLI Flags

| Variable | CLI Flag | Default | Description |
| --- | --- | --- | --- |
| `TRACESHARK_HOST` | `--host` | `127.0.0.1` | Listen IP (`0.0.0.0` in containers) |
| `TRACESHARK_PORT` | `-p`, `--port` | `9740` | Listen HTTP/UI TCP port (avoids `8080` collisions) |
| `TRACESHARK_OTLP_GRPC_PORT` | `--otlp-grpc-port` | `4317` | OTLP/gRPC `TraceService` TCP port (`0` to disable) |
| `TRACESHARK_BIND` | `--bind` | *(unset)* | Explicit `host:port` override (takes precedence over `--host`/`--port`) |
| `TRACESHARK_DATA_DIR` | `--data-dir` | `./data` | Directory holding `ledger/`, `keys/`, `index.db`, `settings.json`, and `puller_state.json` |
| `TRACESHARK_AUTH_ENABLED` | `--auth-enabled` | `false` | Master switch for RBAC & OIDC enforcement (OFF by default; requires Admin token or OIDC Issuer/JWKS before enabling) |
| `TRACESHARK_LOCK_CONFIG` | `--lock-config` | `false` | Make Web UI Settings read-only and ignore `<data_dir>/settings.json` (recommended for GitOps) |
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

### Standalone Docker Build & Run (Custom Port + Optional Auth)

```bash
docker build -t traceshark:local .

# Quickstart (RBAC/OIDC off by default; configure live in Settings tab)
docker run -d --name traceshark \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  -p 127.0.0.1:9740:9740 \
  -p 127.0.0.1:4317:4317 \
  -v traceshark_data:/data \
  -v /tmp \
  -e TRACESHARK_PORT=9740 \
  traceshark:local

# Or enforce RBAC at startup (and optionally lock Settings with TRACESHARK_LOCK_CONFIG=true):
docker run -d --name traceshark \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  -p 127.0.0.1:9740:9740 \
  -v traceshark_data:/data \
  -v /tmp \
  -e TRACESHARK_AUTH_ENABLED=true \
  -e TRACESHARK_API_TOKEN="$(openssl rand -hex 32)" \
  traceshark:local
```

### Docker Compose

`docker-compose.yml` exposes `TRACESHARK_AUTH_ENABLED` (default `false`) and `TRACESHARK_LOCK_CONFIG` (default `false`) alongside ports `9740` and `4317`:

```bash
# Uses default port 9740, or override with TRACESHARK_PORT=9800
TRACESHARK_PORT=9740 docker compose up --build -d
docker compose logs -f traceshark
```

---

## 3. Kubernetes Deployment

TraceShark ships with both **Kustomize manifests** (`deploy/k8s/`) and a **Helm chart** (`deploy/helm/traceshark/`, v0.3.0). Both enforce Kubernetes Pod Security Standards (`restricted`), listen on port **`9740`** and OTLP/gRPC **`4317`** by default, start with `TRACESHARK_AUTH_ENABLED="false"` and `TRACESHARK_LOCK_CONFIG="false"` for immediate onboarding, use a `StatefulSet` backed by a 20 GiB `PersistentVolumeClaim`, and include a least-privilege `NetworkPolicy` (whose outbound `:443` egress also supports Direct LLM Pullers with zero inbound ports).

### Option A: Deploy with Kustomize

```bash
docker build -t traceshark:latest .
kubectl apply -k deploy/k8s

# Optional: provision secrets and enable RBAC/OIDC (either via ConfigMap TRACESHARK_AUTH_ENABLED="true" or Settings UI)
kubectl -n traceshark create secret generic traceshark-secrets \
  --from-literal=TRACESHARK_API_TOKEN="$(openssl rand -hex 32)" \
  --from-literal=TRACESHARK_SIGNING_KEY_HEX="$(openssl rand -hex 32)"

kubectl -n traceshark rollout restart statefulset/traceshark
kubectl -n traceshark port-forward svc/traceshark 9740:9740
```

### Option B: Deploy with Helm (v0.3.0, Custom Port + S3 WORM + Hardened GitOps)

```bash
kubectl create namespace traceshark
kubectl -n traceshark create secret generic traceshark-secrets \
  --from-literal=TRACESHARK_API_TOKEN="$(openssl rand -hex 32)" \
  --from-literal=TRACESHARK_S3_ACCESS_KEY_ID="$AWS_ACCESS_KEY_ID" \
  --from-literal=TRACESHARK_S3_SECRET_ACCESS_KEY="$AWS_SECRET_ACCESS_KEY"

# Default onboarding (auth off, Web UI Settings writable):
helm install traceshark deploy/helm/traceshark --namespace traceshark

# Or hardened production/GitOps mode (RBAC enabled + Settings locked read-only + S3 WORM):
helm install traceshark deploy/helm/traceshark \
  --namespace traceshark \
  --set config.port=9740 \
  --set service.port=9740 \
  --set config.authEnabled=true \
  --set config.lockConfig=true \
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
