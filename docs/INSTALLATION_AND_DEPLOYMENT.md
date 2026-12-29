# Installation & Deployment Guide

TraceShark compiles to a **single self-contained binary** (with the React/TypeScript Web UI embedded directly inside it) and deploys cleanly across local workstations, Docker, Docker Compose, and Kubernetes.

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

# Launch with realistic multi-LLM demo traces (binds to 127.0.0.1:8080 by default)
./target/release/traceshark --data-dir ./data serve --seed-demo
```

Open **http://127.0.0.1:8080** in your browser.

### Environment Variables & CLI Flags

| Variable | CLI Flag | Default | Description |
| --- | --- | --- | --- |
| `TRACESHARK_BIND` | `--bind` | `127.0.0.1:8080` | Bind address (`0.0.0.0:8080` in containers) |
| `TRACESHARK_DATA_DIR` | `--data-dir` | `./data` | Directory holding `ledger/`, `keys/`, and `index.db` |
| `TRACESHARK_API_TOKEN` | `--api-token` | *(unset)* | Enforces Bearer / `X-TraceShark-Token` auth on API, WS, and ingest |
| `TRACESHARK_SIGNING_KEY_HEX` | — | *(auto-generated)* | Optional 32-byte hex Ed25519 signing seed |
| `TRACESHARK_ALLOWED_PROXY_HOSTS` | — | OpenAI, Anthropic, Gemini, DeepSeek, localhost | Comma-separated SSRF allowlist for reverse-proxy tap |
| `TRACESHARK_MAX_BODY_BYTES` | `--max-body-bytes` | `16777216` (16 MiB) | Max HTTP request payload size |
| `TRACESHARK_SEED_DEMO` | `--seed-demo` | `false` | Seed realistic multi-LLM demo flows on empty ledger |
| `TRACESHARK_CORS_ORIGIN` | `--cors-origin` | *(permissive dev)* | Explicit allowed CORS origin for production |

---

## 2. Docker & Docker Compose

### Standalone Docker Build & Run

```bash
docker build -t traceshark:local .

docker run -d --name traceshark \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  -p 127.0.0.1:8080:8080 \
  -v traceshark_data:/data \
  -v /tmp \
  -e TRACESHARK_API_TOKEN="$(openssl rand -hex 32)" \
  traceshark:local
```

### Docker Compose

```bash
docker compose up --build -d
docker compose logs -f traceshark
```

The provided [`docker-compose.yml`](../docker-compose.yml) runs TraceShark as non-root UID `10001` with a read-only root filesystem, dropped Linux capabilities, and a persistent Docker volume mounted at `/data`.

---

## 3. Kubernetes Deployment

TraceShark ships with both **Kustomize manifests** (`deploy/k8s/`) and a **Helm chart** (`deploy/helm/traceshark/`). Both enforce Kubernetes Pod Security Standards (`restricted`), use a `StatefulSet` backed by a 20 GiB `PersistentVolumeClaim` for the immutable ledger, and include a least-privilege `NetworkPolicy`.

### Option A: Deploy with Kustomize

```bash
# 1. Build and load/push your container image into your cluster registry
docker build -t traceshark:latest .

# 2. Apply namespace, RBAC, ConfigMap, StatefulSet, Service, and NetworkPolicy
kubectl apply -k deploy/k8s

# 3. Create production API token & optional deterministic signing key Secret
kubectl -n traceshark create secret generic traceshark-secrets \
  --from-literal=TRACESHARK_API_TOKEN="$(openssl rand -hex 32)" \
  --from-literal=TRACESHARK_SIGNING_KEY_HEX="$(openssl rand -hex 32)"

# 4. Restart StatefulSet to pick up the Secret
kubectl -n traceshark rollout restart statefulset/traceshark

# 5. Access locally via port-forward (or attach your TLS Ingress)
kubectl -n traceshark port-forward svc/traceshark 8080:8080
```

### Option B: Deploy with Helm

```bash
kubectl create namespace traceshark
kubectl -n traceshark create secret generic traceshark-secrets \
  --from-literal=TRACESHARK_API_TOKEN="$(openssl rand -hex 32)"

helm install traceshark deploy/helm/traceshark \
  --namespace traceshark \
  --set image.repository=your-registry.internal/traceshark \
  --set image.tag=0.1.0 \
  --set existingSecret=traceshark-secrets
```

### Scheduled Integrity Audit in Kubernetes

Run periodic offline cryptographic verification against the mounted ledger volume:

```bash
kubectl -n traceshark exec statefulset/traceshark -- \
  /usr/local/bin/traceshark --data-dir /data verify --json
```

---

## 4. Zero Paid GitHub Services Policy

This repository is intentionally configured so you incur **$0 in GitHub paid services**:
- No GitHub Advanced Security, CodeQL, or paid runners.
- No automatic GitHub Actions pipelines consuming private-repo minutes on push.
- Run all quality and security checks locally via [`Makefile`](../Makefile):

```bash
make lint     # cargo clippy -D warnings + TypeScript strict typecheck
make test     # Rust unit & cryptographic tamper-detection tests
make release  # Full embedded UI + optimized Rust release build
make docker   # Hardened multi-stage container build
```
