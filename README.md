# LMTraceShark — LLM Reasoning Trace Analyzer

**AI Language Model focused Wireshark-grade visibility, protocol dissection, display filtering, live Web UI Settings, zero-inbound-port Direct LLM Pullers, opt-in multi-user OIDC/RBAC, native OTLP/gRPC (`:4317`), cold-tier retention compaction, remote immutable archival, and local cryptographic analysis for multi-LLM reasoning traces, tool calls, skills, and agentic flows.**

Copyright 2026 Ken@Durazzo.us. Licensed under the **Apache License, Version 2.0** (see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE)).

---

## Why LMTraceShark?

Modern AI systems rarely make a single isolated prompt call. An agentic workflow routinely spans **multiple LLM providers** (Anthropic Claude Extended Thinking, OpenAI o3/o4 Responses API, Google Gemini Thought Summaries, DeepSeek R1, local Ollama/vLLM models), executes **tool calls**, loads **skills**, delegates to **subagents**, and fails over across endpoints.

Network engineers solved an analogous observability problem decades ago with **Wireshark**. TraceShark brings Wireshark's proven architecture and mental model to LLM reasoning telemetry:

| Wireshark Concept | TraceShark Equivalent |
| --- | --- |
| **Packet / Frame** | **TraceFrame** (model call, reasoning blocks, tool calls, skills, agent context, token & cost accounting) |
| **`dumpcap` Capture Engine** | **Streaming SSE & JSON Reverse-Proxy Tap**, **Direct LLM Remote Log Pullers (zero-inbound-port outbound HTTPS)**, **Native OTLP/gRPC (`:4317`) & OTLP/HTTP GenAI Collectors**, **REST Ingest API**, and **CLI File Import** |
| **`libwireshark` (`epan`) Dissectors** | **Multi-LLM Protocol Dissectors** (Anthropic, OpenAI Chat & Responses, Gemini, DeepSeek/Ollama, OpenTelemetry GenAI gRPC & HTTP) |
| **Display Filter (`dfilter`)** | **Compiled AST Display Filter DSL** (`llm.provider in {"anthropic", "gemini"} && tokens.reasoning > 1000 && tool.name contains "kubectl"`) |
| **Follow TCP Stream** | **Follow Reasoning Flow** — end-to-end multi-LLM waterfall timeline & chronological thinking narrative |
| **Export Specified Packets** | **Filtered Export** — download matching sealed records as `.tslog` (NDJSON), `.json`, or CSV (formula-injection hardened) |
| **Endpoints, Conversations & I/O Graphs** | **Statistics View** — Provider/Model endpoints, Agent→Tool/Skill conversations matrix, SVG Token & Latency I/O Graph |
| **`pcapng` Capture File** | **Tamper-Proof Immutable `.tslog` Ledger** — append-only SHA-256 hash-chained & Ed25519-signed segments, replicable to remote S3/WORM with signed Cold-Tier Anchors |

---

## Key Capabilities

- **High-Performance Single Binary (Rust + Embedded React/TypeScript UI)**: Compiles into one self-contained binary with zero runtime dependencies (bundled SQLite, pure-Rust TLS via `rustls`, embedded UI via `rust-embed`). Defaults to HTTP port **`9740`** and OTLP/gRPC port **`4317`** (both fully configurable).
- **Complete Web UI Settings Menu (`/api/v1/settings`)**: Configure TraceShark live from the **Settings** tab across 6 sections (**General & Network**, **RBAC & OIDC Auth**, **Privacy & Redaction**, **Direct LLM Pullers**, **Remote Archive & Mirror**, **Proxy & Retention**). Persists atomically to `<data_dir>/settings.json` (`0600`) with zero-restart hot-reload for auth, redaction, proxy allowlist, S3/collector sync, retention, and pullers (bind host/port & OTLP/gRPC port flag **Restart Required**). Secret-safe APIs never expose raw tokens/keys (`*_configured: true/false` only). Production/GitOps clusters can pass `--lock-config` (`TRACESHARK_LOCK_CONFIG=true`) to make Settings read-only and ignore `settings.json`.
- **Direct LLM Remote Log Pullers (Zero Inbound Ports)**: Pull reasoning traces directly from remote LLM APIs and gateways over outbound HTTPS whether TraceShark runs locally, in Docker, or in a private Kubernetes pod (zero inbound ports, webhooks, or ingress required). Supports 6 connectors (**`openai_stored_completions`**, **`litellm_logs`**, **`langfuse`**, **`langsmith`**, **`gateway_http`**, **`generic_http`**) with cursor/watermark persistence and bounded ID deduplication (`<data_dir>/puller_state.json`, `0600`), plus unconditional SSRF & cloud-metadata blocking.
- **Opt-In Multi-User OIDC & RBAC (OFF by Default)**: RBAC & OIDC enforcement is **disabled by default** (`TRACESHARK_AUTH_ENABLED=false`) for frictionless out-of-the-box onboarding and can be toggled on anytime in **Settings -> RBAC & OIDC Auth** or via `--auth-enabled` (with a built-in lockout-prevention guardrail requiring an Admin token or OIDC Issuer/JWKS URI before enabling). Verifies asymmetric OIDC JWTs (`RS256`, `RS384`, `RS512`, `ES256`, `ES384`, `EdDSA` — blocking `alg: none` and HMAC confusion) via OIDC Discovery + JWKS caching with rotation cooldown, plus role-scoped constant-time service tokens across 4 least-privilege roles: **`Admin`**, **`Collector`**, **`Analyst`**, and **`Auditor`** (enforced consistently on HTTP, WebSocket, and OTLP/gRPC).
- **Native OTLP/gRPC (`4317`) & OTLP/HTTP GenAI Collectors**: Accepts binary protobuf `TraceService/Export` spans from any OpenTelemetry SDK or Collector alongside OTLP/HTTP JSON, dissecting `gen_ai.*`, `openinference.*`, `traceshark.skill.*`, and `traceshark.agent.*` attributes & span events.
- **Retention & Cold-Tier Archival Compaction**: Keeps local hot disk bounded by pruning expired rows from the derived SQLite index (`VACUUM` + WAL checkpoint) and retiring completed `.tslog` segments to cold S3/WORM storage with an **Ed25519-signed Cold-Tier Continuity Anchor** (`anchor.json`) so cryptographic verification remains unbroken.
- **Store Remotely, Analyze Locally**: Archive immutable `.tslog` segments to **S3-compatible WORM object storage** (AWS S3, MinIO, Cloudflare R2, Ceph via built-in pure-Rust SigV4) or mirror a **remote Kubernetes TraceShark collector** into a local `--read-only` workstation analyzer verified strictly with the remote Ed25519 public key (zero private key on analyst laptops).
- **Multi-LLM Dissection (JSON & Live SSE Streaming)**: Native support for Anthropic (`thinking` / `redacted_thinking` / `tool_use` + SSE `thinking_delta`), OpenAI (`o1`/`o3`/`o4` Responses API & Chat Completions + SSE `response.completed`), Google Gemini (`thought: true` / `thoughtsTokenCount` / `functionCall`), DeepSeek R1 & Ollama/vLLM (`reasoning_content` & inline `<think>` tags), and OpenTelemetry GenAI, with real TTFT capture.
- **Tamper-Proof & Immutable Log Storage**: Pre-seal secret & optional PII redaction (`--redact-pii`), SHA-256 hash chaining, Ed25519 detached signatures, `O_APPEND` + `fsync`, and zero ledger `UPDATE`/`DELETE` endpoints.
- **Container & Kubernetes Native**: Hardened non-root multi-stage `Dockerfile`, `docker-compose.yml`, Pod-Security-`restricted` Kustomize manifests (`deploy/k8s/`), and Helm chart (`deploy/helm/traceshark/`).
- **Zero Paid GitHub Services**: All builds, tests, lints, and container workflows run locally via [`Makefile`](Makefile).

---

## Quickstart

### 1. Run Locally (Default HTTP `:9740`, OTLP/gRPC `:4317`, Auth OFF by Default)

```bash
# Default HTTP port 9740 & OTLP/gRPC port 4317 (RBAC/OIDC off by default)
make run-demo

# Or pick custom ports
./target/release/traceshark serve --port 9800 --otlp-grpc-port 4317 --seed-demo
```

Open **http://127.0.0.1:9740** in your browser. Use the **Settings** tab to configure RBAC/OIDC, privacy redaction, Direct LLM Pullers, remote S3/collector sync, proxy upstreams, and retention live.

### 2. Enable Multi-User OIDC + RBAC (UI Toggle or CLI/Env)

Enable live in **Settings -> RBAC & OIDC Auth**, or start with `--auth-enabled` (`TRACESHARK_AUTH_ENABLED=true`) plus an Admin token or OIDC Issuer/JWKS URI:

```bash
traceshark serve \
  --port 9740 \
  --otlp-grpc-port 4317 \
  --auth-enabled \
  --oidc-issuer https://idp.example.com \
  --oidc-audience traceshark \
  --oidc-role-claim roles \
  --oidc-admin-groups traceshark-admin \
  --oidc-analyst-groups traceshark-analyst \
  --collector-token "$(openssl rand -hex 32)"
```

### 3. Pull Traces Directly from Remote LLMs (Zero Inbound Ports)

Configure any of the 6 outbound HTTPS pullers (`openai_stored_completions`, `litellm_logs`, `langfuse`, `langsmith`, `gateway_http`, `generic_http`) in **Settings -> Direct LLM Pullers** or via `POST /api/v1/pullers`, then let them poll on schedule or trigger on demand:

```bash
# Pull from all enabled remote LLM log pullers (or --source <id>)
traceshark --data-dir ./data pull --all
```

### 4. Store Remotely, Analyze Locally

```bash
traceshark --data-dir ./local-mirror serve --port 9741 --read-only \
  --remote-collector-url https://traceshark.prod.internal:9740 \
  --remote-collector-token "$TRACESHARK_ANALYST_TOKEN" \
  --remote-pull-interval-secs 15
```

### 5. Retention & Cold-Tier Compaction

```bash
# Inspect hot index & cold-tier anchor status
traceshark --data-dir ./data retention status

# Run hot SQLite compaction + S3 cold-tier archival & signed segment retirement
traceshark --data-dir ./data retention run \
  --retention-hot-days 30 \
  --retention-archive-to-s3 \
  --retention-prune-archived-segments
```

### 6. Docker Compose & Kubernetes

```bash
# Docker Compose (exposes configurable HTTP 9740 + OTLP/gRPC 4317; auth off by default)
docker compose up --build

# Kubernetes Kustomize or Helm (v0.3.0)
kubectl apply -k deploy/k8s
helm install traceshark deploy/helm/traceshark --namespace traceshark --create-namespace
```

---

## Documentation

| Guide | Description |
| --- | --- |
| [Architecture & Language Analysis](docs/ARCHITECTURE_AND_LANGUAGE_ANALYSIS.md) | Engineering evaluation of Rust vs Go vs C++ vs Python + Wireshark software architecture mapping |
| [Remote Storage & Local Analysis](docs/REMOTE_STORAGE_AND_LOCAL_ANALYSIS.md) | S3/WORM archival, Remote Collector mirroring, Direct LLM Pullers, and Cold-Tier Retention Compaction |
| [Display Filter Language Reference](docs/FILTER_LANGUAGE.md) | Full syntax, operators, 46-field catalog, and real-world LLM debugging recipes |
| [Multi-LLM Integration Guide](docs/MULTI_LLM_INTEGRATION.md) | Anthropic, OpenAI, Gemini, DeepSeek, Ollama/vLLM (JSON & SSE), OTLP/gRPC (`4317`), OTLP/HTTP, and Direct LLM Pullers |
| [Security & Immutability Architecture](docs/SECURITY_AND_IMMUTABILITY.md) | Opt-in OIDC/RBAC, Settings persistence & `--lock-config`, SSRF/cloud-metadata protection, SHA-256 hash chaining, Ed25519 sealing, Cold-Tier Anchors, and redaction |
| [Installation & Deployment Guide](docs/INSTALLATION_AND_DEPLOYMENT.md) | Source builds, Web UI Settings vs. `--lock-config`, custom ports, OIDC/RBAC, OTLP/gRPC, Retention, Docker, Compose, Kustomize, and Helm |
| [User Guide](docs/USER_GUIDE.md) | Step-by-step walkthrough of the 3-pane Inspector, Flows, Export, Settings UI, Direct LLM Pullers, RBAC Sign-In, Remote Sync, Retention, and Auditing |
| [Security Policy](SECURITY.md) | Vulnerability reporting and secure deployment posture |

---

## License

Copyright 2026 Ken@Durazzo.us.
Licensed under the **Apache License, Version 2.0**. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
