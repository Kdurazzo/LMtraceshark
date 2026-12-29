# TraceShark — LLM Reasoning Trace Analyzer

**Wireshark-grade visibility, protocol dissection, display filtering, remote immutable archival, and local cryptographic analysis for multi-LLM reasoning traces, tool calls, skills, and agentic flows.**

Licensed under the **Apache License, Version 2.0** (see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE)).

---

## Why TraceShark?

Modern AI systems rarely make a single isolated prompt call. An agentic workflow routinely spans **multiple LLM providers** (Anthropic Claude Extended Thinking, OpenAI o3/o4 Responses API, Google Gemini Thought Summaries, DeepSeek R1, local Ollama/vLLM models), executes **tool calls**, loads **skills**, delegates to **subagents**, and fails over across endpoints.

Network engineers solved an analogous observability problem decades ago with **Wireshark**. TraceShark brings Wireshark's proven architecture and mental model to LLM reasoning telemetry:

| Wireshark Concept | TraceShark Equivalent |
| --- | --- |
| **Packet / Frame** | **TraceFrame** (model call, reasoning blocks, tool calls, skills, agent context, token & cost accounting) |
| **`dumpcap` Capture Engine** | **Streaming SSE & JSON Reverse-Proxy Tap**, **OTLP/HTTP GenAI Collector**, **REST Ingest API**, and **CLI File Import** |
| **`libwireshark` (`epan`) Dissectors** | **Multi-LLM Protocol Dissectors** (Anthropic, OpenAI Chat & Responses, Gemini, DeepSeek/Ollama, OpenTelemetry GenAI) |
| **Display Filter (`dfilter`)** | **Compiled AST Display Filter DSL** (`llm.provider in {"anthropic", "gemini"} && tokens.reasoning > 1000 && tool.name contains "kubectl"`) |
| **Follow TCP Stream** | **Follow Reasoning Flow** — end-to-end multi-LLM waterfall timeline & chronological thinking narrative |
| **Export Specified Packets** | **Filtered Export** — download matching sealed records as `.tslog` (NDJSON), `.json`, or CSV (formula-injection hardened) |
| **Endpoints, Conversations & I/O Graphs** | **Statistics View** — Provider/Model endpoints, Agent→Tool/Skill conversations matrix, SVG Token & Latency I/O Graph |
| **`pcapng` Capture File** | **Tamper-Proof Immutable `.tslog` Ledger** — append-only SHA-256 hash-chained & Ed25519-signed log segments, replicable to remote S3/WORM or mirrored locally |

---

## Key Capabilities

- **High-Performance Single Binary (Rust + Embedded React/TypeScript UI)**: Compiles into one self-contained binary with zero runtime dependencies (bundled SQLite, pure-Rust TLS via `rustls`, embedded UI via `rust-embed`). Defaults to dedicated port **`9740`** (configurable via `--port` / `TRACESHARK_PORT`) to avoid collisions with tools on `8080`.
- **Store Remotely, Analyze Locally**: Archive immutable `.tslog` segments to **S3-compatible WORM object storage** (AWS S3, MinIO, Cloudflare R2, Ceph via built-in pure-Rust SigV4) or mirror a **remote Kubernetes TraceShark collector** into a local `--read-only` workstation analyzer verified strictly with the remote Ed25519 public key.
- **Multi-LLM Dissection (JSON & Live SSE Streaming)**: Native support for Anthropic (`thinking` / `redacted_thinking` / `tool_use` + SSE `thinking_delta`), OpenAI (`o1`/`o3`/`o4` Responses API & Chat Completions + SSE `response.completed`), Google Gemini (`thought: true` / `thoughtsTokenCount` / `functionCall`), DeepSeek R1 & Ollama/vLLM (`reasoning_content` & inline `<think>` tags), and OpenTelemetry GenAI Semantic Conventions (`gen_ai.*`), with real TTFT capture.
- **Wireshark-Inspired Display Filter DSL**: Full lexer, recursive-descent parser, AST evaluator, live syntax validation with column pointers, 46-field autocomplete catalog, filtered `.tslog`/CSV export, and microsecond-level filtering.
- **Tamper-Proof & Immutable Log Storage**:
  - **Pre-seal secret & optional PII redaction**: Automatically scrubs API keys (`sk-ant-...`, `sk-...`, `AIza...`, `Bearer`, JWTs, `x-api-key`, private keys) and optionally PII (`--redact-pii`: emails, SSNs, Luhn-checked payment cards) *before* hashing or writing to disk.
  - **SHA-256 Hash Chain + Ed25519 Signatures**: Every sealed record cryptographically links to the previous record's hash and is signed with an Ed25519 keypair, written with `O_APPEND` + `fsync`.
  - **Strict Append-Only API + Production UI Auth**: No `UPDATE` or `DELETE` endpoints exist; built-in constant-time Bearer token auth (`TRACESHARK_API_TOKEN`) integrates cleanly with the Web UI.
- **Container & Kubernetes Native**: Includes hardened non-root multi-stage `Dockerfile`, `docker-compose.yml`, Kustomize manifests (`deploy/k8s/`), and Helm chart (`deploy/helm/traceshark/`) compliant with Kubernetes Pod Security Standards (`restricted`).
- **Zero Paid GitHub Services**: All builds, tests, lints, security checks, and container packaging run locally via [`Makefile`](Makefile) with no paid GitHub Actions, CodeQL, or GitHub Advanced Security dependencies.

---

## Quickstart

### 1. Run Locally (Configurable Port, Default `9740`)

Prerequisites: Rust toolchain (1.82+) and Node.js (20+).

```bash
# Default port 9740 (avoids localhost:8080 collisions)
make run-demo

# Or pick any custom port
make run-demo PORT=9800
# or directly:
./target/release/traceshark serve --port 9800 --seed-demo
```

Then open **http://127.0.0.1:9740** (or your chosen port) in your browser.

### 2. Store Remotely, Analyze Locally

```bash
# Pull remotely stored traces from S3/MinIO or a remote K8s TraceShark collector and analyze locally:
traceshark --data-dir ./local-mirror serve --port 9741 --read-only \
  --remote-collector-url https://traceshark.prod.internal:9740 \
  --remote-collector-token "$TRACESHARK_API_TOKEN" \
  --remote-pull-interval-secs 15
```

### 3. Run with Docker Compose

```bash
# Default port 9740, or override with TRACESHARK_PORT=9800
TRACESHARK_PORT=9740 docker compose up --build
```

### 4. Deploy on Kubernetes

```bash
# Kustomize
kubectl apply -k deploy/k8s

# Or Helm (custom port supported via --set config.port=9740 --set service.port=9740)
helm install traceshark deploy/helm/traceshark --namespace traceshark --create-namespace
```

### 5. CLI Operations (`tshark`-style)

```bash
# Cryptographically verify every sealed record in the immutable ledger
traceshark --data-dir ./data verify

# Query the ledger from the terminal using Wireshark-style display filters
traceshark --data-dir ./data filter 'llm.provider == "anthropic" && tokens.reasoning > 1000'

# Push immutable segments to remote S3/WORM storage, or pull & verify locally
traceshark --data-dir ./data remote push
traceshark --data-dir ./local-mirror remote pull --source s3

# Dissect, redact, and seal a local trace file (JSON / NDJSON / OTLP)
traceshark --data-dir ./data ingest ./captured-traces.jsonl --redact-pii

# Deterministically rebuild the SQLite search index from immutable .tslog segments
traceshark --data-dir ./data reindex
```

---

## Documentation

| Guide | Description |
| --- | --- |
| [Architecture & Language Analysis](docs/ARCHITECTURE_AND_LANGUAGE_ANALYSIS.md) | Engineering evaluation of Rust vs Go vs C++ vs Python + Wireshark software architecture mapping |
| [Remote Storage & Local Analysis](docs/REMOTE_STORAGE_AND_LOCAL_ANALYSIS.md) | Storing captured logs in S3/WORM or Kubernetes while analyzing & verifying locally in read-only mode |
| [Display Filter Language Reference](docs/FILTER_LANGUAGE.md) | Full syntax, operators, 46-field catalog, and real-world LLM debugging recipes |
| [Multi-LLM Integration Guide](docs/MULTI_LLM_INTEGRATION.md) | Connecting Anthropic, OpenAI, Gemini, DeepSeek, Ollama/vLLM (JSON & SSE streaming), and OpenTelemetry GenAI |
| [Security & Immutability Architecture](docs/SECURITY_AND_IMMUTABILITY.md) | SHA-256 hash chaining, Ed25519 sealing, key pinning, secret/PII redaction, SSRF & formula-injection defenses |
| [Installation & Deployment Guide](docs/INSTALLATION_AND_DEPLOYMENT.md) | Source builds, custom ports, Docker, Docker Compose, Kubernetes (Kustomize & Helm), TLS, and backup procedures |
| [User Guide](docs/USER_GUIDE.md) | Step-by-step walkthrough of the 3-pane Inspector, Reasoning Flows, Export, Remote Sync, Statistics, and Auditing |
| [Security Policy](SECURITY.md) | Vulnerability reporting and secure deployment posture |

---

## License

Copyright 2026 TraceShark Contributors.
Licensed under the **Apache License, Version 2.0**. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
