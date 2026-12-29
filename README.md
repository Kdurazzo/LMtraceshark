# TraceShark — LLM Reasoning Trace Analyzer

**Wireshark-grade visibility, protocol dissection, display filtering, and tamper-proof immutable logging for multi-LLM reasoning traces, tool calls, skills, and agentic flows.**

Licensed under the **Apache License, Version 2.0** (see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE)).

---

## Why TraceShark?

Modern AI systems rarely make a single isolated prompt call. An agentic workflow routinely spans **multiple LLM providers** (Anthropic Claude Extended Thinking, OpenAI o3/o4 Responses API, Google Gemini Thought Summaries, DeepSeek R1, local Ollama/vLLM models), executes **tool calls**, loads **skills**, delegates to **subagents**, and fails over across endpoints.

Network engineers solved an analogous observability problem decades ago with **Wireshark**. TraceShark brings Wireshark's proven architecture and mental model to LLM reasoning telemetry:

| Wireshark Concept | TraceShark Equivalent |
| --- | --- |
| **Packet / Frame** | **TraceFrame** (model call, reasoning blocks, tool calls, skills, agent context, token & cost accounting) |
| **`dumpcap` Capture Engine** | **Live Reverse-Proxy Tap**, **OTLP/HTTP GenAI Collector**, **REST Ingest API**, and **CLI File Import** |
| **`libwireshark` (`epan`) Dissectors** | **Multi-LLM Protocol Dissectors** (Anthropic, OpenAI Chat & Responses, Gemini, DeepSeek/Ollama, OpenTelemetry GenAI) |
| **Display Filter (`dfilter`)** | **Compiled AST Display Filter DSL** (`llm.provider in {"anthropic", "gemini"} && tokens.reasoning > 1000 && tool.name contains "kubectl"`) |
| **Follow TCP Stream** | **Follow Reasoning Flow** — end-to-end multi-LLM waterfall timeline & chronological thinking narrative |
| **Endpoints, Conversations & I/O Graphs** | **Statistics View** — Provider/Model endpoints, Agent→Tool/Skill conversations matrix, SVG Token & Latency I/O Graph |
| **`pcapng` Capture File** | **Tamper-Proof Immutable `.tslog` Ledger** — append-only SHA-256 hash-chained & Ed25519-signed log segments |

---

## Key Capabilities

- **High-Performance Single Binary (Rust + Embedded React/TypeScript UI)**: Compiles into one self-contained binary with zero runtime dependencies (bundled SQLite, pure-Rust TLS via `rustls`, embedded UI via `rust-embed`). Scales cleanly to hundreds or thousands of concurrent LLM calls.
- **Multi-LLM Dissection**: Native support for Anthropic (`thinking` / `redacted_thinking` / `tool_use`), OpenAI (`o1`/`o3`/`o4` Responses API & Chat Completions), Google Gemini (`thought: true` / `thoughtsTokenCount` / `functionCall`), DeepSeek R1 & Ollama/vLLM (`reasoning_content` & inline `<think>` tags), and OpenTelemetry GenAI Semantic Conventions (`gen_ai.*` OTLP/HTTP JSON).
- **Wireshark-Inspired Display Filter DSL**: Full lexer, recursive-descent parser, AST evaluator, live syntax validation with column pointers, 46-field autocomplete catalog, and microsecond-level filtering.
- **Tamper-Proof & Immutable Log Storage**:
  - **Pre-seal secret redaction**: Automatically scrubs API keys (`sk-ant-...`, `sk-...`, `AIza...`, `Bearer`, JWTs, `x-api-key`, private keys) *before* hashing or writing to disk.
  - **SHA-256 Hash Chain + Ed25519 Signatures**: Every sealed record cryptographically links to the previous record's hash and is signed with an Ed25519 keypair, written with `O_APPEND` + `fsync`.
  - **Strict Append-Only API**: No `UPDATE` or `DELETE` endpoints exist anywhere in TraceShark.
  - **Built-in & Offline Auditing**: Verify chain integrity anytime from the UI or via `traceshark verify`.
- **Container & Kubernetes Native**: Includes hardened non-root multi-stage `Dockerfile`, `docker-compose.yml`, Kustomize manifests (`deploy/k8s/`), and Helm chart (`deploy/helm/traceshark/`) compliant with Kubernetes Pod Security Standards (`restricted`).
- **Zero Paid GitHub Services**: All builds, tests, lints, security audits, and container packaging run locally via [`Makefile`](Makefile) with no paid GitHub Actions, CodeQL, or GitHub Advanced Security dependencies.

---

## Quickstart

### 1. Run Locally (with Realistic Multi-LLM Demo Flows)

Prerequisites: Rust toolchain (1.82+) and Node.js (20+).

```bash
# Build embedded UI and run TraceShark with realistic multi-LLM demo flows
make run-demo
```

Then open **http://127.0.0.1:8080** in your browser.

### 2. Run with Docker Compose

```bash
docker compose up --build
```

Then open **http://127.0.0.1:8080**.

### 3. Deploy on Kubernetes

```bash
# Kustomize
kubectl apply -k deploy/k8s

# Or Helm
helm install traceshark deploy/helm/traceshark --namespace traceshark --create-namespace
```

### 4. CLI Operations (`tshark`-style)

```bash
# Cryptographically verify every sealed record in the immutable ledger
traceshark --data-dir ./data verify

# Query the ledger from the terminal using Wireshark-style display filters
traceshark --data-dir ./data filter 'llm.provider == "anthropic" && tokens.reasoning > 1000'

# Dissect, redact, and seal a local trace file (JSON / NDJSON / OTLP)
traceshark --data-dir ./data ingest ./captured-traces.jsonl

# Deterministically rebuild the SQLite search index from immutable .tslog segments
traceshark --data-dir ./data reindex
```

---

## Documentation

| Guide | Description |
| --- | --- |
| [Architecture & Language Analysis](docs/ARCHITECTURE_AND_LANGUAGE_ANALYSIS.md) | Engineering evaluation of Rust vs Go vs C++ vs Python + Wireshark software architecture mapping |
| [Display Filter Language Reference](docs/FILTER_LANGUAGE.md) | Full syntax, operators, 46-field catalog, and real-world LLM debugging recipes |
| [Multi-LLM Integration Guide](docs/MULTI_LLM_INTEGRATION.md) | Connecting Anthropic, OpenAI, Gemini, DeepSeek, Ollama/vLLM, and OpenTelemetry GenAI |
| [Security & Immutability Architecture](docs/SECURITY_AND_IMMUTABILITY.md) | SHA-256 hash chaining, Ed25519 sealing, pre-seal redaction, SSRF protection, and threat model |
| [Installation & Deployment Guide](docs/INSTALLATION_AND_DEPLOYMENT.md) | Source builds, Docker, Docker Compose, Kubernetes (Kustomize & Helm), TLS, and backup procedures |
| [User Guide](docs/USER_GUIDE.md) | Step-by-step walkthrough of the 3-pane Inspector, Reasoning Flows, Statistics, and Auditing |
| [Security Policy](SECURITY.md) | Vulnerability reporting and secure deployment posture |

---

## License

Copyright 2026 TraceShark Contributors.
Licensed under the **Apache License, Version 2.0**. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
