# Architecture & Language Analysis

This document evaluates candidate implementation languages (**Rust, Go, C++, and Python**) for a high-concurrency, security-sensitive LLM reasoning trace analyzer and maps **Wireshark's proven software architecture** onto **TraceShark**.

---

## 1. Language Selection Analysis

An LLM reasoning trace analyzer operating in production faces a distinct workload profile:
- **High-concurrency I/O**: Hundreds to thousands of concurrent streaming LLM calls, reverse-proxy connections, OTLP span batches, and live WebSocket UI subscribers.
- **Heavy JSON / text dissection**: Parsing deeply nested, large payloads (10 KB–500 KB per call, including long chain-of-thought blocks and tool outputs) from untrusted external APIs.
- **CPU-bound filter evaluation & cryptography**: Evaluating complex Wireshark-style AST display filters with regexes across tens of thousands of frames, plus SHA-256 hashing and Ed25519 signing on every capture.
- **Cross-platform portability & small containers**: Must run independently across Linux/macOS/Windows workstations AND inside minimal, non-root Docker/Kubernetes containers.

### Comparative Engineering Matrix

| Criterion | **Rust (Selected)** | **Go** | **C++ (Wireshark's Legacy Core)** | **Python** |
| --- | --- | --- | --- | --- |
| **Memory Safety (Untrusted Parsers)** | **Compile-time guaranteed** (zero buffer overflows / UAF) | Memory-safe (GC) | Manual memory management; historically #1 CVE class in packet dissectors | Memory-safe (CPython C extensions still carry risk) |
| **Concurrency (100s–10,000s LLM Calls)** | **Excellent** (`tokio` work-stealing async, ~KB per task, zero GC pauses) | **Excellent** (goroutines; occasional GC latency spikes under huge trace heaps) | Excellent (complex async / thread-pool engineering) | **Poor–Moderate** (GIL limits CPU-bound parsing/regex/crypto; high RAM per worker process) |
| **Filter DSL & Regex Throughput** | **Native machine code** (microseconds over thousands of frames; `regex` crate uses linear-time NFA/DFA immune to ReDoS) | Very fast (Go `regexp` is also RE2-safe, ~2–3× slower than Rust on tight AST loops) | Native machine code (`std::regex` can be slow/backtracking unless RE2 linked) | **Slow** (10×–50× slower AST evaluation; `re` is vulnerable to catastrophic backtracking / ReDoS) |
| **Cryptographic Sealing (SHA-256 + Ed25519)** | **Native, audited crates** (`sha2`, `ed25519-dalek`, `subtle` constant-time) | Strong standard library (`crypto/sha256`, `crypto/ed25519`) | Requires OpenSSL/libsodium linkage & careful ABI handling | Relies on CFFI/Rust `cryptography` bindings |
| **Deployment Footprint & Container Size** | **Single static-friendly binary** (~12–20 MB binary; ~25–40 MB slim container with embedded UI) | Single binary (~15–25 MB) | Heavy dynamic deps (`libpcap`, Qt, GLib, OpenSSL); complex cross-compilation | Heavy runtime (Python interpreter + virtualenv; 150–400 MB containers; dependency drift) |
| **SQLite + TLS Zero-Dep Packaging** | Bundled SQLite + pure-Rust `rustls` (zero OpenSSL/libc mismatch) | SQLite requires CGO (hurts cross-compile) or slower pure-Go port | External shared library linking | External wheels / system deps |

### Why Rust Won Over Python, C++, and Go

1. **Why not Python?** While Python dominates LLM SDK prototyping, it is poorly suited for a high-throughput trace aggregator and security-critical log engine. Under hundreds of concurrent LLM calls with large reasoning payloads, Python's memory footprint balloons (hundreds of MB per worker), the GIL bottlenecks CPU-heavy display filter evaluation and regex redaction, standard `re` is vulnerable to ReDoS on adversarial prompts, and packaging an independently runnable cross-platform binary + minimal K8s container is fragile.
2. **Why not C++?** Wireshark itself was written in C/C++ starting in 1998. While C++ delivers peak speed, Wireshark's own security history proves the hazard of writing complex protocol dissectors in memory-unsafe languages: malformed wire payloads regularly caused heap overflows and crashes in dissectors. Rust provides identical native performance while mathematically eliminating memory-corruption vulnerabilities at compile time.
3. **Why Rust over Go?** Go is a strong runner-up for network tooling, but Rust wins on three decisive points for TraceShark:
   - **Deterministic memory & latency**: Zero GC stop-the-world pauses when holding large trace windows in memory.
   - **Pure-Rust bundled SQLite + `rustls` + `rust-embed`**: Cross-compiles cleanly with zero CGO friction.
   - **Stronger type-level & ReDoS-safe guarantees**: Exhaustive enums for AST evaluation and linear-time `regex` evaluation protect the server against maliciously crafted filter or prompt inputs.

---

## 2. Learning from Wireshark's Software Architecture

Wireshark has endured for nearly 30 years because of its clean, modular separation of concerns:

```text
Wireshark Architecture                      TraceShark Architecture (Rust + Embedded Web UI)
======================                      ================================================

1. dumpcap (Capture Privilege Boundary)  -> src/capture/ (proxy.rs, demo.rs) + /api/v1/ingest + /otlp/v1/traces
   Isolates raw packet capture from UI      Isolates untrusted wire ingestion & enforces SSRF allowlists
   and heavy dissection.                    and request size limits before dissection.

2. pcapng (Persistent Capture Format)    -> src/storage/ledger.rs (Immutable .tslog Ledger)
   Sequential frame store with metadata     Append-only NDJSON segments sealed with SHA-256 hash chains
   and interfaces.                          and Ed25519 signatures, fsynced on every write.
                                            Derived SQLite index (src/storage/index.rs) accelerates queries.

3. epan / libwireshark (Dissectors)      -> src/dissector/ (anthropic, openai, gemini, deepseek, otel)
   Protocol-specific parsers registered     Auto-detecting LLM protocol dissectors translating diverse
   by heuristic & explicit selectors,       provider wire formats into a single canonical TraceFrame
   producing a uniform protocol tree.       with reasoning blocks, tools, skills, and agent hops.

4. dfilter (Display Filter Engine)       -> src/filter/ (lexer.rs, parser.rs, eval.rs, fields.rs)
   Lexer -> Parser -> Compiled Filter       Dotted-field catalog (hf_register_info equivalent),
   evaluated against dissected fields       recursive-descent AST compiler, multi-valued field evaluator,
   without mutating stored packets.         and real-time column-accurate syntax validation.

5. Tap & Statistics Subsystem            -> src/api/routes.rs (/api/v1/stats, /api/v1/flows/:id)
   Computes Conversations, Endpoints,       Aggregates Provider/Model Endpoints, Agent->Tool/Skill
   I/O Graphs, and Follow TCP Stream        Conversations, Token/Latency I/O Graphs, and Follow Reasoning
   over the active display filter.          Flows while honoring the active display filter.

6. Qt GUI + TShark CLI                   -> Embedded React/TypeScript 3-Pane UI + Clap CLI
   Decoupled frontends consuming the        Single-binary Web UI (runs locally AND in Kubernetes) plus
   same core engine.                        `traceshark filter` / `verify` / `ingest` CLI commands.
```

### System Data Flow

```mermaid
flowchart LR
    subgraph Sources["LLM & Agent Traffic Sources"]
        A["Anthropic / OpenAI / Gemini / DeepSeek / Ollama SDKs"]
        B["OpenTelemetry GenAI Exporters"]
        C["Offline JSON / NDJSON Imports"]
    end

    subgraph Capture["Capture & Security Boundary"]
        P["Reverse Proxy Tap (SSRF Allowlist)"]
        O["OTLP/HTTP & REST Ingest"]
        D["Multi-LLM Dissectors (epan)"]
        R["Pre-Seal Secret Redactor"]
    end

    subgraph Storage["Tamper-Proof Storage"]
        S["SHA-256 Hash Chain + Ed25519 Signer"]
        L["Immutable Append-Only Ledger (.tslog + fsync)"]
        I["Derived SQLite Index (Rebuildable)"]
    end

    subgraph Analysis["Analysis & Visualization"]
        F["Display Filter Engine (dfilter AST)"]
        W["Live WebSocket Stream"]
        U["Embedded 3-Pane Web UI & CLI"]
    end

    A --> P --> D
    B --> O --> D
    C --> O
    D --> R --> S --> L
    L --> I
    S --> W --> U
    I --> F --> U
```

---

## 3. Scaling Characteristics

- **Concurrent LLM Ingestion**: Axum + Tokio handle thousands of concurrent async HTTP/proxy connections on a handful of OS threads; ledger writes acquire a microsecond-scoped mutex strictly for sequential `seq` assignment, canonical SHA-256 chaining, and `O_APPEND` write.
- **Filter Throughput**: Compiling a display filter once per query produces an in-memory AST with pre-compiled linear-time regexes; evaluating typical compound predicates across 10,000+ frames completes in single-digit milliseconds.
- **Memory Footprint**: Idle RSS is typically ~15–25 MB; Kubernetes manifests request `64 MiB` memory and `100m` CPU.
