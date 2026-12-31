# Multi-LLM Integration Guide

TraceShark aggregates and normalizes reasoning traces from heterogeneous LLM providers into a single canonical protocol tree (`TraceFrame`), allowing you to filter and follow multi-model agentic workflows end-to-end.

---

## Supported Providers & Dissected Reasoning Formats

| Provider | Wire Protocol | Dissected Reasoning / CoT Source | Tools & Skills |
| --- | --- | --- | --- |
| **Anthropic Claude** | `anthropic.messages` (`/v1/messages`) | `content[type="thinking"]` (including `signature`), `content[type="redacted_thinking"]` | `tool_use` blocks + inferred skills |
| **OpenAI (o1 / o3 / o4 / GPT)** | `openai.responses` & `openai.chat` | `output[type="reasoning"].summary[]`, `output_tokens_details.reasoning_tokens`, `completion_tokens_details.reasoning_tokens` | `function_call` / `tool_calls` |
| **Google Gemini** | `gemini.generate` | `candidates[].content.parts[thought=true]`, `usageMetadata.thoughtsTokenCount`, `thoughtSignature` | `functionCall` parts |
| **DeepSeek R1** | `deepseek.reasoner` | `choices[].message.reasoning_content` AND inline `<think>...</think>` tags | `tool_calls` |
| **Ollama / vLLM / Local LLMs** | `ollama.chat` & OpenAI-compat | `message.thinking`, `reasoning_content`, and inline `<think>` / `<reasoning>` tags | `tool_calls` |
| **OpenTelemetry GenAI** | `otel.genai` (`/otlp/v1/traces`) | `gen_ai.reasoning`, `gen_ai.usage.reasoning_tokens`, span events (`gen_ai.content.reasoning`), `openinference.*` | `gen_ai.tool.*`, `traceshark.skill.*`, `gen_ai.agent.*` |
| **Canonical Native JSON** | `traceshark.native` | Full native `TraceFrame` schema with explicit `reasoning_blocks`, `tool_calls`, `skills`, and `agent` context | Direct native support |

---

## Ingestion Mode 1: Transparent Reverse-Proxy Tap (JSON & Live SSE Streaming)

Point your existing LLM SDKs at TraceShark's `/proxy/{provider}/...` route (default port `9740`, configurable via `--port`). TraceShark forwards your request and upstream auth header directly to the allowlisted LLM host, streams the upstream response back to your app—**reassembling both standard JSON and `text/event-stream` SSE streaming deltas (Anthropic `thinking_delta`, OpenAI `response.completed` / `delta.reasoning_content`, Gemini thought parts, DeepSeek streams) with real TTFT capture**—and asynchronously dissects, redacts, and cryptographically seals the trace.

### Correlation Headers (for Multi-LLM Flow Following)
Attach optional HTTP headers so TraceShark stitches calls across Anthropic, OpenAI, Gemini, and Ollama into a single **Reasoning Flow**:
- `X-TraceShark-Trace-Id`: Shared run/session ID (e.g. `trace-agent-run-9821`)
- `X-TraceShark-Span-Id`: Current span ID
- `X-TraceShark-Parent-Span-Id`: Parent span ID for waterfall nesting
- `X-TraceShark-Agent`: Logical agent name (e.g. `sre-orchestrator`)
- `X-TraceShark-Token`: Required only when RBAC/OIDC (`TRACESHARK_AUTH_ENABLED=true`) is enabled (stripped before forwarding upstream!)

### OpenAI SDK Example (Python / TypeScript)

```bash
export OPENAI_BASE_URL="http://127.0.0.1:9740/proxy/openai/v1"
```

```python
from openai import OpenAI

client = OpenAI(
    base_url="http://127.0.0.1:9740/proxy/openai/v1",
    default_headers={
        "X-TraceShark-Trace-Id": "trace-research-001",
        "X-TraceShark-Agent": "planner-o3",
    },
)
resp = client.responses.create(
    model="o3-mini",
    reasoning={"effort": "medium", "summary": "auto"},
    input="Analyze why our PostgreSQL connection pool saturated.",
)
```

### Anthropic SDK Example

```bash
export ANTHROPIC_BASE_URL="http://127.0.0.1:9740/proxy/anthropic"
```

```python
import anthropic

client = anthropic.Anthropic(
    base_url="http://127.0.0.1:9740/proxy/anthropic",
    default_headers={
        "X-TraceShark-Trace-Id": "trace-research-001",
        "X-TraceShark-Agent": "claude-reviewer",
    },
)
msg = client.messages.create(
    model="claude-sonnet-4-20250514",
    max_tokens=4096,
    thinking={"type": "enabled", "budget_tokens": 2048},
    messages=[{"role": "user", "content": "Review this migration for lock safety."}],
)
```

### Google Gemini REST / SDK Example

```bash
curl -s "http://127.0.0.1:9740/proxy/gemini/v1beta/models/gemini-2.5-pro:generateContent?key=$GEMINI_API_KEY" \
  -H "Content-Type: application/json" \
  -H "X-TraceShark-Trace-Id: trace-research-001" \
  -H "X-TraceShark-Agent: gemini-correlator" \
  -d '{"contents":[{"parts":[{"text":"Summarize incident metrics."}]}],"generationConfig":{"thinkingConfig":{"includeThoughts":true}}}'
```

### DeepSeek R1 & Local Ollama

```bash
export DEEPSEEK_BASE_URL="http://127.0.0.1:9740/proxy/deepseek/v1"
export OLLAMA_HOST="http://127.0.0.1:9740/proxy/ollama"
```

---

## Ingestion Mode 2: OpenTelemetry OTLP/gRPC (`:4317`) & OTLP/HTTP GenAI Collectors

TraceShark natively exposes **both** standard OpenTelemetry trace transports out of the box:

### Option A: Native OTLP/gRPC (`TraceService/Export`, default port `4317`)

Configure any OpenTelemetry SDK (Python, Go, Node.js, Rust, Java) or OpenTelemetry Collector to export binary protobuf spans directly to TraceShark's gRPC listener (configurable via `--otlp-grpc-port` / `TRACESHARK_OTLP_GRPC_PORT`; set `0` to disable):

```bash
export OTEL_EXPORTER_OTLP_ENDPOINT="http://127.0.0.1:4317"
export OTEL_EXPORTER_OTLP_PROTOCOL="grpc"

# When OIDC/RBAC is enabled, pass a Collector or Admin token (or OIDC JWT) via gRPC metadata:
export OTEL_EXPORTER_OTLP_HEADERS="authorization=Bearer $TRACESHARK_COLLECTOR_TOKEN"
```

### Option B: OTLP/HTTP JSON (`/otlp/v1/traces`)

```bash
export OTEL_EXPORTER_OTLP_TRACES_ENDPOINT="http://127.0.0.1:9740/otlp/v1/traces"
export OTEL_EXPORTER_OTLP_PROTOCOL="http/json"
```

Recognized span attributes (both gRPC protobuf and HTTP JSON) include:
- `gen_ai.system`, `gen_ai.request.model`, `gen_ai.response.model`
- `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`, `gen_ai.usage.reasoning_tokens`, `gen_ai.usage.cached_tokens`
- `gen_ai.reasoning`, `gen_ai.completion`, `gen_ai.tool.name`, `gen_ai.tool.arguments`, `gen_ai.tool.result`
- `gen_ai.agent.name`, `gen_ai.agent.role`
- `traceshark.skill.name`, `traceshark.skill.summary`

---

## Ingestion Mode 3: REST Webhook & Offline File Import

### REST Ingest (Single JSON, JSON Array, or NDJSON)

```bash
curl -X POST "http://127.0.0.1:9740/api/v1/ingest?provider=anthropic&trace_id=trace-batch-42" \
  -H "Content-Type: application/json" \
  --data-binary @captured-response.json
```

### CLI Offline Import

```bash
traceshark --data-dir ./data ingest ./export.jsonl --trace-id trace-audit-2026
```

---

## Ingestion Mode 4: Direct LLM Remote Log Pullers (Zero-Inbound-Port Outbound HTTPS)

When you cannot (or prefer not to) expose inbound ports, webhooks, or a reverse proxy—such as running TraceShark on a developer laptop, inside Docker, or inside a private Kubernetes pod—**Direct LLM Remote Log Pullers** pull reasoning traces directly from remote LLM APIs, observability platforms, and gateways over **outbound HTTPS (`:443`)**.

### Supported Connectors

| Connector Type | Target Platform / Protocol |
| --- | --- |
| `openai_stored_completions` | OpenAI Stored Completions & Responses API |
| `litellm_logs` | LiteLLM Proxy / Gateway Spend & Request Logs |
| `langfuse` | Langfuse Public Traces API |
| `langsmith` | LangSmith Runs API |
| `gateway_http` | vLLM / Ollama / OpenAI-compatible HTTP gateways |
| `generic_http` | Generic HTTPS JSON, NDJSON, or OTLP feeds |

### Incremental Cursors, Deduplication & SSRF Protection

- **Watermark & Deduplication Persistence**: Cursor checkpoints and bounded ID deduplication sets are persisted atomically to `<data_dir>/puller_state.json` (mode `0600`) so restarts and overlapping polls never duplicate already-sealed traces.
- **Unconditional SSRF & Cloud-Metadata Blocking**: HTTPS is enforced on all non-loopback hosts by default, and cloud instance metadata targets (`169.254.169.254`, `100.100.100.200`, `metadata.google.internal`, `metadata.goog`, `metadata.azure.com`, `instance-data`, IPv4/IPv6 link-local, IPv4-mapped IPv6, and unspecified/multicast addresses) are unconditionally blocked.
- **Secret-Safe Management**: `GET /api/v1/pullers` never exposes saved API keys or tokens—only `*_configured: true/false` status indicators.

### Configure via Web UI, REST API, or CLI

Configure and hot-reload pullers live in **Settings -> Direct LLM Pullers**, or manage them programmatically via REST and CLI:

```bash
# List configured pullers (secret-safe: never echoes raw tokens/keys)
curl -s http://127.0.0.1:9740/api/v1/pullers

# Create or update a puller (hot-reloaded immediately)
curl -X POST http://127.0.0.1:9740/api/v1/pullers \
  -H "Content-Type: application/json" \
  -d '{
    "id": "openai-prod",
    "name": "OpenAI Stored Completions",
    "kind": "openai_stored_completions",
    "endpoint": "https://api.openai.com/v1/chat/completions",
    "api_key": "'"$OPENAI_API_KEY"'",
    "poll_interval_secs": 60,
    "enabled": true
  }'

# Trigger an immediate poll for one puller or all enabled pullers
curl -X POST http://127.0.0.1:9740/api/v1/pullers/openai-prod/poll
curl -X POST http://127.0.0.1:9740/api/v1/pullers/poll-all

# Remove a puller definition (never modifies or deletes already-sealed ledger records)
curl -X DELETE http://127.0.0.1:9740/api/v1/pullers/openai-prod

# CLI on-demand pull (all enabled sources or a specific source ID)
traceshark --data-dir ./data pull --all
traceshark --data-dir ./data pull --source openai-prod
```
