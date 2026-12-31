# TraceShark User Guide

This guide walks through inspecting, filtering, following, analyzing, and auditing multi-LLM reasoning traces using TraceShark's graphical interface and CLI.

---

## 1. Getting Started in 60 Seconds

1. Start TraceShark with demo multi-LLM flows enabled (defaults to port `9740`, or pass `PORT=9800`):
   ```bash
   make run-demo
   ```
2. Open **http://127.0.0.1:9740**.
3. **RBAC & OIDC is OFF by default** (`TRACESHARK_AUTH_ENABLED=false`) so you land straight in the Trace Inspector. Once you enable authentication (via **Settings -> RBAC & OIDC Auth** or `--auth-enabled`), TraceShark displays a clean session-scoped login screen (credentials stored strictly in browser `sessionStorage` for the active tab, with a **Lock** button in the top toolbar).
4. You will immediately see captured reasoning frames spanning **Anthropic Claude**, **OpenAI o3 / o3-mini**, **Google Gemini 2.5 Pro**, **DeepSeek R1**, **local Ollama Qwen3**, and **OpenTelemetry GenAI**.
5. You can append another batch of realistic multi-LLM flows anytime by clicking **+ Demo Flows** in the top toolbar (hidden automatically in `--read-only` local mirror mode).

---

## 2. The 3-Pane Trace Inspector (Wireshark View)

The **Trace Inspector** tab reproduces Wireshark's classic high-density 3-pane workflow:

### Pane 1 (Top) — Captured Reasoning Frames
- Displays every captured frame in chronological immutable-ledger order (`#Seq`, `UTC Time`, `Flow / Trace ID`, `Source → Dest Host`, `Provider / Model`, `Kind`, `Tokens (In / Think / Out)`, `Latency`, `Tools & Skills`, `Info`).
- **Colorization Rules**: Rows are subtly color-coded by classification—crimson for errors/429 rate limits, cyan for agent handoffs, emerald for skill invocations, amber for tool calls, and slate-blue for extended reasoning frames.
- **Keyboard Navigation**: Press `↑` and `↓` anywhere outside an input box to step through frames rapidly.
- **Quick Actions**:
  - Click any `trace_id` link to filter immediately to `trace.id == "..."`.
  - Click **Follow Flow** to jump straight into the end-to-end waterfall and thinking narrative for that trace.

### Pane 2 (Middle) — Protocol & Reasoning Dissector Tree
- Expandable hierarchical tree dissecting the selected frame:
  - **Reasoning Trace / Chain-of-Thought** *(expanded by default)*: Displays every thinking block, step count, token estimate, and provider cryptographic signature or redaction marker.
  - **Tool Calls & Execution Results**: Formatted JSON arguments, results, call IDs, durations, and error flags.
  - **Skills & Agentic Orchestration**: Agent name, role, nesting depth, handoff source/target, and loaded skills.
  - **LLM Model, Token Accounting & Cost**: Exact input/reasoning/output/cached token counts, visual reasoning-density bar, and USD cost estimate.
  - **Frame, Network & Timing Envelope**: Source/destination hosts, endpoint, latency, TTFT, HTTP status, and count of scrubbed secrets/PII.
  - **Cryptographic Integrity & Immutable Ledger Seal**: `record_hash`, `prev_hash`, `payload_hash`, `ed25519_sig`, and `signer_key_id`.
- Hover over any field row and click **Filter** to apply that exact field/value to the Display Filter bar.

### Pane 3 (Bottom) — Payload, Bytes & Cryptographic Seal
Switch between four inspection tabs:
- **Canonical Frame**: Full dissected `TraceFrame` JSON.
- **Wire Payload (Redacted)**: Original upstream LLM payload after pre-seal secret/PII redaction.
- **Hex / ASCII**: Classic Wireshark 16-byte offset / hex / printable-ASCII byte dump of the sealed record.
- **Immutable Seal**: Detached cryptographic envelope (`seq`, `prev_hash`, `payload_hash`, `record_hash`, `signature`, `signer_key_id`).

---

## 3. Filtering & Exporting Specified Frames

1. Type any Wireshark-style expression in the **Display Filter** bar (e.g. `llm.provider == "anthropic" && tokens.reasoning > 1000`).
2. **Autocomplete**: Start typing any field name (`tok`, `rea`, `tool`, `skill`, `agent`, `llm`) to see matching fields, value types, and descriptions. Press `Tab` to insert.
3. **Live Syntax Validation**:
   - **Green tint**: Expression is valid and ready—press `Enter` or click **Apply**.
   - **Red tint + column banner**: Exact syntax error and column number shown immediately.
4. **Preset Chips**: One-click presets for *Reasoning Only*, *Deep Thinking (>1k tok)*, *Tools & Skills*, *Agent Handoffs*, *Errors & 429*, *Redacted Secrets*, and *Anthropic + Gemini*.
5. **Export Filtered Captures**: Click **Export .tslog** (NDJSON with full cryptographic envelopes) or **CSV** (formula-injection hardened summary) right in the filter bar to export the exact filtered frame slice.

See [FILTER_LANGUAGE.md](FILTER_LANGUAGE.md) for all 46 fields and advanced recipes.

---

## 4. Following a Multi-LLM Reasoning Flow

Switch to the **Reasoning Flows** tab (or click **Follow Flow** on any frame):
- **Left Sidebar**: Lists every captured multi-LLM `trace_id` flow with hop count, total reasoning tokens, cumulative latency, provider badges, and error indicators.
- **Execution Waterfall**: Proportional horizontal Gantt timeline showing agent nesting depth, timing offsets, latency per hop, and provider/model attribution.
- **Chronological Reasoning Narrative**: Reads top-to-bottom like a transcript of how multiple LLMs thought, called skills and tools, handled errors/failover, and arrived at the final answer. Click **Open in Inspector** on any hop to inspect its raw bytes and cryptographic proof.

---

## 5. Statistics, Conversations & I/O Graphs

Switch to the **Statistics & I/O** tab (automatically respects your active Display Filter!):
- **KPI Strip**: Total frames, unique flows, total tokens, reasoning token percentage, estimated cost, errors/429s, and redacted secrets.
- **Token & Latency I/O Graph**: Stacked bar chart comparing Reasoning Tokens vs. Prompt+Output Tokens overlaid with Average Latency across frame buckets.
- **Endpoints Table**: Click any Provider/Model row to immediately filter the Inspector to that model.
- **Conversations Table**: Shows every `Source Agent → Model / Tool / Skill` interaction pair; click any row to filter that conversation.

---

## 6. Auditing, Retention Compaction, Remote Sync & Importing Traces

Switch to the **Capture, Sync & Audit** tab:
- **OIDC / RBAC Identity**: When OIDC or role-scoped tokens are enabled, the top toolbar displays your active RBAC role badge (`ADMIN`, `ANALYST`, `COLLECTOR`, or `AUDITOR`) and OIDC email, automatically gating admin-only actions (`+ Demo Flows`, `Run Retention Compaction`).
- **Cryptographic Audit**: Click **Run Full Cryptographic Audit** (or click the green **Ledger Sealed** badge in the top toolbar) to recompute every SHA-256 hash chain link, Ed25519 signature, and Cold-Tier Continuity Anchor (`anchor.json`) across all segments.
- **Retention & Cold-Tier Archival Compaction**: Inspect hot SQLite index size, local `.tslog` segment footprint, and any signed Cold-Tier Anchor, or trigger compaction on demand (`Admin` role).
- **Remote Storage & Local Analysis Sync**: Click **Push to Remote S3**, **Pull from Remote S3**, or **Pull from Remote Collector** to replicate immutable `.tslog` segments to/from remote storage while verifying signatures locally. See [REMOTE_STORAGE_AND_LOCAL_ANALYSIS.md](REMOTE_STORAGE_AND_LOCAL_ANALYSIS.md).
- **Trace Importer Studio**: Paste raw Anthropic, OpenAI, Gemini, DeepSeek, Ollama, or OTLP JSON/NDJSON payloads—or click one of the sample buttons to test live dissection and sealing immediately.
- **Live Capture Quick-Connect**: Copy the **Streaming Reverse Proxy Tap**, **Native OTLP/gRPC (`:4317`)**, or **OpenTelemetry OTLP/HTTP** environment variables to start capturing live traffic.

---

## 7. Configuring TraceShark Live (Settings Tab)

Switch to the **Settings** tab (backed by `/api/v1/settings`) to manage TraceShark without editing config files or restarting the server. Changes save atomically to `<data_dir>/settings.json` with restrictive `0600` permissions, and secret fields are never sent back to the browser (`*_configured` indicators only).

The **Settings** tab is organized into **6 sections**:

1. **General & Network**: View or edit listen host/port (default `9740`), OTLP/gRPC port (default `4317`), read-only mode, and demo seeding. Network bind/port changes save cleanly and display a **Restart Required** banner.
2. **RBAC & OIDC Auth**: Master **RBAC & OIDC Enforcement** toggle (**OFF by default**), static role-scoped tokens (`Admin`, `Collector`, `Analyst`, `Auditor`), and OIDC Issuer/Audience/JWKS URI/Role Claim/Group mappings. A built-in **lockout-prevention guardrail** refuses enabling RBAC unless at least an Admin token or OIDC Issuer/JWKS URI is configured. Changes hot-reload immediately with zero restart.
3. **Privacy & Redaction**: Toggle pre-seal Secret redaction and optional PII redaction (`--redact-pii`) live without restarting.
4. **Direct LLM Pullers**: Add, edit, delete, or trigger on-demand polls (**Poll Now** / **Poll All**) for the 6 zero-inbound-port outbound HTTPS connectors (`openai_stored_completions`, `litellm_logs`, `langfuse`, `langsmith`, `gateway_http`, `generic_http`). Inspect cursor/watermark status and recent poll counts while saved credentials stay masked on the server.
5. **Remote Archive & Mirror**: Configure S3/WORM archival (`endpoint`, `bucket`, `region`, `prefix`, credentials, auto-push interval) and Remote Collector mirroring (`url`, token, pull interval) with instant hot-reload.
6. **Proxy & Retention**: Manage reverse-proxy upstreams, the SSRF allowlist (`TRACESHARK_ALLOWED_PROXY_HOSTS`), hot retention days/record caps, compaction interval, S3 cold-tier archival, and archived segment pruning—all hot-reloaded live.

> **GitOps / Locked Configuration Mode**: If the server was started with `--lock-config` (`TRACESHARK_LOCK_CONFIG=true`), the **Settings** tab displays a read-only lock banner and all configuration stays strictly controlled by CLI flags, ConfigMaps, and Secrets.
