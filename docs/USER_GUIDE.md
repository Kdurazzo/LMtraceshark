# TraceShark User Guide

This guide walks through inspecting, filtering, following, analyzing, and auditing multi-LLM reasoning traces using TraceShark's graphical interface and CLI.

---

## 1. Getting Started in 60 Seconds

1. Start TraceShark with demo multi-LLM flows enabled:
   ```bash
   make run-demo
   ```
2. Open **http://127.0.0.1:8080**.
3. You will immediately see captured reasoning frames spanning **Anthropic Claude**, **OpenAI o3 / o3-mini**, **Google Gemini 2.5 Pro**, **DeepSeek R1**, **local Ollama Qwen3**, and **OpenTelemetry GenAI**.
4. You can append another batch of realistic multi-LLM flows anytime by clicking **+ Demo Flows** in the top toolbar.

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
  - **Frame, Network & Timing Envelope**: Source/destination hosts, endpoint, latency, TTFT, HTTP status, and count of scrubbed secrets.
  - **Cryptographic Integrity & Immutable Ledger Seal**: `record_hash`, `prev_hash`, `payload_hash`, `ed25519_sig`, and `signer_key_id`.
- Hover over any field row and click **Filter** to apply that exact field/value to the Display Filter bar.

### Pane 3 (Bottom) — Payload, Bytes & Cryptographic Seal
Switch between four inspection tabs:
- **Canonical Frame**: Full dissected `TraceFrame` JSON.
- **Wire Payload (Redacted)**: Original upstream LLM payload after pre-seal secret redaction.
- **Hex / ASCII**: Classic Wireshark 16-byte offset / hex / printable-ASCII byte dump of the sealed record.
- **Immutable Seal**: Detached cryptographic envelope (`seq`, `prev_hash`, `payload_hash`, `record_hash`, `signature`, `signer_key_id`).

---

## 3. Filtering with the Display Filter Bar

1. Type any Wireshark-style expression in the **Display Filter** bar (e.g. `llm.provider == "anthropic" && tokens.reasoning > 1000`).
2. **Autocomplete**: Start typing any field name (`tok`, `rea`, `tool`, `skill`, `agent`, `llm`) to see matching fields, value types, and descriptions. Press `Tab` to insert.
3. **Live Syntax Validation**:
   - **Green tint**: Expression is valid and ready—press `Enter` or click **Apply**.
   - **Red tint + column banner**: Exact syntax error and column number shown immediately.
4. **Preset Chips**: One-click presets for *Reasoning Only*, *Deep Thinking (>1k tok)*, *Tools & Skills*, *Agent Handoffs*, *Errors & 429*, *Redacted Secrets*, and *Anthropic + Gemini*.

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

## 6. Auditing the Immutable Ledger & Importing Traces

Switch to the **Capture & Audit** tab:
- Click **Run Full Cryptographic Audit** (or click the green **Ledger Sealed** badge in the top toolbar) to recompute every SHA-256 hash chain link and Ed25519 signature across all `.tslog` segments on disk.
- Use the **Multi-LLM Trace Importer Studio** to paste raw Anthropic, OpenAI, Gemini, DeepSeek, Ollama, or OTLP JSON/NDJSON payloads—or click one of the sample buttons to test live dissection and sealing immediately.
- Copy the **Reverse Proxy Tap** or **OpenTelemetry OTLP** environment variables to start capturing live traffic from your applications.
