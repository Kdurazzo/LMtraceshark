# TraceShark Display Filter Language Reference

TraceShark's display filter engine is directly modeled after **Wireshark's `dfilter` language**. Filters never modify or delete records in the immutable ledger—they dynamically slice the view in the 3-pane Inspector, Statistics/I/O Graphs, Live WebSocket stream, and the `traceshark filter` CLI.

---

## 1. Syntax & Operators

### Logical Combinators (C-Style & Wireshark English Keywords)

| Operator | Alias | Precedence | Example |
| --- | --- | --- | --- |
| `!` | `not` | Highest | `!error` |
| `&&` | `and` | Medium | `reasoning.present && tokens.reasoning > 1000` |
| `\|\|` | `or` | Lowest | `error \|\| tool.error` |
| `( ... )` | — | Grouping | `(llm.provider == "anthropic" \|\| llm.provider == "gemini") && tool.count > 0` |

### Comparison & Pattern Operators

| Operator | Alias | Description | Example |
| --- | --- | --- | --- |
| `==` | `eq` | Exact equality | `llm.model == "o3-mini"` |
| `!=` | `ne` | Inequality (for multi-valued fields, true if **no** element equals value) | `status != "ok"` |
| `>` | `gt` | Greater than | `tokens.reasoning > 1500` |
| `>=` | `ge` | Greater than or equal | `http.status >= 400` |
| `<` | `lt` | Less than | `latency_ms < 1000` |
| `<=` | `le` | Less than or equal | `cost.usd <= 0.05` |
| `contains` | — | Case-sensitive substring match | `endpoint contains "/v1/responses"` |
| `icontains` | — | Case-insensitive substring match | `reasoning.text icontains "deadlock"` |
| `matches` | `~` | Linear-time RE2-safe regular expression match | `response.text matches "CVE-202[0-9]-\\d+"` |
| `in { ... }` | — | Wireshark set membership operator | `llm.provider in {"anthropic", "openai", "gemini"}` |
| *Bare field* | — | Field existence / truthiness check | `reasoning.present` or `agent.handoff` |

> **Note**: Just like Wireshark, single `=` is rejected with a helpful column-accurate syntax hint reminding you to use `==`.

---

## 2. Multi-Valued Field Semantics

Many LLM frames contain lists (multiple `tool.name` calls, multiple `skill.name` invocations, multiple `reasoning.text` blocks, or multiple `tag` values). Following Wireshark's field semantics:
- Positive predicates (`==`, `contains`, `icontains`, `matches`, `in`) match if **any** value in the list satisfies the condition.
- Negative inequality (`!=`) matches if **all** values in the list are unequal to the target (so `tool.name != "bash"` excludes frames that called `bash`).

---

## 3. Complete Field Catalog

### Frame & Flow Identification
- `frame.number` *(integer)* — Immutable ledger sequence number (1-based)
- `frame.id` *(string)* — Unique UUID of the frame
- `frame.kind` *(string)* — `reasoning`, `tool_call`, `skill_invocation`, `agent_handoff`, `completion`, `error`
- `frame.source` *(string)* — `proxy`, `otlp`, `webhook`, `import`, `demo`
- `trace.id` *(string)* — Distributed reasoning flow / session ID (alias: `flow.id`)
- `span.id` *(string)* — Span identifier
- `parent.id` *(string)* — Parent span identifier

### Network & Hosts
- `host` *(string)* — Matches either source host or destination LLM host
- `host.src` *(string)* — Originating client/agent host
- `host.dst` *(string)* — Destination LLM API host (e.g. `api.anthropic.com`)
- `endpoint` *(string)* — HTTP path or OTel span operation name

### LLM Protocol & Performance
- `llm.provider` *(string)* — `anthropic`, `openai`, `gemini`, `deepseek`, `ollama`, `otel`, `custom`
- `llm.model` *(string)* — Model name (e.g. `claude-sonnet-4-20250514`, `o3-mini`, `gemini-2.5-pro`)
- `llm.protocol` *(string)* — Dissected protocol (e.g. `anthropic.messages`, `openai.responses`, `gemini.generate`)
- `status` *(string)* — `ok`, `error`, `partial`, `rate_limited`
- `http.status` *(integer)* — HTTP status code
- `latency_ms` *(integer)* — End-to-end duration in milliseconds
- `ttft_ms` *(integer)* — Time to first token in milliseconds
- `cost.usd` *(number)* — Estimated USD cost

### Token Accounting
- `tokens.input` *(integer)* — Prompt tokens
- `tokens.output` *(integer)* — Visible completion tokens
- `tokens.reasoning` *(integer)* — Chain-of-thought / reasoning tokens
- `tokens.cached` *(integer)* — Prompt cache hit tokens
- `tokens.total` *(integer)* — Total tokens

### Reasoning Traces
- `reasoning.present` *(boolean)* — True when reasoning blocks or reasoning tokens exist
- `reasoning.steps` *(integer)* — Count of dissected reasoning steps
- `reasoning.ratio` *(number)* — `tokens.reasoning / (tokens.output + tokens.reasoning)` (`0.0` to `1.0`)
- `reasoning.text` *(string)* — Full text inside thinking blocks
- `reasoning.redacted` *(boolean)* — True if provider returned encrypted/redacted thinking

### Tools, Skills & Agentic Orchestration
- `tool.count` *(integer)* — Number of tool calls
- `tool.name` *(string)* — Name of invoked tool(s)
- `tool.error` *(boolean)* — True if any tool returned an error
- `tool.args` *(string)* — Serialized tool call arguments
- `skill.count` *(integer)* — Number of skills invoked
- `skill.name` *(string)* — Name of invoked skill(s)
- `agent.name` *(string)* — Executing agent name
- `agent.role` *(string)* — Agent role (`orchestrator`, `specialist`, `verifier`, `coder`, etc.)
- `agent.handoff` *(boolean)* — True if frame delegates or receives an agent handoff
- `agent.handoff_to` *(string)* — Target subagent name
- `agent.handoff_from` *(string)* — Source agent name
- `agent.depth` *(integer)* — Delegation nesting depth

### Content, Security & Custom Attributes
- `prompt.text` *(string)* — Prompt / user / system message content
- `response.text` *(string)* — Final assistant output text
- `error` *(boolean)* — True if status is error/rate_limited or `error_message` is set
- `error.message` *(string)* — Error text
- `tag` *(string)* — Frame tags
- `security.redactions` *(integer)* — Count of secrets scrubbed prior to ledger sealing
- `integrity.hash` *(string)* — SHA-256 record hash
- `attr.<key>` *(dynamic)* — Matches any custom attribute or OpenTelemetry span attribute!

---

## 4. Practical Debugging Recipes

```text
# Isolate a complete multi-LLM reasoning flow (same as "Follow Flow")
trace.id == "trace-k8s-outage-4821"

# Find expensive "overthinking" frames where >75% of output tokens went to hidden reasoning
reasoning.ratio > 0.75 && tokens.reasoning > 1500

# Catch rate limits, HTTP errors, or failed tool calls across all providers
error || tool.error || http.status in {429, 500, 502, 503}

# Audit every frame where TraceShark caught and redacted a leaked API key or Bearer token
security.redactions > 0

# Inspect all cross-provider agent handoffs involving Kubernetes or SQL tools
agent.handoff && (tool.name contains "kubectl" || tool.name contains "pg_")

# Search inside chain-of-thought reasoning blocks across Anthropic and Gemini simultaneously
llm.provider in {"anthropic", "gemini"} && reasoning.text icontains "lock contention"

# Find every invocation of a specific skill
skill.name == "k8s-incident-triage"
```
