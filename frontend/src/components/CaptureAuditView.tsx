// Copyright 2026 TraceShark Contributors
// SPDX-License-Identifier: Apache-2.0

import { useState } from "react";
import { api } from "../api";
import type { LedgerVerificationReport, ServerInfo } from "../types";

interface CaptureAuditViewProps {
  info: ServerInfo | null;
  report: LedgerVerificationReport | null;
  verifying: boolean;
  onRunAudit: () => void;
  onIngested: () => void;
}

const SAMPLE_PAYLOADS: Record<string, string> = {
  anthropic: JSON.stringify(
    {
      id: "msg_sample_ant_01",
      type: "message",
      model: "claude-sonnet-4-20250514",
      stop_reason: "tool_use",
      content: [
        {
          type: "thinking",
          thinking:
            "Step 1: Verify memory limits on pod.\n\nStep 2: Invoke kubectl_top tool to confirm RSS spike.",
          signature: "sig_sample_01",
        },
        {
          type: "tool_use",
          id: "toolu_sample_01",
          name: "kubectl_top",
          input: { namespace: "default" },
        },
        { type: "text", text: "Checking pod memory utilization." },
      ],
      usage: { input_tokens: 480, output_tokens: 240, cache_read_input_tokens: 120 },
    },
    null,
    2,
  ),
  openai: JSON.stringify(
    {
      id: "resp_sample_oai_01",
      object: "response",
      model: "o3-mini",
      output: [
        {
          type: "reasoning",
          summary: [
            {
              type: "summary_text",
              text: "Evaluating index cardinality before recommending a composite key.",
            },
          ],
        },
        {
          type: "message",
          content: [{ type: "output_text", text: "Add composite index on (trace_id, seq)." }],
        },
      ],
      usage: {
        input_tokens: 340,
        output_tokens: 610,
        output_tokens_details: { reasoning_tokens: 520 },
        total_tokens: 950,
      },
    },
    null,
    2,
  ),
  gemini: JSON.stringify(
    {
      modelVersion: "gemini-2.5-pro",
      candidates: [
        {
          finishReason: "STOP",
          content: {
            parts: [
              {
                thought: true,
                text: "Checking TLS certificate expiry across ingress controllers.",
              },
              { text: "All ingress TLS certificates are valid for > 60 days." },
            ],
          },
        },
      ],
      usageMetadata: {
        promptTokenCount: 620,
        candidatesTokenCount: 85,
        thoughtsTokenCount: 410,
        totalTokenCount: 1115,
      },
    },
    null,
    2,
  ),
  deepseek: JSON.stringify(
    {
      model: "deepseek-reasoner",
      choices: [
        {
          message: {
            role: "assistant",
            reasoning_content:
              "Tracing lock acquisition order: Mutex A -> Mutex B in worker 1, Mutex B -> Mutex A in worker 2. Classic AB-BA deadlock.",
            content: "Resolved AB-BA lock inversion by enforcing canonical lock ordering.",
          },
        },
      ],
      usage: { prompt_tokens: 510, completion_tokens: 390, total_tokens: 900 },
    },
    null,
    2,
  ),
};

export function CaptureAuditView({
  info,
  report,
  verifying,
  onRunAudit,
  onIngested,
}: CaptureAuditViewProps) {
  const [payloadText, setPayloadText] = useState(SAMPLE_PAYLOADS.anthropic);
  const [providerHint, setProviderHint] = useState("");
  const [traceIdHint, setTraceIdHint] = useState("");
  const [ingestStatus, setIngestStatus] = useState<string | null>(null);
  const [ingesting, setIngesting] = useState(false);

  const handleIngest = async () => {
    setIngesting(true);
    setIngestStatus(null);
    try {
      const res = await api.ingestRaw(payloadText, {
        provider: providerHint || undefined,
        trace_id: traceIdHint || undefined,
      });
      setIngestStatus(
        `Sealed ${res.ingested} frame(s) into immutable ledger (seq: ${res.seqs.join(", ")})`,
      );
      onIngested();
    } catch (err) {
      setIngestStatus(`Error: ${(err as Error).message}`);
    } finally {
      setIngesting(false);
    }
  };

  const origin = typeof window !== "undefined" ? window.location.origin : "http://localhost:8080";

  return (
    <main className="scroll-view">
      {/* Cryptographic Ledger Integrity Auditor */}
      <section className="section-card">
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            flexWrap: "wrap",
            gap: 10,
            marginBottom: 12,
          }}
        >
          <div>
            <h2 style={{ marginBottom: 3 }}>
              Tamper-Proof Immutable Ledger Integrity Auditor
            </h2>
            <span style={{ color: "var(--ink-secondary)", fontSize: 12 }}>
              Append-only `.tslog` segments sealed with SHA-256 hash chaining and Ed25519
              detached signatures. No UPDATE or DELETE paths exist.
            </span>
          </div>
          <button
            id="btn-run-full-audit"
            className="btn btn-primary"
            onClick={onRunAudit}
            disabled={verifying}
          >
            {verifying ? "Verifying Chain..." : "Run Full Cryptographic Audit"}
          </button>
        </div>

        {report && (
          <div
            style={{
              padding: "12px 14px",
              borderRadius: 6,
              background: report.valid ? "var(--ok-soft)" : "var(--err-soft)",
              border: `1px solid ${report.valid ? "var(--ok)" : "var(--err)"}`,
              marginBottom: 12,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 8 }}>
              <strong style={{ color: report.valid ? "var(--ok)" : "var(--err)", fontSize: 13.5 }}>
                {report.valid
                  ? "CRYPTOGRAPHICALLY VERIFIED — ZERO TAMPERING DETECTED"
                  : `INTEGRITY FAILURE — ${report.failures.length} RECORD(S) FAILED VERIFICATION`}
              </strong>
              <span className="mono" style={{ marginLeft: "auto", fontSize: 11.5 }}>
                {report.verified_records}/{report.total_records} records · {report.duration_ms} ms
              </span>
            </div>
            <div className="kv-grid">
              <div className="kv-row">
                <span className="kv-key">head_seq:</span>
                <span className="kv-val">{report.head_seq}</span>
              </div>
              <div className="kv-row">
                <span className="kv-key">signer_key_id:</span>
                <span className="kv-val">{report.signer_key_id}</span>
              </div>
              <div className="kv-row">
                <span className="kv-key">head_hash:</span>
                <span className="kv-val">{report.head_hash}</span>
              </div>
              <div className="kv-row">
                <span className="kv-key">ed25519_pubkey:</span>
                <span className="kv-val">{report.public_key_hex}</span>
              </div>
            </div>
            {report.failures.length > 0 && (
              <div style={{ marginTop: 10 }}>
                {report.failures.map((f, i) => (
                  <div key={i} className="mono" style={{ color: "var(--err)", fontSize: 11.5 }}>
                    seq={f.seq} ({f.segment}:{f.line}): {f.reason}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        <div className="kv-grid">
          <div className="kv-row">
            <span className="kv-key">pre_seal_redaction:</span>
            <span className="kv-val">
              {info?.redact_secrets ? "ENABLED (API keys, Bearer, JWT scrubbed)" : "DISABLED"}
            </span>
          </div>
          <div className="kv-row">
            <span className="kv-key">api_authentication:</span>
            <span className="kv-val">
              {info?.auth_enabled ? "ENFORCED (Bearer / X-TraceShark-Token)" : "LOCAL DEV MODE"}
            </span>
          </div>
          <div className="kv-row">
            <span className="kv-key">cli_offline_audit:</span>
            <span className="kv-val">traceshark verify --json</span>
          </div>
        </div>
      </section>

      {/* Two-Column: Importer Studio + Live Proxy/OTLP Integration */}
      <div className="two-col-grid">
        <section className="section-card">
          <h3>Multi-LLM Trace Importer &amp; Dissector Studio</h3>
          <p style={{ margin: "0 0 8px 0", color: "var(--ink-secondary)", fontSize: 12 }}>
            Paste raw JSON or NDJSON from Anthropic, OpenAI (Chat or Responses), Gemini,
            DeepSeek, Ollama, or OpenTelemetry OTLP/HTTP. TraceShark auto-detects the protocol,
            redacts secrets, and seals into the ledger.
          </p>

          <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginBottom: 8 }}>
            {Object.keys(SAMPLE_PAYLOADS).map((key) => (
              <button
                key={key}
                className="preset-chip"
                onClick={() => setPayloadText(SAMPLE_PAYLOADS[key])}
              >
                Load {key} sample
              </button>
            ))}
          </div>

          <textarea
            id="ingest-payload-textarea"
            className="textarea-code"
            value={payloadText}
            onChange={(e) => setPayloadText(e.target.value)}
            spellCheck={false}
          />

          <div style={{ display: "flex", gap: 8, marginTop: 8, flexWrap: "wrap" }}>
            <input
              className="filter-input"
              style={{
                border: "1px solid var(--border-strong)",
                borderRadius: 4,
                maxWidth: 180,
                background: "var(--bg-inset)",
              }}
              placeholder="provider hint (auto)"
              value={providerHint}
              onChange={(e) => setProviderHint(e.target.value)}
            />
            <input
              className="filter-input"
              style={{
                border: "1px solid var(--border-strong)",
                borderRadius: 4,
                maxWidth: 220,
                background: "var(--bg-inset)",
              }}
              placeholder="trace_id (optional)"
              value={traceIdHint}
              onChange={(e) => setTraceIdHint(e.target.value)}
            />
            <button
              id="btn-ingest-submit"
              className="btn btn-primary"
              onClick={handleIngest}
              disabled={ingesting}
            >
              {ingesting ? "Dissecting & Sealing..." : "Dissect & Seal Trace"}
            </button>
          </div>

          {ingestStatus && (
            <div
              className="mono"
              style={{
                marginTop: 8,
                fontSize: 11.5,
                color: ingestStatus.startsWith("Error") ? "var(--err)" : "var(--ok)",
              }}
            >
              {ingestStatus}
            </div>
          )}
        </section>

        <section className="section-card">
          <h3>Live Capture — Reverse Proxy Tap &amp; OTLP Collector</h3>
          <p style={{ margin: "0 0 10px 0", color: "var(--ink-secondary)", fontSize: 12 }}>
            Route live multi-LLM SDK traffic through TraceShark's SSRF-hardened reverse proxy
            tap (credentials are forwarded upstream and never stored), or emit OpenTelemetry
            GenAI spans directly to the OTLP collector.
          </p>

          <div className="kv-key" style={{ marginBottom: 4 }}>
            1. OpenAI / Anthropic / Gemini / Ollama Reverse Proxy Tap
          </div>
          <pre className="code-block" style={{ marginBottom: 10 }}>
{`# OpenAI SDK (o1 / o3 / o4-mini / GPT)
export OPENAI_BASE_URL="${origin}/proxy/openai/v1"

# Anthropic SDK (Claude Extended Thinking)
export ANTHROPIC_BASE_URL="${origin}/proxy/anthropic"

# DeepSeek R1 / Local Ollama
export DEEPSEEK_BASE_URL="${origin}/proxy/deepseek/v1"
export OLLAMA_HOST="${origin}/proxy/ollama"

# Optional correlation headers to group multi-LLM hops into one Flow:
# X-TraceShark-Trace-Id: trace-my-agent-run-01
# X-TraceShark-Agent: planner-agent`}
          </pre>

          <div className="kv-key" style={{ marginBottom: 4 }}>
            2. OpenTelemetry GenAI Semantic Conventions (OTLP/HTTP JSON)
          </div>
          <pre className="code-block">
{`export OTEL_EXPORTER_OTLP_TRACES_ENDPOINT="${origin}/otlp/v1/traces"
export OTEL_EXPORTER_OTLP_PROTOCOL="http/json"`}
          </pre>
        </section>
      </div>
    </main>
  );
}
