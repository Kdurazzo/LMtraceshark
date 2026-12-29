// Copyright 2026 Ken@Durazzo.us
// SPDX-License-Identifier: Apache-2.0

import { useEffect, useState } from "react";
import { api } from "../api";
import type {
  CompactionReport,
  LedgerVerificationReport,
  RemoteStatus,
  RemoteSyncResult,
  RetentionStatus,
  ServerInfo,
} from "../types";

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

  const [remoteStatus, setRemoteStatus] = useState<RemoteStatus | null>(null);
  const [syncBusy, setSyncBusy] = useState(false);
  const [syncMessage, setSyncMessage] = useState<string | null>(null);

  const [retentionStatus, setRetentionStatus] = useState<RetentionStatus | null>(null);
  const [compacting, setCompacting] = useState(false);
  const [compactMessage, setCompactMessage] = useState<string | null>(null);

  const refreshRemoteStatus = () => {
    api.getRemoteStatus().then(setRemoteStatus).catch(() => {});
    api
      .getRetentionStatus()
      .then((res) => setRetentionStatus(res.status))
      .catch(() => {});
  };

  useEffect(() => {
    refreshRemoteStatus();
  }, []);

  const handleCompaction = async () => {
    setCompacting(true);
    setCompactMessage(null);
    try {
      const rep: CompactionReport = await api.triggerCompaction();
      setCompactMessage(
        `Compacted hot index (${rep.hot_rows_pruned} row(s) pruned, SQLite ${(rep.sqlite_bytes_after / 1024).toFixed(1)} KiB)${rep.cold_segments_retired.length ? ` · Retired ${rep.cold_segments_retired.length} cold segment(s)` : ""}`,
      );
      refreshRemoteStatus();
      onIngested();
    } catch (err) {
      setCompactMessage(`Error: ${(err as Error).message}`);
    } finally {
      setCompacting(false);
    }
  };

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

  const handleRemoteAction = async (
    action: () => Promise<RemoteSyncResult>,
  ) => {
    setSyncBusy(true);
    setSyncMessage(null);
    try {
      const res = await action();
      const verSuffix = res.verified
        ? res.verified.valid
          ? ` · Verified ${res.verified.verified_records}/${res.verified.total_records}`
          : ` · TAMPER ALERT (${res.verified.failures.length} failures)`
        : "";
      setSyncMessage(
        `${res.direction.toUpperCase()} succeeded (${res.backend}): ${res.records_synced} record(s), head #${res.head_seq}${verSuffix}`,
      );
      refreshRemoteStatus();
      onIngested();
    } catch (err) {
      setSyncMessage(`Error: ${(err as Error).message}`);
    } finally {
      setSyncBusy(false);
    }
  };

  const origin =
    typeof window !== "undefined" ? window.location.origin : "http://127.0.0.1:9740";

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
                <span className="kv-val" title={report.head_hash}>
                  {report.head_hash}
                </span>
              </div>
              <div className="kv-row">
                <span className="kv-key">ed25519_pubkey:</span>
                <span className="kv-val" title={report.public_key_hex}>
                  {report.public_key_hex}
                </span>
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
            <span className="kv-key">mode:</span>
            <span className="kv-val">
              {info?.read_only ? "READ-ONLY LOCAL ANALYZER MIRROR" : "READ-WRITE COLLECTOR"}
            </span>
          </div>
          <div className="kv-row">
            <span className="kv-key">listen_addr:</span>
            <span className="kv-val">
              HTTP {info?.bind_addr ?? "127.0.0.1:9740"}
              {info?.otlp_grpc_addr ? ` · OTLP/gRPC ${info.otlp_grpc_addr}` : ""}
            </span>
          </div>
          <div className="kv-row">
            <span className="kv-key">pre_seal_redaction:</span>
            <span className="kv-val">
              Secrets {info?.redact_secrets ? "ON" : "OFF"} · PII {info?.redact_pii ? "ON" : "OFF"}
            </span>
          </div>
          <div className="kv-row">
            <span className="kv-key">rbac_auth:</span>
            <span className="kv-val">
              {info?.oidc_enabled
                ? `OIDC (${info.oidc_issuer ?? "JWKS"}) · Role: ${info.principal?.role ?? "—"}`
                : info?.auth_enabled
                  ? `RBAC Token · Role: ${info.principal?.role ?? "—"}`
                  : "LOCAL DEV (ADMIN)"}
            </span>
          </div>
        </div>
      </section>

      {/* Retention & Cold-Tier Archival Compaction */}
      <section className="section-card">
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            flexWrap: "wrap",
            gap: 10,
            marginBottom: 10,
          }}
        >
          <div>
            <h2 style={{ marginBottom: 3 }}>Retention &amp; Cold-Tier Archival Compaction</h2>
            <span style={{ color: "var(--ink-secondary)", fontSize: 12 }}>
              Prunes expired hot SQLite cache rows (`VACUUM`) and retires completed `.tslog`
              segments to cold S3/WORM storage with an Ed25519-signed Cold-Tier Continuity Anchor.
            </span>
          </div>
          <button
            id="btn-run-compaction"
            className="btn"
            disabled={
              compacting ||
              Boolean(info?.read_only) ||
              (info?.principal != null && info.principal.role !== "admin")
            }
            onClick={handleCompaction}
          >
            {compacting ? "Compacting..." : "Run Retention Compaction"}
          </button>
        </div>

        {retentionStatus && (
          <div className="kv-grid">
            <div className="kv-row">
              <span className="kv-key">hot_policy:</span>
              <span className="kv-val">
                {retentionStatus.hot_days > 0 ? `${retentionStatus.hot_days}d` : "unlimited"} ·{" "}
                {retentionStatus.max_hot_records > 0
                  ? `max ${retentionStatus.max_hot_records} rows`
                  : "no row cap"}
              </span>
            </div>
            <div className="kv-row">
              <span className="kv-key">hot_sqlite_index:</span>
              <span className="kv-val">
                {retentionStatus.hot_indexed_records.toLocaleString()} rows ·{" "}
                {(retentionStatus.sqlite_index_bytes / 1024).toFixed(1)} KiB
              </span>
            </div>
            <div className="kv-row">
              <span className="kv-key">local_tslog_segments:</span>
              <span className="kv-val">
                {retentionStatus.local_segment_count} segment(s) ·{" "}
                {(retentionStatus.local_ledger_bytes / 1024).toFixed(1)} KiB
              </span>
            </div>
            <div className="kv-row">
              <span className="kv-key">cold_tier_anchor:</span>
              <span className="kv-val">
                {retentionStatus.cold_anchor
                  ? `Retired ≤ #${retentionStatus.cold_anchor.retired_up_to_seq} (${retentionStatus.cold_anchor.cold_backend})`
                  : "None (full chain hot locally)"}
              </span>
            </div>
          </div>
        )}

        {compactMessage && (
          <div
            className="mono"
            style={{
              marginTop: 8,
              fontSize: 11.5,
              color: compactMessage.startsWith("Error") ? "var(--err)" : "var(--ok)",
            }}
          >
            {compactMessage}
          </div>
        )}
      </section>

      {/* Remote Ledger Storage & Local Analysis Sync */}
      <section className="section-card">
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            flexWrap: "wrap",
            gap: 10,
            marginBottom: 10,
          }}
        >
          <div>
            <h2 style={{ marginBottom: 3 }}>Remote Storage &amp; Local Analysis Sync</h2>
            <span style={{ color: "var(--ink-secondary)", fontSize: 12 }}>
              Store captured logs remotely in S3-compatible WORM object storage or a Kubernetes
              collector, then mirror and cryptographically verify them locally with only the
              remote Ed25519 public key.
            </span>
          </div>

          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <button
              id="btn-remote-push"
              className="btn"
              disabled={syncBusy || !remoteStatus?.s3_configured}
              onClick={() => handleRemoteAction(() => api.remotePush())}
              title="Push immutable .tslog segments, public key, and checkpoint anchor to remote S3"
            >
              Push to Remote S3
            </button>
            <button
              id="btn-remote-pull-s3"
              className="btn"
              disabled={syncBusy || !remoteStatus?.s3_configured}
              onClick={() => handleRemoteAction(() => api.remotePull("s3"))}
              title="Pull and cryptographically verify remote S3 segments locally"
            >
              Pull from Remote S3
            </button>
            <button
              id="btn-remote-pull-collector"
              className="btn btn-primary"
              disabled={syncBusy || !remoteStatus?.collector_configured}
              onClick={() => handleRemoteAction(() => api.remotePull("collector"))}
              title="Mirror and verify new records from remote TraceShark collector"
            >
              Pull from Remote Collector
            </button>
          </div>
        </div>

        <div className="kv-grid" style={{ marginBottom: 10 }}>
          <div className="kv-row">
            <span className="kv-key">s3_remote_storage:</span>
            <span className="kv-val">
              {remoteStatus?.s3_configured
                ? `s3://${remoteStatus.s3_bucket}/${remoteStatus.s3_prefix} (${remoteStatus.s3_endpoint})`
                : "Not configured (set TRACESHARK_S3_ENDPOINT & TRACESHARK_S3_BUCKET)"}
            </span>
          </div>
          <div className="kv-row">
            <span className="kv-key">remote_collector:</span>
            <span className="kv-val">
              {remoteStatus?.collector_configured
                ? `${remoteStatus.remote_collector_url} (poll: ${remoteStatus.remote_pull_interval_secs}s)`
                : "Not configured (set TRACESHARK_REMOTE_COLLECTOR_URL)"}
            </span>
          </div>
        </div>

        {syncMessage && (
          <div
            className="mono"
            style={{
              marginBottom: 10,
              fontSize: 11.5,
              color: syncMessage.startsWith("Error") ? "var(--err)" : "var(--ok)",
            }}
          >
            {syncMessage}
          </div>
        )}

        <pre className="code-block">
{`# 1. Collector mode (remote server / K8s) — archive immutable segments to S3/MinIO every 30s:
traceshark serve --host 0.0.0.0 --port 9740 \\
  --s3-endpoint https://s3.us-east-1.amazonaws.com --s3-bucket my-traceshark-worm \\
  --s3-auto-push-secs 30

# 2. Local Analyzer mode (workstation) — mirror & verify remote logs locally in read-only mode:
traceshark --data-dir ./local-mirror serve --port 9741 --read-only \\
  --remote-collector-url https://traceshark.internal:9740 \\
  --remote-pull-interval-secs 15

# Or pull directly from S3/MinIO for offline local analysis:
traceshark --data-dir ./local-mirror remote pull --source s3 \\
  --s3-endpoint https://s3.us-east-1.amazonaws.com --s3-bucket my-traceshark-worm`}
        </pre>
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
              disabled={ingesting || Boolean(info?.read_only)}
            >
              {info?.read_only
                ? "Read-Only Mode"
                : ingesting
                  ? "Dissecting & Sealing..."
                  : "Dissect & Seal Trace"}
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
          <h3>Live Capture — Streaming Reverse Proxy Tap &amp; OTLP Collector</h3>
          <p style={{ margin: "0 0 10px 0", color: "var(--ink-secondary)", fontSize: 12 }}>
            Route live multi-LLM SDK traffic (including streaming SSE responses with real TTFT
            capture) through TraceShark's SSRF-hardened reverse proxy tap, or emit OpenTelemetry
            GenAI spans directly to the OTLP collector.
          </p>

          <div className="kv-key" style={{ marginBottom: 4 }}>
            1. OpenAI / Anthropic / Gemini / DeepSeek / Ollama Reverse Proxy Tap
          </div>
          <pre className="code-block" style={{ marginBottom: 10 }}>
{`# OpenAI SDK (o1 / o3 / o4-mini / GPT — JSON & SSE streaming)
export OPENAI_BASE_URL="${origin}/proxy/openai/v1"

# Anthropic SDK (Claude Extended Thinking — JSON & SSE streaming)
export ANTHROPIC_BASE_URL="${origin}/proxy/anthropic"

# DeepSeek R1 / Local Ollama
export DEEPSEEK_BASE_URL="${origin}/proxy/deepseek/v1"
export OLLAMA_HOST="${origin}/proxy/ollama"

# Optional correlation headers to group multi-LLM hops into one Flow:
# X-TraceShark-Trace-Id: trace-my-agent-run-01
# X-TraceShark-Agent: planner-agent`}
          </pre>

          <div className="kv-key" style={{ marginBottom: 4 }}>
            2. OpenTelemetry GenAI (OTLP/gRPC :4317 &amp; OTLP/HTTP JSON)
          </div>
          <pre className="code-block">
{`# OTLP/gRPC (binary protobuf TraceService, default port 4317)
export OTEL_EXPORTER_OTLP_ENDPOINT="http://${info?.otlp_grpc_addr ?? "127.0.0.1:4317"}"
export OTEL_EXPORTER_OTLP_PROTOCOL="grpc"
# When RBAC is enabled:
# export OTEL_EXPORTER_OTLP_HEADERS="authorization=Bearer $TRACESHARK_COLLECTOR_TOKEN"

# Or OTLP/HTTP JSON
export OTEL_EXPORTER_OTLP_TRACES_ENDPOINT="${origin}/otlp/v1/traces"
export OTEL_EXPORTER_OTLP_PROTOCOL="http/json"`}
          </pre>
        </section>
      </div>
    </main>
  );
}
