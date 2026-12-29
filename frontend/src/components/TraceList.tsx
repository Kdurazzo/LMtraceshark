// Copyright 2026 TraceShark Contributors
// SPDX-License-Identifier: Apache-2.0

import type { TraceSummary } from "../types";

interface TraceListProps {
  items: TraceSummary[];
  selectedSeq: number | null;
  onSelect: (seq: number) => void;
  onFollowFlow: (traceId: string) => void;
  onQuickFilter: (expr: string) => void;
  loading: boolean;
}

function formatTime(iso: string): string {
  try {
    const d = new Date(iso);
    return d.toISOString().slice(11, 23);
  } catch {
    return iso;
  }
}

function providerBadgeClass(provider: string): string {
  const p = provider.toLowerCase();
  if (p.includes("anthropic")) return "badge badge-anthropic";
  if (p.includes("openai")) return "badge badge-openai";
  if (p.includes("gemini")) return "badge badge-gemini";
  if (p.includes("deepseek")) return "badge badge-deepseek";
  if (p.includes("ollama")) return "badge badge-ollama";
  return "badge badge-otel";
}

function kindLabel(kind: string): string {
  switch (kind) {
    case "reasoning":
      return "REASONING";
    case "tool_call":
      return "TOOL CALL";
    case "skill_invocation":
      return "SKILL";
    case "agent_handoff":
      return "HANDOFF";
    case "error":
      return "ERROR";
    default:
      return "COMPLETION";
  }
}

export function TraceList({
  items,
  selectedSeq,
  onSelect,
  onFollowFlow,
  onQuickFilter,
  loading,
}: TraceListProps) {
  return (
    <div className="pane">
      <div className="pane-header">
        <span className="pane-title">
          Pane 1 · Captured Reasoning Frames ({items.length})
        </span>
        <span className="mono" style={{ fontSize: 11, color: "var(--ink-muted)" }}>
          Use ↑ / ↓ keys to step frames · Click "Follow" to isolate a full LLM flow
        </span>
      </div>

      <div className="pane-body">
        {loading && items.length === 0 ? (
          <div className="empty-state">Loading captured frames...</div>
        ) : items.length === 0 ? (
          <div className="empty-state">
            <strong>No frames match the current display filter.</strong>
            <span>
              Click <strong>+ Demo Flows</strong> in the toolbar or ingest live traces via
              OTLP, REST, or the reverse-proxy tap.
            </span>
          </div>
        ) : (
          <table className="trace-table" id="trace-frame-table">
            <thead>
              <tr>
                <th>#</th>
                <th>UTC Time</th>
                <th>Flow / Trace ID</th>
                <th>Source → Dest Host</th>
                <th>Provider / Model</th>
                <th>Kind</th>
                <th>Tokens (In / Think / Out)</th>
                <th>Latency</th>
                <th>Tools &amp; Skills</th>
                <th>Info</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {items.map((item) => {
                const isSelected = item.seq === selectedSeq;
                return (
                  <tr
                    key={item.seq}
                    className={`kind-${item.frame_kind} ${isSelected ? "selected" : ""}`}
                    onClick={() => onSelect(item.seq)}
                  >
                    <td className="mono" style={{ fontWeight: 600 }}>
                      {item.seq}
                    </td>
                    <td className="mono" style={{ color: "var(--ink-muted)" }}>
                      {formatTime(item.timestamp)}
                    </td>
                    <td className="mono">
                      <button
                        className="btn btn-xs"
                        style={{
                          fontFamily: "var(--font-mono)",
                          border: "none",
                          background: "transparent",
                          color: "var(--accent)",
                          padding: 0,
                        }}
                        title={`Filter to trace.id == "${item.trace_id}"`}
                        onClick={(e) => {
                          e.stopPropagation();
                          onQuickFilter(`trace.id == "${item.trace_id}"`);
                        }}
                      >
                        {item.trace_id}
                      </button>
                    </td>
                    <td className="mono" style={{ fontSize: 11.5 }}>
                      <span>{item.agent_name || item.source_host}</span>
                      <span style={{ color: "var(--ink-muted)" }}> → </span>
                      <span>{item.dest_host}</span>
                    </td>
                    <td>
                      <span className={providerBadgeClass(item.provider)}>
                        {item.provider}
                      </span>{" "}
                      <span className="mono" style={{ fontSize: 11.5 }}>
                        {item.model}
                      </span>
                    </td>
                    <td>
                      <span
                        className={`badge ${
                          item.frame_kind === "error"
                            ? "badge-err"
                            : item.frame_kind === "skill_invocation"
                              ? "badge-ok"
                              : item.frame_kind === "tool_call"
                                ? "badge-warn"
                                : "badge-info"
                        }`}
                      >
                        {kindLabel(item.frame_kind)}
                      </span>
                    </td>
                    <td className="token-pill">
                      {item.tokens.input.toLocaleString()} /{" "}
                      <span className="token-reason">
                        {item.tokens.reasoning.toLocaleString()}
                      </span>{" "}
                      / {item.tokens.output.toLocaleString()}
                    </td>
                    <td className="mono">
                      {item.latency_ms.toLocaleString()} ms
                    </td>
                    <td>
                      {item.skill_names.map((s) => (
                        <span
                          key={`sk-${s}`}
                          className="badge badge-ok"
                          style={{ marginRight: 4 }}
                        >
                          skill:{s}
                        </span>
                      ))}
                      {item.tool_names.map((t) => (
                        <span
                          key={`tl-${t}`}
                          className="badge badge-warn"
                          style={{ marginRight: 4 }}
                        >
                          {t}
                        </span>
                      ))}
                      {item.redaction_count > 0 && (
                        <span
                          className="badge badge-err"
                          title="Secrets scrubbed prior to cryptographic sealing"
                        >
                          redacted:{item.redaction_count}
                        </span>
                      )}
                    </td>
                    <td className="info-cell" title={item.info}>
                      {item.info}
                    </td>
                    <td>
                      <button
                        className="btn btn-xs"
                        onClick={(e) => {
                          e.stopPropagation();
                          onFollowFlow(item.trace_id);
                        }}
                        title="Follow entire multi-LLM reasoning stream for this trace"
                      >
                        Follow Flow
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
