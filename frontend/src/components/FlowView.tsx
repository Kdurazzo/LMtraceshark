// Copyright 2026 TraceShark Contributors
// SPDX-License-Identifier: Apache-2.0

import { useEffect, useState } from "react";
import { api } from "../api";
import type { FlowDetailResponse, TraceFlowOverview } from "../types";

interface FlowViewProps {
  selectedTraceId: string | null;
  onSelectTraceId: (traceId: string) => void;
  onInspectFrame: (seq: number) => void;
  refreshTick: number;
}

export function FlowView({
  selectedTraceId,
  onSelectTraceId,
  onInspectFrame,
  refreshTick,
}: FlowViewProps) {
  const [flows, setFlows] = useState<TraceFlowOverview[]>([]);
  const [detail, setDetail] = useState<FlowDetailResponse | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    api
      .listFlows()
      .then((list) => {
        setFlows(list);
        if (!selectedTraceId && list.length > 0) {
          onSelectTraceId(list[0].trace_id);
        }
      })
      .catch(() => {});
  }, [refreshTick]);

  useEffect(() => {
    if (!selectedTraceId) {
      setDetail(null);
      return;
    }
    setLoading(true);
    api
      .getFlow(selectedTraceId)
      .then(setDetail)
      .catch(() => setDetail(null))
      .finally(() => setLoading(false));
  }, [selectedTraceId, refreshTick]);

  const timelineBounds = (() => {
    if (!detail || detail.frames.length === 0) return { startMs: 0, spanMs: 1 };
    const starts = detail.frames.map((r) => new Date(r.frame.timestamp).getTime());
    const ends = detail.frames.map(
      (r) => new Date(r.frame.timestamp).getTime() + Math.max(r.frame.latency_ms, 50),
    );
    const minS = Math.min(...starts);
    const maxE = Math.max(...ends);
    return { startMs: minS, spanMs: Math.max(maxE - minS, 100) };
  })();

  return (
    <div className="flow-layout">
      <aside className="flow-sidebar">
        <div className="pane-header">
          <span className="pane-title">Reasoning Flows ({flows.length})</span>
        </div>
        <div className="flow-list">
          {flows.length === 0 ? (
            <div className="empty-state">No trace flows captured yet.</div>
          ) : (
            flows.map((fl) => (
              <button
                key={fl.trace_id}
                className={`flow-list-item ${selectedTraceId === fl.trace_id ? "selected" : ""}`}
                onClick={() => onSelectTraceId(fl.trace_id)}
              >
                <div style={{ display: "flex", justifyContent: "space-between", gap: 6 }}>
                  <span className="mono" style={{ fontWeight: 600, color: "var(--accent)" }}>
                    {fl.trace_id}
                  </span>
                  {fl.has_error && <span className="badge badge-err">ERR</span>}
                </div>
                <div className="mono" style={{ fontSize: 11, color: "var(--ink-secondary)" }}>
                  {fl.frame_count} hops · {fl.reasoning_tokens.toLocaleString()} think tok ·{" "}
                  {(fl.total_latency_ms / 1000).toFixed(2)}s
                </div>
                <div style={{ display: "flex", flexWrap: "wrap", gap: 4 }}>
                  {fl.providers.map((p) => (
                    <span key={p} className={`badge badge-${p}`}>
                      {p}
                    </span>
                  ))}
                </div>
              </button>
            ))
          )}
        </div>
      </aside>

      <main className="flow-main">
        {loading ? (
          <div className="empty-state">Reconstructing reasoning stream...</div>
        ) : !detail ? (
          <div className="empty-state">
            Select a flow on the left (or click "Follow Flow" on any frame) to inspect the
            complete multi-LLM reasoning timeline.
          </div>
        ) : (
          <>
            <div className="section-card">
              <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 10 }}>
                <div>
                  <h2 style={{ marginBottom: 4 }}>
                    Follow Reasoning Stream · <span className="mono">{detail.trace_id}</span>
                  </h2>
                  <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                    {detail.providers.map((p) => (
                      <span key={p} className={`badge badge-${p}`}>
                        {p}
                      </span>
                    ))}
                    {detail.skills_used.map((s) => (
                      <span key={s} className="badge badge-ok">
                        skill:{s}
                      </span>
                    ))}
                    {detail.tools_used.map((t) => (
                      <span key={t} className="badge badge-warn">
                        tool:{t}
                      </span>
                    ))}
                  </div>
                </div>

                <div className="mono" style={{ textAlign: "right", fontSize: 12 }}>
                  <div>
                    <strong>{detail.frames.length}</strong> hops ·{" "}
                    <strong>{detail.total_tokens.toLocaleString()}</strong> total tok (
                    <span className="token-reason">
                      {detail.reasoning_tokens.toLocaleString()} reasoning
                    </span>
                    )
                  </div>
                  <div style={{ color: "var(--ink-muted)" }}>
                    Cumulative latency {(detail.total_latency_ms / 1000).toFixed(2)}s · Est. cost $
                    {detail.total_cost_usd.toFixed(4)}
                  </div>
                </div>
              </div>
            </div>

            {/* Execution Waterfall */}
            <div className="section-card">
              <h3>Multi-LLM Execution Waterfall</h3>
              {detail.frames.map((rec) => {
                const f = rec.frame;
                const startOffset =
                  ((new Date(f.timestamp).getTime() - timelineBounds.startMs) /
                    timelineBounds.spanMs) *
                  100;
                const widthPct = Math.max(
                  (Math.max(f.latency_ms, 80) / timelineBounds.spanMs) * 100,
                  4,
                );
                return (
                  <div key={rec.seq} className="waterfall-row">
                    <div
                      style={{
                        paddingLeft: f.agent.depth * 12,
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                    >
                      <span className="mono" style={{ color: "var(--ink-muted)", marginRight: 6 }}>
                        #{rec.seq}
                      </span>
                      <strong>{f.agent.agent_name || f.source_host}</strong>
                    </div>
                    <div className="waterfall-track">
                      <div
                        className={`waterfall-bar ${f.status === "error" || f.status === "rate_limited" ? "err" : ""}`}
                        style={{
                          left: `${Math.min(startOffset, 94)}%`,
                          width: `${Math.min(widthPct, 100 - Math.min(startOffset, 94))}%`,
                        }}
                        title={`${f.provider}/${f.model} · ${f.latency_ms}ms · ${f.tokens.reasoning} reasoning tokens`}
                      >
                        {f.provider}/{f.model}
                      </div>
                    </div>
                    <div className="mono" style={{ textAlign: "right", fontSize: 11.5 }}>
                      {f.latency_ms} ms
                    </div>
                  </div>
                );
              })}
            </div>

            {/* Chronological Reasoning Narrative */}
            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              {detail.frames.map((rec) => {
                const f = rec.frame;
                return (
                  <article key={rec.seq} className="hop-card">
                    <div className="hop-header">
                      <span className="mono" style={{ fontWeight: 700 }}>
                        Frame #{rec.seq}
                      </span>
                      <span className={`badge badge-${f.provider}`}>{f.provider}</span>
                      <span className="mono" style={{ fontWeight: 600 }}>
                        {f.model}
                      </span>
                      <span className="mono" style={{ color: "var(--ink-muted)", fontSize: 11.5 }}>
                        {f.agent.agent_name} ({f.agent.role || "agent"})
                        {f.agent.handoff_to ? ` → handoff to ${f.agent.handoff_to}` : ""}
                      </span>
                      <span className="mono" style={{ marginLeft: "auto", fontSize: 11.5 }}>
                        {f.tokens.reasoning.toLocaleString()} think tok · {f.latency_ms} ms
                      </span>
                      <button
                        className="btn btn-xs"
                        onClick={() => onInspectFrame(rec.seq)}
                      >
                        Open in Inspector
                      </button>
                    </div>

                    {f.error_message && (
                      <div
                        className="tool-card"
                        style={{ borderLeft: "3px solid var(--err)", background: "var(--err-soft)" }}
                      >
                        <strong style={{ color: "var(--err)" }}>Error ({f.http_status}): </strong>
                        {f.error_message}
                      </div>
                    )}

                    {f.reasoning_blocks.map((rb) => (
                      <div key={rb.index} className="reasoning-card">
                        <div className="reasoning-card-head">
                          <span>{rb.title}</span>
                          <span className="mono" style={{ fontSize: 11, color: "var(--ink-muted)" }}>
                            {rb.step_count} steps · ~{rb.token_estimate} tok
                          </span>
                        </div>
                        <p className="reasoning-text">{rb.content}</p>
                      </div>
                    ))}

                    {(f.skills.length > 0 || f.tool_calls.length > 0) && (
                      <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                        {f.skills.map((s, i) => (
                          <span key={i} className="badge badge-ok">
                            Skill: {s.name} ({s.summary || s.status})
                          </span>
                        ))}
                        {f.tool_calls.map((t, i) => (
                          <span
                            key={i}
                            className={`badge ${t.is_error ? "badge-err" : "badge-warn"}`}
                          >
                            Tool: {t.name}
                            {t.duration_ms ? ` (${t.duration_ms}ms)` : ""}
                          </span>
                        ))}
                      </div>
                    )}

                    {f.response_text && (
                      <div
                        style={{
                          padding: "8px 10px",
                          background: "var(--bg-subtle)",
                          borderRadius: 4,
                          borderLeft: "3px solid var(--ok)",
                        }}
                      >
                        <strong>Output: </strong>
                        {f.response_text}
                      </div>
                    )}
                  </article>
                );
              })}
            </div>
          </>
        )}
      </main>
    </div>
  );
}
