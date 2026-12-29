// Copyright 2026 TraceShark Contributors
// SPDX-License-Identifier: Apache-2.0

import { useEffect, useState } from "react";
import { api } from "../api";
import type { StatsResponse } from "../types";

interface StatisticsViewProps {
  appliedFilter: string;
  onApplyFilter: (expr: string) => void;
  refreshTick: number;
}

export function StatisticsView({
  appliedFilter,
  onApplyFilter,
  refreshTick,
}: StatisticsViewProps) {
  const [stats, setStats] = useState<StatsResponse | null>(null);

  useEffect(() => {
    api
      .getStats(appliedFilter)
      .then(setStats)
      .catch(() => {});
  }, [appliedFilter, refreshTick]);

  if (!stats) {
    return <div className="empty-state">Computing Wireshark telemetry statistics...</div>;
  }

  const reasoningPct =
    stats.total_tokens > 0
      ? ((stats.reasoning_tokens / stats.total_tokens) * 100).toFixed(1)
      : "0.0";

  const maxBucketTokens = Math.max(
    ...stats.io_graph.map((p) => p.reasoning_tokens + p.other_tokens),
    1,
  );
  const maxLatency = Math.max(...stats.io_graph.map((p) => p.avg_latency_ms), 1);

  return (
    <main className="scroll-view">
      <div className="kpi-strip">
        <div className="kpi-box">
          <div className="kpi-label">Captured Frames</div>
          <div className="kpi-value">{stats.total_frames.toLocaleString()}</div>
        </div>
        <div className="kpi-box">
          <div className="kpi-label">Reasoning Flows</div>
          <div className="kpi-value">{stats.total_flows.toLocaleString()}</div>
        </div>
        <div className="kpi-box">
          <div className="kpi-label">Total Tokens</div>
          <div className="kpi-value">{stats.total_tokens.toLocaleString()}</div>
        </div>
        <div className="kpi-box">
          <div className="kpi-label">Reasoning Tokens</div>
          <div className="kpi-value" style={{ color: "var(--accent)" }}>
            {stats.reasoning_tokens.toLocaleString()}{" "}
            <span style={{ fontSize: 12, fontWeight: 500 }}>({reasoningPct}%)</span>
          </div>
        </div>
        <div className="kpi-box">
          <div className="kpi-label">Estimated Cost</div>
          <div className="kpi-value">${stats.total_cost_usd.toFixed(4)}</div>
        </div>
        <div className="kpi-box">
          <div className="kpi-label">Errors / 429s</div>
          <div
            className="kpi-value"
            style={{ color: stats.error_count > 0 ? "var(--err)" : "var(--ok)" }}
          >
            {stats.error_count}
          </div>
        </div>
        <div className="kpi-box">
          <div className="kpi-label">Secrets Redacted</div>
          <div className="kpi-value" style={{ color: "var(--ok)" }}>
            {stats.total_redactions}
          </div>
        </div>
      </div>

      {/* Wireshark I/O Graph */}
      <section className="section-card">
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 8 }}>
          <h2 style={{ margin: 0 }}>
            Token &amp; Latency I/O Graph{" "}
            {appliedFilter && (
              <span className="mono" style={{ fontSize: 11, color: "var(--accent)", fontWeight: 500 }}>
                (filtered)
              </span>
            )}
          </h2>
          <div className="mono" style={{ fontSize: 11, display: "flex", gap: 14, color: "var(--ink-secondary)" }}>
            <span>
              <span style={{ display: "inline-block", width: 10, height: 10, background: "var(--accent)", marginRight: 5 }} />
              Reasoning Tokens
            </span>
            <span>
              <span style={{ display: "inline-block", width: 10, height: 10, background: "var(--border-strong)", marginRight: 5 }} />
              Prompt + Output Tokens
            </span>
            <span>
              <span style={{ display: "inline-block", width: 12, height: 2, background: "var(--warn)", verticalAlign: "middle", marginRight: 5 }} />
              Avg Latency (ms)
            </span>
          </div>
        </div>

        {stats.io_graph.length === 0 ? (
          <div className="empty-state" style={{ padding: 20 }}>
            No frames to graph.
          </div>
        ) : (
          <svg
            viewBox="0 0 860 210"
            width="100%"
            height="210"
            role="img"
            aria-label="Token and latency I/O graph"
          >
            {/* Horizontal grid lines */}
            {[0, 0.25, 0.5, 0.75, 1].map((t) => {
              const y = 175 - t * 150;
              return (
                <g key={t}>
                  <line
                    x1="54"
                    y1={y}
                    x2="840"
                    y2={y}
                    stroke="var(--border-subtle)"
                    strokeDasharray="3 3"
                  />
                  <text
                    x="48"
                    y={y + 3}
                    textAnchor="end"
                    fill="var(--ink-muted)"
                    fontSize="10"
                    fontFamily="var(--font-mono)"
                  >
                    {Math.round(maxBucketTokens * t).toLocaleString()}
                  </text>
                </g>
              );
            })}

            {/* Stacked bars */}
            {stats.io_graph.map((pt, idx) => {
              const step = 770 / Math.max(stats.io_graph.length, 1);
              const barW = Math.max(Math.min(step * 0.58, 38), 10);
              const cx = 62 + idx * step + step / 2;
              const reasonH = (pt.reasoning_tokens / maxBucketTokens) * 150;
              const otherH = (pt.other_tokens / maxBucketTokens) * 150;
              return (
                <g key={pt.label}>
                  <rect
                    x={cx - barW / 2}
                    y={175 - reasonH - otherH}
                    width={barW}
                    height={Math.max(otherH, 0)}
                    fill="var(--border-strong)"
                    rx="2"
                  >
                    <title>
                      {pt.label}: {pt.other_tokens.toLocaleString()} prompt/output tokens
                    </title>
                  </rect>
                  <rect
                    x={cx - barW / 2}
                    y={175 - reasonH}
                    width={barW}
                    height={Math.max(reasonH, 0)}
                    fill="var(--accent)"
                    rx="2"
                  >
                    <title>
                      {pt.label}: {pt.reasoning_tokens.toLocaleString()} reasoning tokens ·{" "}
                      {pt.avg_latency_ms}ms avg latency
                    </title>
                  </rect>
                  <text
                    x={cx}
                    y="194"
                    textAnchor="middle"
                    fill="var(--ink-muted)"
                    fontSize="10"
                    fontFamily="var(--font-mono)"
                  >
                    {pt.label}
                  </text>
                </g>
              );
            })}

            {/* Latency polyline */}
            {stats.io_graph.length > 1 && (
              <polyline
                fill="none"
                stroke="var(--warn)"
                strokeWidth="2"
                points={stats.io_graph
                  .map((pt, idx) => {
                    const step = 770 / Math.max(stats.io_graph.length, 1);
                    const cx = 62 + idx * step + step / 2;
                    const cy = 175 - (pt.avg_latency_ms / maxLatency) * 145;
                    return `${cx},${cy}`;
                  })
                  .join(" ")}
              />
            )}
          </svg>
        )}
      </section>

      {/* Endpoints & Conversations Tables */}
      <div className="two-col-grid">
        <section className="section-card">
          <h3>Endpoints (Providers, Models &amp; Hosts)</h3>
          <div style={{ overflowX: "auto" }}>
            <table className="trace-table">
              <thead>
                <tr>
                  <th>Provider / Model</th>
                  <th>Dest Host</th>
                  <th>Calls</th>
                  <th>Think Tok</th>
                  <th>Avg Lat</th>
                  <th>Cost</th>
                </tr>
              </thead>
              <tbody>
                {stats.endpoints.map((ep) => (
                  <tr
                    key={`${ep.provider}-${ep.model}-${ep.dest_host}`}
                    onClick={() => onApplyFilter(`llm.model == "${ep.model}"`)}
                    title={`Click to filter by llm.model == "${ep.model}"`}
                  >
                    <td>
                      <span className={`badge badge-${ep.provider}`}>{ep.provider}</span>{" "}
                      <span className="mono">{ep.model}</span>
                    </td>
                    <td className="mono" style={{ color: "var(--ink-secondary)" }}>
                      {ep.dest_host}
                    </td>
                    <td className="mono">
                      {ep.frames}
                      {ep.errors > 0 && (
                        <span className="badge badge-err" style={{ marginLeft: 4 }}>
                          {ep.errors} err
                        </span>
                      )}
                    </td>
                    <td className="mono token-reason">
                      {ep.reasoning_tokens.toLocaleString()}
                    </td>
                    <td className="mono">{ep.avg_latency_ms} ms</td>
                    <td className="mono">${ep.total_cost_usd.toFixed(4)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="section-card">
          <h3>Conversations (Agent → Model / Tool / Skill)</h3>
          <div style={{ overflowX: "auto" }}>
            <table className="trace-table">
              <thead>
                <tr>
                  <th>Source Agent</th>
                  <th>Type</th>
                  <th>Target</th>
                  <th>Calls</th>
                  <th>Tokens</th>
                </tr>
              </thead>
              <tbody>
                {stats.conversations.map((c, idx) => (
                  <tr
                    key={`${c.source_agent}-${c.target}-${idx}`}
                    onClick={() => {
                      if (c.kind === "tool") {
                        onApplyFilter(`agent.name == "${c.source_agent}" && tool.name == "${c.target}"`);
                      } else if (c.kind === "skill") {
                        onApplyFilter(`agent.name == "${c.source_agent}" && skill.name == "${c.target}"`);
                      } else {
                        onApplyFilter(`agent.name == "${c.source_agent}"`);
                      }
                    }}
                    title="Click to apply as display filter"
                  >
                    <td className="mono">{c.source_agent}</td>
                    <td>
                      <span
                        className={`badge ${
                          c.kind === "skill"
                            ? "badge-ok"
                            : c.kind === "tool"
                              ? "badge-warn"
                              : "badge-info"
                        }`}
                      >
                        {c.kind}
                      </span>
                    </td>
                    <td className="mono">{c.target}</td>
                    <td className="mono">
                      {c.calls}
                      {c.errors > 0 && (
                        <span className="badge badge-err" style={{ marginLeft: 4 }}>
                          {c.errors} err
                        </span>
                      )}
                    </td>
                    <td className="mono">
                      {c.tokens > 0 ? c.tokens.toLocaleString() : "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </main>
  );
}
