// Copyright 2026 TraceShark Contributors
// SPDX-License-Identifier: Apache-2.0

import { useState } from "react";
import type { SealedRecord } from "../types";

interface DissectorTreeProps {
  record: SealedRecord | null;
  onApplyFilter: (expr: string) => void;
  onFollowFlow: (traceId: string) => void;
}

interface TreeSectionProps {
  title: string;
  summary: string;
  defaultOpen?: boolean;
  children: React.ReactNode;
}

function TreeSection({
  title,
  summary,
  defaultOpen = false,
  children,
}: TreeSectionProps) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <div className="tree-node">
      <button
        type="button"
        className="tree-node-header"
        onClick={() => setOpen((v) => !v)}
        aria-expanded={open}
      >
        <span className="tree-chevron">{open ? "▼" : "▶"}</span>
        <span>{title}</span>
        <span className="tree-summary">{summary}</span>
      </button>
      {open && <div className="tree-node-body">{children}</div>}
    </div>
  );
}

function KvItem({
  label,
  value,
  filterExpr,
  onFilter,
}: {
  label: string;
  value: string;
  filterExpr?: string;
  onFilter?: (expr: string) => void;
}) {
  return (
    <div className="kv-row">
      <span className="kv-key">{label}:</span>
      <span className="kv-val" title={value}>
        {value}
      </span>
      {filterExpr && onFilter && (
        <button
          type="button"
          className="kv-filter-btn"
          onClick={() => onFilter(filterExpr)}
          title={`Apply as display filter: ${filterExpr}`}
        >
          Filter
        </button>
      )}
    </div>
  );
}

export function DissectorTree({
  record,
  onApplyFilter,
  onFollowFlow,
}: DissectorTreeProps) {
  if (!record) {
    return (
      <div className="pane">
        <div className="pane-header">
          <span className="pane-title">Pane 2 · Protocol &amp; Reasoning Dissector</span>
        </div>
        <div className="empty-state">
          Select a captured frame above to dissect its LLM protocol layers, chain-of-thought
          reasoning blocks, tool calls, skills, and cryptographic seal.
        </div>
      </div>
    );
  }

  const f = record.frame;
  const totalTok = Math.max(f.tokens.total, 1);
  const inPct = Math.round((f.tokens.input / totalTok) * 100);
  const reasonPct = Math.round((f.tokens.reasoning / totalTok) * 100);
  const outPct = Math.max(0, 100 - inPct - reasonPct);

  return (
    <div className="pane">
      <div className="pane-header">
        <span className="pane-title">
          Pane 2 · Dissector Tree — Frame #{record.seq} ({f.protocol})
        </span>
        <div style={{ display: "flex", gap: 6 }}>
          <button
            className="btn btn-xs"
            onClick={() => onApplyFilter(`llm.model == "${f.model}"`)}
          >
            Filter Model
          </button>
          <button
            className="btn btn-xs btn-primary"
            onClick={() => onFollowFlow(f.trace_id)}
          >
            Follow Reasoning Stream ({f.trace_id})
          </button>
        </div>
      </div>

      <div className="pane-body">
        <div className="dissector-tree">
          {/* 1. Reasoning Trace / Chain-of-Thought (Expanded by default!) */}
          <TreeSection
            title="Reasoning Trace / Chain-of-Thought"
            summary={`${f.reasoning_blocks.length} block(s) · ${f.tokens.reasoning.toLocaleString()} reasoning tokens`}
            defaultOpen={true}
          >
            {f.reasoning_blocks.length === 0 ? (
              <span style={{ color: "var(--ink-muted)" }}>
                No explicit chain-of-thought blocks emitted in this frame.
              </span>
            ) : (
              f.reasoning_blocks.map((b) => (
                <div key={b.index} className="reasoning-card">
                  <div className="reasoning-card-head">
                    <span>
                      {b.title} {b.redacted && <span className="badge badge-warn">REDACTED</span>}
                    </span>
                    <span className="mono" style={{ fontSize: 11, color: "var(--ink-muted)" }}>
                      {b.step_count} step(s) · ~{b.token_estimate.toLocaleString()} tok
                      {b.signature ? ` · sig:${b.signature.slice(0, 14)}` : ""}
                    </span>
                  </div>
                  <p className="reasoning-text">{b.content}</p>
                </div>
              ))
            )}
          </TreeSection>

          {/* 2. Tool Calls & Results */}
          <TreeSection
            title="Tool Calls & Execution Results"
            summary={`${f.tool_calls.length} call(s)`}
            defaultOpen={f.tool_calls.length > 0}
          >
            {f.tool_calls.length === 0 ? (
              <span style={{ color: "var(--ink-muted)" }}>No tool calls in this frame.</span>
            ) : (
              f.tool_calls.map((tc, i) => (
                <div key={`${tc.call_id}-${i}`} className="tool-card">
                  <div className="tool-card-head">
                    <span className={`badge ${tc.is_error ? "badge-err" : "badge-warn"}`}>
                      {tc.name}
                    </span>
                    <span className="mono" style={{ fontSize: 11, color: "var(--ink-muted)" }}>
                      id={tc.call_id || "n/a"}
                      {tc.duration_ms != null ? ` · ${tc.duration_ms} ms` : ""}
                    </span>
                    <button
                      className="btn btn-xs"
                      style={{ marginLeft: "auto" }}
                      onClick={() => onApplyFilter(`tool.name == "${tc.name}"`)}
                    >
                      Filter Tool
                    </button>
                  </div>
                  <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8 }}>
                    <div>
                      <div className="kv-key" style={{ marginBottom: 3 }}>
                        Arguments
                      </div>
                      <pre className="code-block">
                        {JSON.stringify(tc.arguments, null, 2)}
                      </pre>
                    </div>
                    <div>
                      <div className="kv-key" style={{ marginBottom: 3 }}>
                        Result
                      </div>
                      <pre className="code-block">
                        {tc.result !== undefined && tc.result !== null
                          ? JSON.stringify(tc.result, null, 2)
                          : "(pending / captured in downstream span)"}
                      </pre>
                    </div>
                  </div>
                </div>
              ))
            )}
          </TreeSection>

          {/* 3. Skills & Agentic Orchestration */}
          <TreeSection
            title="Skills & Agentic Orchestration"
            summary={`agent=${f.agent.agent_name || "default"} · ${f.skills.length} skill(s)`}
            defaultOpen={f.skills.length > 0 || Boolean(f.agent.handoff_to)}
          >
            <div className="kv-grid">
              <KvItem
                label="agent.name"
                value={f.agent.agent_name || "(none)"}
                filterExpr={`agent.name == "${f.agent.agent_name}"`}
                onFilter={onApplyFilter}
              />
              <KvItem
                label="agent.role"
                value={f.agent.role || "(none)"}
                filterExpr={f.agent.role ? `agent.role == "${f.agent.role}"` : undefined}
                onFilter={onApplyFilter}
              />
              <KvItem label="agent.depth" value={String(f.agent.depth)} />
              <KvItem
                label="agent.handoff_from"
                value={f.agent.handoff_from || "—"}
              />
              <KvItem
                label="agent.handoff_to"
                value={f.agent.handoff_to || "—"}
                filterExpr={
                  f.agent.handoff_to
                    ? `agent.handoff_to == "${f.agent.handoff_to}"`
                    : undefined
                }
                onFilter={onApplyFilter}
              />
            </div>
            {f.skills.map((sk, idx) => (
              <div key={`${sk.name}-${idx}`} className="tool-card">
                <div className="tool-card-head">
                  <span className="badge badge-ok">skill:{sk.name}</span>
                  <span className="mono" style={{ fontSize: 11, color: "var(--ink-muted)" }}>
                    source={sk.source} · trigger={sk.trigger} · status={sk.status}
                  </span>
                  <button
                    className="btn btn-xs"
                    style={{ marginLeft: "auto" }}
                    onClick={() => onApplyFilter(`skill.name == "${sk.name}"`)}
                  >
                    Filter Skill
                  </button>
                </div>
                {sk.summary && <div>{sk.summary}</div>}
              </div>
            ))}
          </TreeSection>

          {/* 4. LLM Protocol & Token Accounting */}
          <TreeSection
            title="LLM Model, Token Accounting & Cost"
            summary={`${f.provider}/${f.model} · ${f.tokens.total.toLocaleString()} tok · $${f.cost_usd.toFixed(4)}`}
            defaultOpen={false}
          >
            <div className="kv-grid">
              <KvItem
                label="llm.provider"
                value={f.provider}
                filterExpr={`llm.provider == "${f.provider}"`}
                onFilter={onApplyFilter}
              />
              <KvItem
                label="llm.model"
                value={f.model}
                filterExpr={`llm.model == "${f.model}"`}
                onFilter={onApplyFilter}
              />
              <KvItem label="tokens.input" value={f.tokens.input.toLocaleString()} />
              <KvItem label="tokens.reasoning" value={f.tokens.reasoning.toLocaleString()} />
              <KvItem label="tokens.output" value={f.tokens.output.toLocaleString()} />
              <KvItem label="tokens.cached" value={f.tokens.cached.toLocaleString()} />
              <KvItem label="tokens.total" value={f.tokens.total.toLocaleString()} />
              <KvItem label="cost.usd" value={`$${f.cost_usd.toFixed(6)}`} />
            </div>
            <div className="ratio-bar" title={`Input ${inPct}% · Reasoning ${reasonPct}% · Output ${outPct}%`}>
              <div className="ratio-seg-in" style={{ width: `${inPct}%` }} />
              <div className="ratio-seg-reason" style={{ width: `${reasonPct}%` }} />
              <div className="ratio-seg-out" style={{ width: `${outPct}%` }} />
            </div>
            <div className="mono" style={{ fontSize: 11, color: "var(--ink-muted)" }}>
              Distribution: Input {inPct}% · Reasoning {reasonPct}% · Completion {outPct}%
            </div>
          </TreeSection>

          {/* 5. Frame & Network Envelope */}
          <TreeSection
            title="Frame, Network & Timing Envelope"
            summary={`${f.source_host} → ${f.dest_host}${f.endpoint} · ${f.latency_ms}ms`}
            defaultOpen={false}
          >
            <div className="kv-grid">
              <KvItem label="frame.number" value={String(record.seq)} />
              <KvItem
                label="trace.id"
                value={f.trace_id}
                filterExpr={`trace.id == "${f.trace_id}"`}
                onFilter={onApplyFilter}
              />
              <KvItem label="span.id" value={f.span_id} />
              <KvItem label="parent.id" value={f.parent_span_id || "(root)"} />
              <KvItem
                label="host.src"
                value={f.source_host}
                filterExpr={`host.src == "${f.source_host}"`}
                onFilter={onApplyFilter}
              />
              <KvItem
                label="host.dst"
                value={f.dest_host}
                filterExpr={`host.dst == "${f.dest_host}"`}
                onFilter={onApplyFilter}
              />
              <KvItem label="endpoint" value={f.endpoint} />
              <KvItem label="http.status" value={f.http_status ? String(f.http_status) : "—"} />
              <KvItem label="latency_ms" value={`${f.latency_ms} ms`} />
              <KvItem
                label="ttft_ms"
                value={f.time_to_first_token_ms ? `${f.time_to_first_token_ms} ms` : "—"}
              />
              <KvItem label="frame.source" value={f.ingestion_source} />
              <KvItem
                label="security.redactions"
                value={`${f.redaction_count} secret(s) scrubbed before sealing`}
              />
            </div>
          </TreeSection>

          {/* 6. Prompt Messages & Final Output */}
          <TreeSection
            title="Messages, Prompt & Final Output"
            summary={`${f.messages.length} input message(s)`}
            defaultOpen={Boolean(f.error_message)}
          >
            {f.error_message && (
              <div
                className="tool-card"
                style={{ borderLeft: "3px solid var(--err)", background: "var(--err-soft)" }}
              >
                <strong style={{ color: "var(--err)" }}>Error: </strong>
                <span className="mono">{f.error_message}</span>
              </div>
            )}
            {f.messages.map((m, idx) => (
              <div key={idx} className="tool-card">
                <div className="kv-key" style={{ marginBottom: 4 }}>
                  [{m.role.toUpperCase()}]
                </div>
                <div style={{ whiteSpace: "pre-wrap" }}>{m.content}</div>
              </div>
            ))}
            {f.response_text && (
              <div className="tool-card" style={{ borderLeft: "3px solid var(--ok)" }}>
                <div className="kv-key" style={{ marginBottom: 4 }}>
                  [ASSISTANT FINAL OUTPUT]
                </div>
                <div style={{ whiteSpace: "pre-wrap" }}>{f.response_text}</div>
              </div>
            )}
          </TreeSection>

          {/* 7. Cryptographic Immutability & Integrity Proof */}
          <TreeSection
            title="Cryptographic Integrity & Immutable Ledger Seal"
            summary={`SHA-256 + Ed25519 · key=${record.signer_key_id}`}
            defaultOpen={false}
          >
            <div className="kv-grid">
              <KvItem label="sealed_at" value={record.sealed_at} />
              <KvItem label="signer_key_id" value={record.signer_key_id} />
              <KvItem label="record_hash" value={record.record_hash} />
              <KvItem label="prev_hash" value={record.prev_hash} />
              <KvItem label="payload_hash" value={record.payload_hash} />
              <KvItem label="ed25519_sig" value={record.signature} />
            </div>
          </TreeSection>
        </div>
      </div>
    </div>
  );
}
