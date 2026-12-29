// Copyright 2026 TraceShark Contributors
// SPDX-License-Identifier: Apache-2.0

import type {
  FieldDescriptor,
  FilterValidation,
  FlowDetailResponse,
  LedgerVerificationReport,
  SealedRecord,
  ServerInfo,
  StatsResponse,
  TraceFlowOverview,
  TraceListResponse,
} from "./types";

async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init);
  if (!res.ok) {
    const body = await res.json().catch(() => ({ error: res.statusText }));
    throw new Error(body.error || `HTTP ${res.status}`);
  }
  return res.json() as Promise<T>;
}

export const api = {
  getInfo: () => fetchJson<ServerInfo>("/api/v1/info"),

  listTraces: (filter: string, limit = 500) => {
    const params = new URLSearchParams({ limit: String(limit) });
    if (filter.trim()) params.set("filter", filter.trim());
    return fetchJson<TraceListResponse>(`/api/v1/traces?${params.toString()}`);
  },

  getTrace: (seq: number) => fetchJson<SealedRecord>(`/api/v1/traces/${seq}`),

  listFlows: () => fetchJson<TraceFlowOverview[]>("/api/v1/flows"),

  getFlow: (traceId: string) =>
    fetchJson<FlowDetailResponse>(`/api/v1/flows/${encodeURIComponent(traceId)}`),

  validateFilter: (filter: string) =>
    fetchJson<FilterValidation>("/api/v1/filter/validate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ filter }),
    }),

  getFields: () => fetchJson<FieldDescriptor[]>("/api/v1/fields"),

  getStats: (filter: string) => {
    const params = new URLSearchParams();
    if (filter.trim()) params.set("filter", filter.trim());
    const qs = params.toString();
    return fetchJson<StatsResponse>(`/api/v1/stats${qs ? `?${qs}` : ""}`);
  },

  verifyLedger: () => fetchJson<LedgerVerificationReport>("/api/v1/ledger/verify"),

  seedDemo: () =>
    fetchJson<{ seeded: number; seqs: number[]; head_hash: string }>("/api/v1/demo/seed", {
      method: "POST",
    }),

  ingestRaw: (payload: string, opts?: { provider?: string; trace_id?: string; agent?: string }) => {
    const params = new URLSearchParams();
    if (opts?.provider) params.set("provider", opts.provider);
    if (opts?.trace_id) params.set("trace_id", opts.trace_id);
    if (opts?.agent) params.set("agent", opts.agent);
    const qs = params.toString();
    return fetchJson<{ ingested: number; seqs: number[]; head_hash: string }>(
      `/api/v1/ingest${qs ? `?${qs}` : ""}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: payload,
      },
    );
  },
};
