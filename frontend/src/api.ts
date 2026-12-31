// Copyright 2026 Ken@Durazzo.us
// SPDX-License-Identifier: Apache-2.0

import type {
  CompactionReport,
  FieldDescriptor,
  FilterValidation,
  FlowDetailResponse,
  LedgerVerificationReport,
  PullExecutionReport,
  PullersListResponse,
  RemoteStatus,
  RemoteSyncResult,
  RetentionStatus,
  SanitizedPullSource,
  SanitizedSettings,
  SealedRecord,
  ServerInfo,
  SettingsUpdateRequest,
  StatsResponse,
  TraceFlowOverview,
  TraceListResponse,
  UpsertPullSourceRequest,
} from "./types";

const TOKEN_STORAGE_KEY = "traceshark_api_token";

export class AuthRequiredError extends Error {
  constructor() {
    super("Authentication required");
    this.name = "AuthRequiredError";
  }
}

export function getStoredToken(): string {
  try {
    return sessionStorage.getItem(TOKEN_STORAGE_KEY) ?? "";
  } catch {
    return "";
  }
}

export function setStoredToken(token: string): void {
  try {
    if (token.trim()) {
      sessionStorage.setItem(TOKEN_STORAGE_KEY, token.trim());
    } else {
      sessionStorage.removeItem(TOKEN_STORAGE_KEY);
    }
  } catch {
    // ignore restricted storage contexts
  }
}

let unauthorizedListener: (() => void) | null = null;
export function onUnauthorized(cb: () => void) {
  unauthorizedListener = cb;
}

function authHeaders(extra?: HeadersInit): Headers {
  const headers = new Headers(extra);
  const tok = getStoredToken();
  if (tok) {
    headers.set("Authorization", `Bearer ${tok}`);
  }
  return headers;
}

async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    ...init,
    headers: authHeaders(init?.headers),
  });
  if (res.status === 401) {
    unauthorizedListener?.();
    throw new AuthRequiredError();
  }
  if (!res.ok) {
    const body = await res.json().catch(() => ({ error: res.statusText }));
    throw new Error(body.message || body.error || `HTTP ${res.status}`);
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

  getRemoteStatus: () => fetchJson<RemoteStatus>("/api/v1/remote/status"),

  remotePush: () =>
    fetchJson<RemoteSyncResult>("/api/v1/remote/push", { method: "POST" }),

  remotePull: (source?: "s3" | "collector") =>
    fetchJson<RemoteSyncResult>("/api/v1/remote/pull", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ source: source ?? null }),
    }),

  getRetentionStatus: () =>
    fetchJson<{ status: RetentionStatus; last_compaction?: CompactionReport | null }>(
      "/api/v1/retention/status",
    ),

  triggerCompaction: () =>
    fetchJson<CompactionReport>("/api/v1/retention/compact", { method: "POST" }),

  getSettings: () => fetchJson<SanitizedSettings>("/api/v1/settings"),

  updateSettings: (payload: SettingsUpdateRequest) =>
    fetchJson<SanitizedSettings>("/api/v1/settings", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  listPullers: () => fetchJson<PullersListResponse>("/api/v1/pullers"),

  upsertPuller: (payload: UpsertPullSourceRequest) =>
    fetchJson<SanitizedPullSource>("/api/v1/pullers", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  deletePuller: (id: string) =>
    fetchJson<{ deleted: string }>(`/api/v1/pullers/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),

  pollPuller: (id: string) =>
    fetchJson<PullExecutionReport>(`/api/v1/pullers/${encodeURIComponent(id)}/poll`, {
      method: "POST",
    }),

  pollAllPullers: () =>
    fetchJson<{ reports: PullExecutionReport[] }>("/api/v1/pullers/poll-all", {
      method: "POST",
    }),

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

  downloadExport: async (filter: string, format: "ndjson" | "json" | "csv") => {
    const params = new URLSearchParams({ format });
    if (filter.trim()) params.set("filter", filter.trim());
    const res = await fetch(`/api/v1/export?${params.toString()}`, {
      headers: authHeaders(),
    });
    if (res.status === 401) {
      unauthorizedListener?.();
      throw new AuthRequiredError();
    }
    if (!res.ok) {
      throw new Error(`Export failed (HTTP ${res.status})`);
    }
    const blob = await res.blob();
    const ext = format === "ndjson" ? "tslog" : format;
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `traceshark-export.${ext}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },
};
