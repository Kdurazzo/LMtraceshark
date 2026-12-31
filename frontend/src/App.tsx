// Copyright 2026 Ken@Durazzo.us
// SPDX-License-Identifier: Apache-2.0

import { useCallback, useEffect, useState } from "react";
import { api, getStoredToken, onUnauthorized, setStoredToken } from "./api";
import { CaptureAuditView } from "./components/CaptureAuditView";
import { DissectorTree } from "./components/DissectorTree";
import { FilterBar } from "./components/FilterBar";
import { FlowView } from "./components/FlowView";
import { PayloadInspector } from "./components/PayloadInspector";
import { SettingsView } from "./components/SettingsView";
import { StatisticsView } from "./components/StatisticsView";
import { type ActiveTab, Toolbar } from "./components/Toolbar";
import { TraceList } from "./components/TraceList";
import type {
  FieldDescriptor,
  LedgerVerificationReport,
  SealedRecord,
  ServerInfo,
  TraceSummary,
} from "./types";

export default function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>("inspector");
  const [theme, setTheme] = useState<"light" | "dark">("light");

  const [authRequired, setAuthRequired] = useState(false);
  const [tokenInput, setTokenInput] = useState("");
  const [authError, setAuthError] = useState<string | null>(null);
  const [authVersion, setAuthVersion] = useState(0);

  const [info, setInfo] = useState<ServerInfo | null>(null);
  const [fields, setFields] = useState<FieldDescriptor[]>([]);
  const [ledgerReport, setLedgerReport] = useState<LedgerVerificationReport | null>(null);
  const [verifying, setVerifying] = useState(false);

  const [filterInput, setFilterInput] = useState("");
  const [appliedFilter, setAppliedFilter] = useState("");

  const [items, setItems] = useState<TraceSummary[]>([]);
  const [scannedCount, setScannedCount] = useState(0);
  const [matchedCount, setMatchedCount] = useState(0);
  const [evalUs, setEvalUs] = useState(0);
  const [loadingList, setLoadingList] = useState(false);

  const [selectedSeq, setSelectedSeq] = useState<number | null>(null);
  const [selectedRecord, setSelectedRecord] = useState<SealedRecord | null>(null);
  const [selectedTraceId, setSelectedTraceId] = useState<string | null>(null);

  const [wsConnected, setWsConnected] = useState(false);
  const [seeding, setSeeding] = useState(false);
  const [refreshTick, setRefreshTick] = useState(0);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
  }, [theme]);

  useEffect(() => {
    onUnauthorized(() => {
      setAuthRequired(true);
    });
  }, []);

  const loadMetadata = useCallback(() => {
    api
      .getInfo()
      .then((data) => {
        setInfo(data);
        setAuthRequired(false);
        setAuthError(null);
      })
      .catch(() => {});
    api.getFields().then(setFields).catch(() => {});
  }, []);

  const runAudit = useCallback(() => {
    setVerifying(true);
    api
      .verifyLedger()
      .then(setLedgerReport)
      .catch(() => {})
      .finally(() => setVerifying(false));
  }, []);

  const loadTraces = useCallback(async (filterExpr: string) => {
    setLoadingList(true);
    try {
      const res = await api.listTraces(filterExpr, 1000);
      setItems(res.items);
      setScannedCount(res.total_scanned);
      setMatchedCount(res.total_matched);
      setEvalUs(res.eval_us);
      setSelectedSeq((prev) => {
        if (prev && res.items.some((i) => i.seq === prev)) return prev;
        return res.items.length > 0 ? res.items[0].seq : null;
      });
    } catch {
      // Invalid filter syntax or 401 handled cleanly
    } finally {
      setLoadingList(false);
    }
  }, []);

  useEffect(() => {
    loadMetadata();
    runAudit();
  }, [loadMetadata, runAudit, authVersion]);

  useEffect(() => {
    if (authRequired) return;
    loadTraces(appliedFilter);
  }, [appliedFilter, loadTraces, refreshTick, authRequired, authVersion]);

  useEffect(() => {
    if (selectedSeq === null || authRequired) {
      setSelectedRecord(null);
      return;
    }
    api
      .getTrace(selectedSeq)
      .then(setSelectedRecord)
      .catch(() => setSelectedRecord(null));
  }, [selectedSeq, authRequired]);

  useEffect(() => {
    if (authRequired) return;
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const params = new URLSearchParams();
    if (appliedFilter.trim()) params.set("filter", appliedFilter.trim());
    const tok = getStoredToken();
    if (tok) params.set("token", tok);
    const qs = params.toString();
    const url = `${proto}//${window.location.host}/api/v1/ws${qs ? `?${qs}` : ""}`;

    let ws: WebSocket | null = null;
    try {
      ws = new WebSocket(url);
      ws.onopen = () => setWsConnected(true);
      ws.onclose = () => setWsConnected(false);
      ws.onerror = () => setWsConnected(false);
      ws.onmessage = (ev) => {
        try {
          const summary = JSON.parse(ev.data) as TraceSummary;
          setItems((prev) => {
            if (prev.some((x) => x.seq === summary.seq)) return prev;
            return [...prev, summary];
          });
          setMatchedCount((c) => c + 1);
          setScannedCount((c) => c + 1);
          setRefreshTick((t) => t + 1);
        } catch {
          // ignore malformed frames
        }
      };
    } catch {
      setWsConnected(false);
    }

    return () => {
      ws?.close();
    };
  }, [appliedFilter, authRequired, authVersion]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (activeTab !== "inspector" || items.length === 0 || authRequired) return;
      const tag = (e.target as HTMLElement)?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA") return;

      if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        e.preventDefault();
        const idx = items.findIndex((i) => i.seq === selectedSeq);
        const nextIdx =
          e.key === "ArrowDown"
            ? Math.min(idx + 1, items.length - 1)
            : Math.max(idx - 1, 0);
        setSelectedSeq(items[nextIdx].seq);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [activeTab, items, selectedSeq, authRequired]);

  const handleApplyFilter = (expr: string) => {
    setFilterInput(expr);
    setAppliedFilter(expr);
    if (activeTab === "audit") {
      setActiveTab("inspector");
    }
  };

  const handleFollowFlow = (traceId: string) => {
    setSelectedTraceId(traceId);
    setActiveTab("flow");
  };

  const handleInspectFrame = (seq: number) => {
    setSelectedSeq(seq);
    setActiveTab("inspector");
  };

  const handleSeedDemo = async () => {
    setSeeding(true);
    try {
      await api.seedDemo();
      setRefreshTick((t) => t + 1);
      loadMetadata();
      runAudit();
    } finally {
      setSeeding(false);
    }
  };

  const handleAuthSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setStoredToken(tokenInput);
    try {
      const serverInfo = await api.getInfo();
      setInfo(serverInfo);
      setAuthRequired(false);
      setAuthError(null);
      setTokenInput("");
      setAuthVersion((v) => v + 1);
    } catch {
      setStoredToken("");
      setAuthError("Invalid API token. Check TRACESHARK_API_TOKEN and try again.");
    }
  };

  const handleSignOut = () => {
    setStoredToken("");
    setAuthRequired(true);
    setItems([]);
    setSelectedRecord(null);
  };

  if (authRequired) {
    return (
      <div
        className="app-shell"
        style={{ alignItems: "center", justifyContent: "center", padding: 20 }}
      >
        <form
          onSubmit={handleAuthSubmit}
          className="section-card"
          style={{ width: "100%", maxWidth: 420 }}
        >
          <h1 className="brand-title" style={{ marginBottom: 8 }}>
            TraceShark Sign-In (OIDC / RBAC)
          </h1>
          <p style={{ margin: "0 0 14px 0", color: "var(--ink-secondary)" }}>
            Enter your <strong>OIDC JWT</strong> (RS256/ES256/EdDSA from your identity provider)
            or a role-scoped Bearer token (Admin, Analyst, Collector, or Auditor). Credentials are
            held only in browser <span className="mono">sessionStorage</span> for this tab.
          </p>
          <input
            id="auth-token-input"
            type="password"
            className="filter-input"
            style={{
              border: "1px solid var(--border-strong)",
              borderRadius: 4,
              background: "var(--bg-inset)",
              marginBottom: 10,
            }}
            placeholder="Paste OIDC JWT or role-scoped Bearer token..."
            value={tokenInput}
            onChange={(e) => setTokenInput(e.target.value)}
            autoFocus
          />
          {authError && (
            <div className="filter-error-banner" style={{ marginBottom: 10 }}>
              {authError}
            </div>
          )}
          <button
            id="btn-auth-submit"
            type="submit"
            className="btn btn-primary"
            style={{ width: "100%", justifyContent: "center" }}
          >
            Unlock TraceShark
          </button>
        </form>
      </div>
    );
  }

  return (
    <div className="app-shell">
      <Toolbar
        activeTab={activeTab}
        onTabChange={setActiveTab}
        info={info}
        wsConnected={wsConnected}
        ledgerReport={ledgerReport}
        theme={theme}
        onToggleTheme={() => setTheme((t) => (t === "light" ? "dark" : "light"))}
        onSeedDemo={handleSeedDemo}
        seeding={seeding}
        onRunAudit={runAudit}
        hasAuthToken={Boolean(getStoredToken())}
        onSignOut={handleSignOut}
      />

      {(activeTab === "inspector" || activeTab === "stats") && (
        <FilterBar
          value={filterInput}
          appliedFilter={appliedFilter}
          onChange={setFilterInput}
          onApply={handleApplyFilter}
          fields={fields}
          matchedCount={matchedCount}
          scannedCount={scannedCount}
          evalUs={evalUs}
        />
      )}

      <div className="workspace">
        {activeTab === "inspector" && (
          <div className="wireshark-panes">
            <TraceList
              items={items}
              selectedSeq={selectedSeq}
              onSelect={setSelectedSeq}
              onFollowFlow={handleFollowFlow}
              onQuickFilter={handleApplyFilter}
              loading={loadingList}
            />
            <DissectorTree
              record={selectedRecord}
              onApplyFilter={handleApplyFilter}
              onFollowFlow={handleFollowFlow}
            />
            <PayloadInspector record={selectedRecord} />
          </div>
        )}

        {activeTab === "flow" && (
          <FlowView
            selectedTraceId={selectedTraceId}
            onSelectTraceId={setSelectedTraceId}
            onInspectFrame={handleInspectFrame}
            refreshTick={refreshTick}
          />
        )}

        {activeTab === "stats" && (
          <StatisticsView
            appliedFilter={appliedFilter}
            onApplyFilter={(expr) => {
              handleApplyFilter(expr);
              setActiveTab("inspector");
            }}
            refreshTick={refreshTick}
          />
        )}

        {activeTab === "audit" && (
          <CaptureAuditView
            info={info}
            report={ledgerReport}
            verifying={verifying}
            onRunAudit={runAudit}
            onIngested={() => {
              setRefreshTick((t) => t + 1);
              loadMetadata();
              runAudit();
            }}
          />
        )}

        {activeTab === "settings" && (
          <SettingsView
            theme={theme}
            onThemeChange={setTheme}
            onSaved={() => {
              loadMetadata();
              setAuthVersion((v) => v + 1);
            }}
            onPulled={() => {
              setRefreshTick((t) => t + 1);
              loadMetadata();
              runAudit();
            }}
          />
        )}
      </div>

      <footer className="statusbar">
        <span>
          Ledger Head: #{info?.head_seq ?? 0} · SHA-256{" "}
          {info?.head_hash ? info.head_hash.slice(0, 16) : "0000000000000000"}… · Ed25519 Key{" "}
          {info?.signer_key_id ?? "—"}
        </span>
        <span>
          Apache-2.0 · RBAC:{info?.auth_enabled ? "ON" : "OFF"} ·{" "}
          {info?.read_only ? "Read-Only Mirror" : "Immutable Append-Only"} · Redaction Secrets:
          {info?.redact_secrets ? "ON" : "OFF"} PII:{info?.redact_pii ? "ON" : "OFF"}
        </span>
      </footer>
    </div>
  );
}
