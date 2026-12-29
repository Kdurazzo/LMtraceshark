// Copyright 2026 TraceShark Contributors
// SPDX-License-Identifier: Apache-2.0

import { useCallback, useEffect, useState } from "react";
import { api } from "./api";
import { CaptureAuditView } from "./components/CaptureAuditView";
import { DissectorTree } from "./components/DissectorTree";
import { FilterBar } from "./components/FilterBar";
import { FlowView } from "./components/FlowView";
import { PayloadInspector } from "./components/PayloadInspector";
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

  const loadMetadata = useCallback(() => {
    api.getInfo().then(setInfo).catch(() => {});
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
      // Invalid filter syntax handled cleanly by FilterBar
    } finally {
      setLoadingList(false);
    }
  }, []);

  useEffect(() => {
    loadMetadata();
    runAudit();
  }, [loadMetadata, runAudit]);

  useEffect(() => {
    loadTraces(appliedFilter);
  }, [appliedFilter, loadTraces, refreshTick]);

  // Fetch full SealedRecord when selected frame changes
  useEffect(() => {
    if (selectedSeq === null) {
      setSelectedRecord(null);
      return;
    }
    api
      .getTrace(selectedSeq)
      .then(setSelectedRecord)
      .catch(() => setSelectedRecord(null));
  }, [selectedSeq]);

  // Live WebSocket stream subscription
  useEffect(() => {
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const params = new URLSearchParams();
    if (appliedFilter.trim()) params.set("filter", appliedFilter.trim());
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
  }, [appliedFilter]);

  // Keyboard navigation (ArrowUp / ArrowDown to step frames just like Wireshark)
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (activeTab !== "inspector" || items.length === 0) return;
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
  }, [activeTab, items, selectedSeq]);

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
      </div>

      <footer className="statusbar">
        <span>
          Ledger Head: #{info?.head_seq ?? 0} · SHA-256{" "}
          {info?.head_hash ? info.head_hash.slice(0, 16) : "0000000000000000"}… · Ed25519 Key{" "}
          {info?.signer_key_id ?? "—"}
        </span>
        <span>
          Apache-2.0 · Immutable Append-Only Store · Pre-Seal Secret Redaction{" "}
          {info?.redact_secrets ? "ON" : "OFF"}
        </span>
      </footer>
    </div>
  );
}
