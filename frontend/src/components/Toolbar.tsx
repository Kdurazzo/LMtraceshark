// Copyright 2026 Ken@Durazzo.us
// SPDX-License-Identifier: Apache-2.0

import type { LedgerVerificationReport, ServerInfo } from "../types";

export type ActiveTab = "inspector" | "flow" | "stats" | "audit" | "settings";

interface ToolbarProps {
  activeTab: ActiveTab;
  onTabChange: (tab: ActiveTab) => void;
  info: ServerInfo | null;
  wsConnected: boolean;
  ledgerReport: LedgerVerificationReport | null;
  theme: "light" | "dark";
  onToggleTheme: () => void;
  onSeedDemo: () => void;
  seeding: boolean;
  onRunAudit: () => void;
  hasAuthToken: boolean;
  onSignOut: () => void;
}

export function Toolbar({
  activeTab,
  onTabChange,
  info,
  wsConnected,
  ledgerReport,
  theme,
  onToggleTheme,
  onSeedDemo,
  seeding,
  onRunAudit,
  hasAuthToken,
  onSignOut,
}: ToolbarProps) {
  const ledgerOk = ledgerReport ? ledgerReport.valid : true;
  const canAccessSettings =
    !info?.auth_enabled || !info?.principal || info.principal.role === "admin";

  return (
    <header className="toolbar">
      <div className="brand-group">
        <svg
          width="24"
          height="24"
          viewBox="0 0 24 24"
          fill="none"
          aria-hidden="true"
        >
          <rect
            x="1.5"
            y="1.5"
            width="21"
            height="21"
            rx="5"
            fill="var(--accent-soft)"
            stroke="var(--accent)"
            strokeWidth="1.5"
          />
          <path
            d="M4.5 16.5C8.2 16.5 10.5 7.5 14 7C12.8 10.5 13.4 13.8 16.5 15L19.5 15"
            stroke="var(--accent)"
            strokeWidth="2"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
          <circle cx="17.5" cy="8.5" r="1.5" fill="var(--ok)" />
        </svg>
        <h1 className="brand-title">
          TraceShark
          <span className="version-tag">v{info?.version ?? "0.3.0"}</span>
          {info?.read_only && (
            <span className="badge badge-info" title="Read-only local analyzer mirror mode">
              Read-Only Mirror
            </span>
          )}
        </h1>
      </div>

      <nav className="nav-tabs" aria-label="Primary analyzer views">
        <button
          id="tab-inspector"
          className={`nav-tab ${activeTab === "inspector" ? "active" : ""}`}
          onClick={() => onTabChange("inspector")}
        >
          Trace Inspector
        </button>
        <button
          id="tab-flow"
          className={`nav-tab ${activeTab === "flow" ? "active" : ""}`}
          onClick={() => onTabChange("flow")}
        >
          Reasoning Flows
        </button>
        <button
          id="tab-stats"
          className={`nav-tab ${activeTab === "stats" ? "active" : ""}`}
          onClick={() => onTabChange("stats")}
        >
          Statistics &amp; I/O
        </button>
        <button
          id="tab-audit"
          className={`nav-tab ${activeTab === "audit" ? "active" : ""}`}
          onClick={() => onTabChange("audit")}
        >
          Capture, Sync &amp; Audit
        </button>
        {canAccessSettings && (
          <button
            id="tab-settings"
            className={`nav-tab ${activeTab === "settings" ? "active" : ""}`}
            onClick={() => onTabChange("settings")}
          >
            Settings
          </button>
        )}
      </nav>

      <div className="toolbar-actions">
        <button
          id="btn-ledger-badge"
          className={`status-chip ${ledgerOk ? "ok" : "err"}`}
          onClick={() => {
            onTabChange("audit");
            onRunAudit();
          }}
          title="Click to inspect and verify the SHA-256 + Ed25519 immutable ledger"
        >
          <span className={`dot ${ledgerOk ? "live" : "err"}`} />
          {ledgerReport
            ? ledgerReport.valid
              ? `Ledger Sealed (${ledgerReport.verified_records})`
              : `TAMPER ALERT (${ledgerReport.failures.length})`
            : "Ledger Active"}
        </button>

        <span
          className="status-chip"
          title="Live WebSocket capture stream status"
        >
          <span className={`dot ${wsConnected ? "live" : ""}`} />
          {wsConnected ? "Live" : "Offline"}
        </span>

        {info?.principal && (
          <span
            className="status-chip"
            title={`Signed in as ${info.principal.email ?? info.principal.subject} (${info.principal.auth_method})`}
          >
            {info.principal.role.toUpperCase()}
            {info.principal.email ? ` · ${info.principal.email}` : ""}
          </span>
        )}

        {!info?.read_only &&
          (!info?.principal || info.principal.role === "admin") && (
            <button
              id="btn-seed-demo"
              className="btn"
              onClick={onSeedDemo}
              disabled={seeding}
              title="Append multi-LLM agentic reasoning scenarios"
            >
              {seeding ? "Seeding..." : "+ Demo Flows"}
            </button>
          )}

        {info?.auth_enabled && hasAuthToken && (
          <button
            id="btn-sign-out"
            className="btn"
            onClick={onSignOut}
            title="Clear session Bearer / OIDC JWT token"
          >
            Lock
          </button>
        )}

        <button
          id="btn-theme-toggle"
          className="btn"
          onClick={onToggleTheme}
          title="Switch Light Studio / Dark Graphite theme"
        >
          {theme === "light" ? "Dark" : "Light"}
        </button>
      </div>
    </header>
  );
}
