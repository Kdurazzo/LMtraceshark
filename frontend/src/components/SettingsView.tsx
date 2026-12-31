// Copyright 2026 Ken@Durazzo.us
// SPDX-License-Identifier: Apache-2.0

import { useCallback, useEffect, useState } from "react";
import { api, setStoredToken } from "../api";
import type {
  PullExecutionReport,
  PullSourceKind,
  PullSourceStatusView,
  SanitizedPullSource,
  SanitizedSettings,
  SettingsUpdateRequest,
  UpsertPullSourceRequest,
} from "../types";

type SettingsSection =
  | "general"
  | "security"
  | "privacy"
  | "pullers"
  | "remote"
  | "proxy_retention";

interface SettingsViewProps {
  theme: "light" | "dark";
  onThemeChange: (theme: "light" | "dark") => void;
  onSaved: () => void;
  onPulled: () => void;
}

const PULL_PRESETS: Record<
  PullSourceKind,
  {
    label: string;
    endpoint: string;
    authHeader: string;
    authScheme: string;
    providerHint: string;
    description: string;
  }
> = {
  openai_stored_completions: {
    label: "OpenAI Stored Completions",
    endpoint: "https://api.openai.com/v1/chat/completions",
    authHeader: "Authorization",
    authScheme: "Bearer",
    providerHint: "openai",
    description: "Pulls stored completions & reasoning traces via OpenAI API.",
  },
  litellm_logs: {
    label: "LiteLLM Proxy Logs",
    endpoint: "https://litellm.internal/spend/logs",
    authHeader: "Authorization",
    authScheme: "Bearer",
    providerHint: "",
    description: "Pulls multi-provider spend/request logs from LiteLLM Proxy.",
  },
  langfuse: {
    label: "Langfuse Public API",
    endpoint: "https://cloud.langfuse.com/api/public/traces",
    authHeader: "Authorization",
    authScheme: "Basic",
    providerHint: "",
    description: "Pulls traces & observations from Langfuse (use Base64 pk:sk for Basic auth).",
  },
  langsmith: {
    label: "LangSmith Runs API",
    endpoint: "https://api.smith.langchain.com/api/v1/runs/query",
    authHeader: "x-api-key",
    authScheme: "",
    providerHint: "",
    description: "Queries LLM & agent runs directly from LangSmith.",
  },
  gateway_http: {
    label: "vLLM / Ollama Gateway",
    endpoint: "https://llm-gateway.internal/v1/traces",
    authHeader: "Authorization",
    authScheme: "Bearer",
    providerHint: "ollama",
    description: "Pulls traces from self-hosted vLLM, Ollama, or OpenAI-compatible gateways.",
  },
  generic_http: {
    label: "Generic HTTPS Feed",
    endpoint: "https://llm-logs.internal/traces.ndjson",
    authHeader: "Authorization",
    authScheme: "Bearer",
    providerHint: "",
    description: "Pulls JSON arrays, NDJSON streams, or OTLP JSON over outbound HTTPS.",
  },
};

function emptyPullerDraft(kind: PullSourceKind = "openai_stored_completions"): UpsertPullSourceRequest {
  const p = PULL_PRESETS[kind];
  return {
    id: "",
    name: p.label,
    kind,
    enabled: true,
    endpoint_url: p.endpoint,
    auth_header: p.authHeader,
    auth_scheme: p.authScheme,
    auth_secret: "",
    clear_auth_secret: false,
    provider_hint: p.providerHint || null,
    trace_id_prefix: "",
    poll_interval_secs: 60,
    batch_limit: 50,
    allow_insecure_http: false,
    extra_headers: {},
  };
}

export function SettingsView({
  theme,
  onThemeChange,
  onSaved,
  onPulled,
}: SettingsViewProps) {
  const [section, setSection] = useState<SettingsSection>("general");
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [serverSettings, setServerSettings] = useState<SanitizedSettings | null>(null);

  // Editable form state (mirrors serverSettings + write-only secret inputs)
  const [host, setHost] = useState("127.0.0.1");
  const [port, setPort] = useState(9740);
  const [otlpGrpcPort, setOtlpGrpcPort] = useState(4317);
  const [maxBodyMb, setMaxBodyMb] = useState(16);
  const [readOnly, setReadOnly] = useState(false);
  const [corsOrigin, setCorsOrigin] = useState("");

  // Privacy & Redaction
  const [redactSecrets, setRedactSecrets] = useState(true);
  const [redactPii, setRedactPii] = useState(false);

  // RBAC & OIDC Auth (disabled by default)
  const [authEnabled, setAuthEnabled] = useState(false);
  const [adminToken, setAdminToken] = useState("");
  const [clearAdminToken, setClearAdminToken] = useState(false);
  const [collectorToken, setCollectorToken] = useState("");
  const [clearCollectorToken, setClearCollectorToken] = useState(false);
  const [analystToken, setAnalystToken] = useState("");
  const [clearAnalystToken, setClearAnalystToken] = useState(false);
  const [auditorToken, setAuditorToken] = useState("");
  const [clearAuditorToken, setClearAuditorToken] = useState(false);
  const [oidcIssuer, setOidcIssuer] = useState("");
  const [oidcAudience, setOidcAudience] = useState("");
  const [oidcJwksUri, setOidcJwksUri] = useState("");
  const [oidcRoleClaim, setOidcRoleClaim] = useState("roles");
  const [oidcAdminGroups, setOidcAdminGroups] = useState("");
  const [oidcCollectorGroups, setOidcCollectorGroups] = useState("");
  const [oidcAnalystGroups, setOidcAnalystGroups] = useState("");
  const [oidcAuditorGroups, setOidcAuditorGroups] = useState("");
  const [oidcDefaultRole, setOidcDefaultRole] = useState("");
  const [allowInsecureOidcHttp, setAllowInsecureOidcHttp] = useState(false);

  // Remote Archive & Mirror
  const [s3Endpoint, setS3Endpoint] = useState("");
  const [s3Bucket, setS3Bucket] = useState("");
  const [s3Region, setS3Region] = useState("us-east-1");
  const [s3Prefix, setS3Prefix] = useState("traceshark/");
  const [s3AccessKey, setS3AccessKey] = useState("");
  const [clearS3AccessKey, setClearS3AccessKey] = useState(false);
  const [s3SecretKey, setS3SecretKey] = useState("");
  const [clearS3SecretKey, setClearS3SecretKey] = useState(false);
  const [s3SessionToken, setS3SessionToken] = useState("");
  const [clearS3SessionToken, setClearS3SessionToken] = useState(false);
  const [s3AutoPushSecs, setS3AutoPushSecs] = useState(0);
  const [remoteCollectorUrl, setRemoteCollectorUrl] = useState("");
  const [remoteCollectorToken, setRemoteCollectorToken] = useState("");
  const [clearRemoteCollectorToken, setClearRemoteCollectorToken] = useState(false);
  const [remotePullIntervalSecs, setRemotePullIntervalSecs] = useState(0);
  const [allowInsecureRemoteHttp, setAllowInsecureRemoteHttp] = useState(false);

  // Proxy & Retention
  const [proxyUpstreamsText, setProxyUpstreamsText] = useState("");
  const [allowedProxyHostsText, setAllowedProxyHostsText] = useState("");
  const [retHotDays, setRetHotDays] = useState(30);
  const [retMaxHotRecords, setRetMaxHotRecords] = useState(0);
  const [retCompactIntervalSecs, setRetCompactIntervalSecs] = useState(0);
  const [retArchiveToS3, setRetArchiveToS3] = useState(true);
  const [retPruneArchived, setRetPruneArchived] = useState(false);
  const [retAllowLocalPrune, setRetAllowLocalPrune] = useState(false);

  // Direct LLM Pullers state
  const [pullSources, setPullSources] = useState<SanitizedPullSource[]>([]);
  const [pullStatuses, setPullStatuses] = useState<Record<string, PullSourceStatusView>>({});
  const [showPullForm, setShowPullForm] = useState(false);
  const [editingPullId, setEditingPullId] = useState<string | null>(null);
  const [pullDraft, setPullDraft] = useState<UpsertPullSourceRequest>(() => emptyPullerDraft());
  const [pullExtraHeadersText, setPullExtraHeadersText] = useState("");
  const [pullSaving, setPullSaving] = useState(false);
  const [pollingId, setPollingId] = useState<string | null>(null);
  const [lastPullReport, setLastPullReport] = useState<PullExecutionReport | null>(null);

  const hydrateFromSettings = useCallback((s: SanitizedSettings) => {
    setServerSettings(s);
    setHost(s.host);
    setPort(s.port);
    setOtlpGrpcPort(s.otlp_grpc_port);
    setMaxBodyMb(Math.max(1, Math.round(s.max_body_bytes / (1024 * 1024))));
    setReadOnly(s.read_only);
    setCorsOrigin(s.cors_origin ?? "");

    setRedactSecrets(s.redact_secrets);
    setRedactPii(s.redact_pii);

    setAuthEnabled(s.auth.enabled);
    setAdminToken("");
    setClearAdminToken(false);
    setCollectorToken("");
    setClearCollectorToken(false);
    setAnalystToken("");
    setClearAnalystToken(false);
    setAuditorToken("");
    setClearAuditorToken(false);
    setOidcIssuer(s.auth.oidc_issuer ?? "");
    setOidcAudience(s.auth.oidc_audience ?? "");
    setOidcJwksUri(s.auth.oidc_jwks_uri ?? "");
    setOidcRoleClaim(s.auth.oidc_role_claim || "roles");
    setOidcAdminGroups(s.auth.oidc_admin_groups.join(", "));
    setOidcCollectorGroups(s.auth.oidc_collector_groups.join(", "));
    setOidcAnalystGroups(s.auth.oidc_analyst_groups.join(", "));
    setOidcAuditorGroups(s.auth.oidc_auditor_groups.join(", "));
    setOidcDefaultRole(s.auth.oidc_default_role ?? "");
    setAllowInsecureOidcHttp(s.auth.allow_insecure_oidc_http);

    setS3Endpoint(s.remote.s3_endpoint ?? "");
    setS3Bucket(s.remote.s3_bucket ?? "");
    setS3Region(s.remote.s3_region || "us-east-1");
    setS3Prefix(s.remote.s3_prefix ?? "traceshark/");
    setS3AccessKey("");
    setClearS3AccessKey(false);
    setS3SecretKey("");
    setClearS3SecretKey(false);
    setS3SessionToken("");
    setClearS3SessionToken(false);
    setS3AutoPushSecs(s.remote.s3_auto_push_secs);
    setRemoteCollectorUrl(s.remote.remote_collector_url ?? "");
    setRemoteCollectorToken("");
    setClearRemoteCollectorToken(false);
    setRemotePullIntervalSecs(s.remote.remote_pull_interval_secs);
    setAllowInsecureRemoteHttp(s.remote.allow_insecure_http);

    const upstreamLines = Object.entries(s.proxy_upstreams)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([k, v]) => `${k}=${v}`)
      .join("\n");
    setProxyUpstreamsText(upstreamLines);
    setAllowedProxyHostsText(s.allowed_proxy_hosts.join("\n"));

    setRetHotDays(s.retention.hot_days);
    setRetMaxHotRecords(s.retention.max_hot_records);
    setRetCompactIntervalSecs(s.retention.compact_interval_secs);
    setRetArchiveToS3(s.retention.archive_to_s3);
    setRetPruneArchived(s.retention.prune_archived_segments);
    setRetAllowLocalPrune(s.retention.allow_local_prune_without_s3);
  }, []);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [settingsRes, pullersRes] = await Promise.all([
        api.getSettings(),
        api.listPullers(),
      ]);
      hydrateFromSettings(settingsRes);
      setPullSources(pullersRes.sources);
      setPullStatuses(pullersRes.statuses);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load settings");
    } finally {
      setLoading(false);
    }
  }, [hydrateFromSettings]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const parseCsv = (s: string) =>
    s
      .split(",")
      .map((x) => x.trim())
      .filter(Boolean);

  const handleSaveSettings = async () => {
    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      const proxyUpstreams: Record<string, string> = {};
      for (const rawLine of proxyUpstreamsText.split("\n")) {
        const line = rawLine.trim();
        if (!line) continue;
        const idx = line.indexOf("=");
        if (idx <= 0) {
          throw new Error(`Invalid proxy upstream line "${line}". Expected format: provider=https://host`);
        }
        proxyUpstreams[line.slice(0, idx).trim().toLowerCase()] = line.slice(idx + 1).trim();
      }
      const allowedProxyHosts = allowedProxyHostsText
        .split("\n")
        .map((h) => h.trim().toLowerCase())
        .filter(Boolean);

      const payload: SettingsUpdateRequest = {
        host: host.trim(),
        port: Number(port),
        otlp_grpc_port: Number(otlpGrpcPort),
        max_body_bytes: Math.max(1, Number(maxBodyMb)) * 1024 * 1024,
        redact_secrets: redactSecrets,
        redact_pii: redactPii,
        read_only: readOnly,
        cors_origin: corsOrigin.trim(),
        proxy_upstreams: proxyUpstreams,
        allowed_proxy_hosts: allowedProxyHosts,
        auth: {
          enabled: authEnabled,
          admin_token: adminToken.trim() || undefined,
          clear_admin_token: clearAdminToken,
          collector_token: collectorToken.trim() || undefined,
          clear_collector_token: clearCollectorToken,
          analyst_token: analystToken.trim() || undefined,
          clear_analyst_token: clearAnalystToken,
          auditor_token: auditorToken.trim() || undefined,
          clear_auditor_token: clearAuditorToken,
          oidc_issuer: oidcIssuer.trim(),
          oidc_audience: oidcAudience.trim(),
          oidc_jwks_uri: oidcJwksUri.trim(),
          oidc_role_claim: oidcRoleClaim.trim() || "roles",
          oidc_admin_groups: parseCsv(oidcAdminGroups),
          oidc_collector_groups: parseCsv(oidcCollectorGroups),
          oidc_analyst_groups: parseCsv(oidcAnalystGroups),
          oidc_auditor_groups: parseCsv(oidcAuditorGroups),
          oidc_default_role: oidcDefaultRole.trim(),
          allow_insecure_oidc_http: allowInsecureOidcHttp,
        },
        remote: {
          s3_endpoint: s3Endpoint.trim(),
          s3_bucket: s3Bucket.trim(),
          s3_region: s3Region.trim() || "us-east-1",
          s3_prefix: s3Prefix.trim(),
          s3_access_key_id: s3AccessKey.trim() || undefined,
          clear_s3_access_key_id: clearS3AccessKey,
          s3_secret_access_key: s3SecretKey.trim() || undefined,
          clear_s3_secret_access_key: clearS3SecretKey,
          s3_session_token: s3SessionToken.trim() || undefined,
          clear_s3_session_token: clearS3SessionToken,
          s3_auto_push_secs: Number(s3AutoPushSecs) || 0,
          remote_collector_url: remoteCollectorUrl.trim(),
          remote_collector_token: remoteCollectorToken.trim() || undefined,
          clear_remote_collector_token: clearRemoteCollectorToken,
          remote_pull_interval_secs: Number(remotePullIntervalSecs) || 0,
          allow_insecure_http: allowInsecureRemoteHttp,
        },
        retention: {
          hot_days: Number(retHotDays) || 0,
          max_hot_records: Number(retMaxHotRecords) || 0,
          compact_interval_secs: Number(retCompactIntervalSecs) || 0,
          archive_to_s3: retArchiveToS3,
          prune_archived_segments: retPruneArchived,
          allow_local_prune_without_s3: retAllowLocalPrune,
        },
      };

      const savedAdminTok = adminToken.trim();
      const updated = await api.updateSettings(payload);

      // Keep the admin seamlessly signed in if they just enabled RBAC with a new admin token
      if (updated.auth.enabled && savedAdminTok) {
        setStoredToken(savedAdminTok);
      }

      hydrateFromSettings(updated);
      setNotice(
        updated.restart_required
          ? "Settings persisted to settings.json (chmod 0600). Runtime settings applied live; restart TraceShark to rebind Host/Port."
          : "Settings saved to settings.json (chmod 0600) and applied live.",
      );
      onSaved();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to save settings");
    } finally {
      setSaving(false);
    }
  };

  // Direct LLM Puller CRUD & polling
  const startNewPuller = (kind: PullSourceKind = "openai_stored_completions") => {
    setEditingPullId(null);
    setPullDraft(emptyPullerDraft(kind));
    setPullExtraHeadersText("");
    setShowPullForm(true);
    setError(null);
  };

  const startEditPuller = (src: SanitizedPullSource) => {
    setEditingPullId(src.id);
    setPullDraft({
      id: src.id,
      name: src.name,
      kind: src.kind,
      enabled: src.enabled,
      endpoint_url: src.endpoint_url,
      auth_header: src.auth_header,
      auth_scheme: src.auth_scheme,
      auth_secret: "",
      clear_auth_secret: false,
      provider_hint: src.provider_hint ?? "",
      trace_id_prefix: src.trace_id_prefix ?? "",
      poll_interval_secs: src.poll_interval_secs,
      batch_limit: src.batch_limit,
      allow_insecure_http: src.allow_insecure_http,
      extra_headers: src.extra_headers,
    });
    setPullExtraHeadersText(
      Object.entries(src.extra_headers)
        .map(([k, v]) => `${k}: ${v}`)
        .join("\n"),
    );
    setShowPullForm(true);
    setError(null);
  };

  const applyPresetToDraft = (kind: PullSourceKind) => {
    const p = PULL_PRESETS[kind];
    setPullDraft((prev) => ({
      ...prev,
      kind,
      name: editingPullId ? prev.name : p.label,
      endpoint_url: p.endpoint,
      auth_header: p.authHeader,
      auth_scheme: p.authScheme,
      provider_hint: p.providerHint || null,
    }));
  };

  const handleSavePuller = async (e: React.FormEvent) => {
    e.preventDefault();
    setPullSaving(true);
    setError(null);
    setNotice(null);
    try {
      const extraHeaders: Record<string, string> = {};
      for (const rawLine of pullExtraHeadersText.split("\n")) {
        const line = rawLine.trim();
        if (!line) continue;
        const idx = line.indexOf(":");
        if (idx <= 0) {
          throw new Error(`Invalid extra header "${line}". Use "Header-Name: value".`);
        }
        extraHeaders[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
      }
      const id =
        pullDraft.id.trim() ||
        pullDraft.name
          .toLowerCase()
          .replace(/[^a-z0-9_-]+/g, "-")
          .replace(/^-+|-+$/g, "");
      if (!id) {
        throw new Error("Pull source ID is required (ASCII letters, digits, '-' and '_').");
      }

      await api.upsertPuller({
        ...pullDraft,
        id,
        auth_secret: pullDraft.auth_secret?.trim() || undefined,
        provider_hint: pullDraft.provider_hint?.trim() || null,
        trace_id_prefix: pullDraft.trace_id_prefix?.trim() || null,
        poll_interval_secs: Number(pullDraft.poll_interval_secs) || 0,
        batch_limit: Math.min(500, Math.max(1, Number(pullDraft.batch_limit) || 50)),
        extra_headers: extraHeaders,
      });

      const refreshed = await api.listPullers();
      setPullSources(refreshed.sources);
      setPullStatuses(refreshed.statuses);
      setShowPullForm(false);
      setEditingPullId(null);
      setPullDraft(emptyPullerDraft());
      setPullExtraHeadersText("");
      setNotice(`Saved direct LLM pull source "${id}" to settings.json.`);
      onSaved();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save pull source");
    } finally {
      setPullSaving(false);
    }
  };

  const handleDeletePuller = async (id: string) => {
    setError(null);
    setNotice(null);
    try {
      await api.deletePuller(id);
      const refreshed = await api.listPullers();
      setPullSources(refreshed.sources);
      setPullStatuses(refreshed.statuses);
      setNotice(`Removed direct LLM pull source "${id}".`);
      onSaved();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to remove pull source");
    }
  };

  const handlePollOne = async (id: string) => {
    setPollingId(id);
    setError(null);
    setNotice(null);
    try {
      const report = await api.pollPuller(id);
      setLastPullReport(report);
      const refreshed = await api.listPullers();
      setPullSources(refreshed.sources);
      setPullStatuses(refreshed.statuses);
      if (report.error) {
        setError(`Pull "${id}" failed: ${report.error}`);
      } else {
        setNotice(
          `Pulled "${report.source_name}": fetched ${report.fetched_items}, sealed ${report.newly_sealed} new frame(s), skipped ${report.duplicates_skipped} duplicate(s).`,
        );
        if (report.newly_sealed > 0) {
          onPulled();
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Poll request failed");
    } finally {
      setPollingId(null);
    }
  };

  const handlePollAll = async () => {
    setPollingId("__all__");
    setError(null);
    setNotice(null);
    try {
      const { reports } = await api.pollAllPullers();
      const refreshed = await api.listPullers();
      setPullSources(refreshed.sources);
      setPullStatuses(refreshed.statuses);
      const sealed = reports.reduce((acc, r) => acc + r.newly_sealed, 0);
      const dupes = reports.reduce((acc, r) => acc + r.duplicates_skipped, 0);
      const errs = reports.filter((r) => r.error).length;
      setNotice(
        `Polled ${reports.length} enabled source(s): sealed ${sealed} new frame(s), skipped ${dupes} duplicate(s)${errs ? `, ${errs} error(s)` : ""}.`,
      );
      if (sealed > 0) {
        onPulled();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Poll-all request failed");
    } finally {
      setPollingId(null);
    }
  };

  if (loading && !serverSettings) {
    return (
      <div className="scroll-view">
        <div className="section-card">Loading TraceShark settings…</div>
      </div>
    );
  }

  const locked = serverSettings?.locked ?? false;

  const navItems: Array<{
    id: SettingsSection;
    label: string;
    subtitle: string;
    pill?: string;
    pillTone?: "ok" | "warn" | "info";
  }> = [
    {
      id: "general",
      label: "General & Network",
      subtitle: "Bind address, ports, limits, theme",
    },
    {
      id: "security",
      label: "RBAC & OIDC Auth",
      subtitle: "Roles, static tokens, SSO / JWKS",
      pill: authEnabled ? "ON" : "OFF",
      pillTone: authEnabled ? "ok" : "warn",
    },
    {
      id: "privacy",
      label: "Privacy & Redaction",
      subtitle: "Pre-seal secrets & PII scrubbing",
      pill: redactSecrets ? "ACTIVE" : "OFF",
      pillTone: redactSecrets ? "ok" : "warn",
    },
    {
      id: "pullers",
      label: "Direct LLM Pullers",
      subtitle: "Outbound HTTPS pull from LLMs",
      pill: String(pullSources.length),
      pillTone: "info",
    },
    {
      id: "remote",
      label: "Remote Archive & Mirror",
      subtitle: "S3/WORM push & collector mirror",
    },
    {
      id: "proxy_retention",
      label: "Proxy & Retention",
      subtitle: "Upstreams, SSRF allowlist, cold tier",
    },
  ];

  return (
    <div className="settings-layout">
      <aside className="settings-sidebar" aria-label="Settings categories">
        <div className="settings-sidebar-head">
          <div className="pane-title">Configuration</div>
          {locked && <span className="badge badge-warn">LOCKED</span>}
        </div>
        <div className="settings-nav-list">
          {navItems.map((item) => (
            <button
              key={item.id}
              id={`settings-nav-${item.id}`}
              className={`settings-nav-item ${section === item.id ? "active" : ""}`}
              onClick={() => {
                setSection(item.id);
                setError(null);
              }}
            >
              <div className="settings-nav-row">
                <span className="settings-nav-label">{item.label}</span>
                {item.pill && (
                  <span className={`badge badge-${item.pillTone ?? "info"}`}>
                    {item.pill}
                  </span>
                )}
              </div>
              <span className="settings-nav-sub">{item.subtitle}</span>
            </button>
          ))}
        </div>
        <div className="settings-sidebar-foot">
          <div>
            <strong>Persistence:</strong>{" "}
            <span className="mono">settings.json</span> (0600)
          </div>
          <div>
            <strong>CLI Override:</strong>{" "}
            <span className="mono">--lock-config</span>
          </div>
        </div>
      </aside>

      <main className="settings-main">
        <div className="settings-topbar">
          <div>
            <h2 className="settings-title">
              {navItems.find((i) => i.id === section)?.label}
            </h2>
            <p className="settings-subtitle">
              {navItems.find((i) => i.id === section)?.subtitle}
            </p>
          </div>
          {section !== "pullers" && (
            <div className="settings-actions">
              <button
                id="btn-settings-reset"
                className="btn"
                onClick={() => serverSettings && hydrateFromSettings(serverSettings)}
                disabled={saving}
              >
                Reset
              </button>
              <button
                id="btn-settings-save"
                className="btn btn-primary"
                onClick={handleSaveSettings}
                disabled={saving || locked}
              >
                {saving ? "Saving…" : "Save & Apply"}
              </button>
            </div>
          )}
        </div>

        {locked && (
          <div className="settings-banner banner-warn">
            <strong>Configuration Locked:</strong> TraceShark was started with{" "}
            <span className="mono">--lock-config</span> (
            <span className="mono">TRACESHARK_LOCK_CONFIG=true</span>). Settings
            are read-only in the UI and managed strictly by CLI flags or
            environment variables.
          </div>
        )}

        {serverSettings?.restart_required && (
          <div className="settings-banner banner-info">
            <strong>Restart Required for Network Changes:</strong> Currently
            bound to <span className="mono">{serverSettings.running_bind_addr}</span>
            {serverSettings.running_otlp_grpc_addr
              ? ` (OTLP/gRPC ${serverSettings.running_otlp_grpc_addr})`
              : ""}
            . Saved host/port updates will take effect on next restart.
          </div>
        )}

        {notice && <div className="settings-banner banner-ok">{notice}</div>}
        {error && <div className="settings-banner banner-err">{error}</div>}

        {/* SECTION 1: GENERAL & NETWORK */}
        {section === "general" && (
          <div className="settings-stack">
            <section className="section-card">
              <h3>Network &amp; Listener Ports</h3>
              <p className="settings-help">
                Defaults to port <span className="mono">9740</span> (avoiding{" "}
                <span className="mono">8080/3000/5000</span>) and OTLP/gRPC{" "}
                <span className="mono">4317</span>. Host/port changes persist to{" "}
                <span className="mono">settings.json</span> and apply on restart.
              </p>
              <div className="settings-grid">
                <label className="setting-field">
                  <span className="setting-label">Listen Host IP</span>
                  <input
                    id="input-host"
                    className="setting-input mono"
                    value={host}
                    onChange={(e) => setHost(e.target.value)}
                    disabled={locked}
                    placeholder="127.0.0.1 or 0.0.0.0"
                  />
                </label>
                <label className="setting-field">
                  <span className="setting-label">HTTP / UI Port</span>
                  <input
                    id="input-port"
                    type="number"
                    min={1}
                    max={65535}
                    className="setting-input mono"
                    value={port}
                    onChange={(e) => setPort(Number(e.target.value))}
                    disabled={locked}
                  />
                </label>
                <label className="setting-field">
                  <span className="setting-label">
                    OTLP/gRPC Port (0 = disabled)
                  </span>
                  <input
                    id="input-grpc-port"
                    type="number"
                    min={0}
                    max={65535}
                    className="setting-input mono"
                    value={otlpGrpcPort}
                    onChange={(e) => setOtlpGrpcPort(Number(e.target.value))}
                    disabled={locked}
                  />
                </label>
                <label className="setting-field">
                  <span className="setting-label">
                    Max Ingest Body Size (MiB)
                  </span>
                  <input
                    id="input-max-body"
                    type="number"
                    min={1}
                    max={128}
                    className="setting-input mono"
                    value={maxBodyMb}
                    onChange={(e) => setMaxBodyMb(Number(e.target.value))}
                    disabled={locked}
                  />
                </label>
              </div>
              <div className="settings-grid" style={{ marginTop: 12 }}>
                <label className="setting-field">
                  <span className="setting-label">
                    Allowed CORS Origin (blank = same-origin only)
                  </span>
                  <input
                    id="input-cors-origin"
                    className="setting-input mono"
                    value={corsOrigin}
                    onChange={(e) => setCorsOrigin(e.target.value)}
                    disabled={locked}
                    placeholder="https://traceshark.internal"
                  />
                </label>
                <div className="setting-field">
                  <span className="setting-label">Interface Theme</span>
                  <div className="segmented-control">
                    <button
                      type="button"
                      className={`btn ${theme === "light" ? "btn-primary" : ""}`}
                      onClick={() => onThemeChange("light")}
                    >
                      Light Technical Studio
                    </button>
                    <button
                      type="button"
                      className={`btn ${theme === "dark" ? "btn-primary" : ""}`}
                      onClick={() => onThemeChange("dark")}
                    >
                      Dark Graphite
                    </button>
                  </div>
                </div>
              </div>
            </section>

            <section className="section-card">
              <h3>Operating Mode</h3>
              <label className="setting-toggle-row">
                <div>
                  <div className="setting-toggle-title">
                    Read-Only Local Analyzer Mirror Mode
                  </div>
                  <div className="settings-help" style={{ margin: 0 }}>
                    Disables local ingestion, proxy writes, and private Ed25519
                    signing key generation. Ideal when pulling &amp; verifying
                    remotely stored ledgers on an analyst workstation (takes
                    effect on restart).
                  </div>
                </div>
                <input
                  id="toggle-read-only"
                  type="checkbox"
                  checked={readOnly}
                  onChange={(e) => setReadOnly(e.target.checked)}
                  disabled={locked}
                />
              </label>
            </section>
          </div>
        )}

        {/* SECTION 2: RBAC & OIDC AUTH */}
        {section === "security" && (
          <div className="settings-stack">
            <section className="section-card">
              <div className="setting-toggle-row">
                <div>
                  <div className="setting-toggle-title">
                    Enable RBAC &amp; OIDC Authentication{" "}
                    <span
                      className={`badge ${authEnabled ? "badge-ok" : "badge-warn"}`}
                      style={{ marginLeft: 8 }}
                    >
                      {authEnabled ? "ENFORCED" : "DISABLED BY DEFAULT"}
                    </span>
                  </div>
                  <div className="settings-help" style={{ margin: "4px 0 0 0" }}>
                    RBAC &amp; OIDC are disabled out of the box for rapid local
                    and container setup. Enable this switch to enforce 4-role
                    RBAC (Admin, Collector, Analyst, Auditor) across all REST,
                    WebSocket, Proxy, and OTLP/gRPC endpoints with zero restart.
                    Lockout protection requires an Admin token or OIDC Issuer /
                    JWKS URI before enabling.
                  </div>
                </div>
                <input
                  id="toggle-auth-enabled"
                  type="checkbox"
                  checked={authEnabled}
                  onChange={(e) => setAuthEnabled(e.target.checked)}
                  disabled={locked}
                />
              </div>
            </section>

            <section className="section-card">
              <h3>Role-Scoped Static Bearer Tokens (Write-Only)</h3>
              <p className="settings-help">
                Stored tokens are never returned by the API. Leave blank to keep
                the existing value, type a new token to rotate it, or check
                Clear to remove.
              </p>
              <div className="settings-grid">
                <SecretField
                  id="input-admin-token"
                  label="Admin Token (Full RBAC)"
                  configured={serverSettings?.auth.admin_token_configured ?? false}
                  value={adminToken}
                  onChange={setAdminToken}
                  clear={clearAdminToken}
                  onClearChange={setClearAdminToken}
                  disabled={locked}
                />
                <SecretField
                  id="input-collector-token"
                  label="Collector Token (Ingest / Proxy / Pull / S3 Push)"
                  configured={serverSettings?.auth.collector_token_configured ?? false}
                  value={collectorToken}
                  onChange={setCollectorToken}
                  clear={clearCollectorToken}
                  onClearChange={setClearCollectorToken}
                  disabled={locked}
                />
                <SecretField
                  id="input-analyst-token"
                  label="Analyst Token (Read / Filter / Export / Verify)"
                  configured={serverSettings?.auth.analyst_token_configured ?? false}
                  value={analystToken}
                  onChange={setAnalystToken}
                  clear={clearAnalystToken}
                  onClearChange={setClearAnalystToken}
                  disabled={locked}
                />
                <SecretField
                  id="input-auditor-token"
                  label="Auditor Token (Verify / Pubkey / Retention Status)"
                  configured={serverSettings?.auth.auditor_token_configured ?? false}
                  value={auditorToken}
                  onChange={setAuditorToken}
                  clear={clearAuditorToken}
                  onClearChange={setClearAuditorToken}
                  disabled={locked}
                />
              </div>
            </section>

            <section className="section-card">
              <h3>Multi-User OIDC / SSO (Asymmetric RS256 / ES256 / EdDSA JWKS)</h3>
              <div className="settings-grid">
                <label className="setting-field">
                  <span className="setting-label">OIDC Issuer URL</span>
                  <input
                    id="input-oidc-issuer"
                    className="setting-input mono"
                    value={oidcIssuer}
                    onChange={(e) => setOidcIssuer(e.target.value)}
                    disabled={locked}
                    placeholder="https://keycloak.internal/realms/prod"
                  />
                </label>
                <label className="setting-field">
                  <span className="setting-label">Expected Audience (aud)</span>
                  <input
                    id="input-oidc-audience"
                    className="setting-input mono"
                    value={oidcAudience}
                    onChange={(e) => setOidcAudience(e.target.value)}
                    disabled={locked}
                    placeholder="traceshark-prod"
                  />
                </label>
                <label className="setting-field">
                  <span className="setting-label">
                    Explicit JWKS URI Override (optional)
                  </span>
                  <input
                    id="input-oidc-jwks"
                    className="setting-input mono"
                    value={oidcJwksUri}
                    onChange={(e) => setOidcJwksUri(e.target.value)}
                    disabled={locked}
                    placeholder="Auto-discovered via /.well-known/openid-configuration"
                  />
                </label>
                <label className="setting-field">
                  <span className="setting-label">Role / Group Claim Path</span>
                  <input
                    id="input-oidc-role-claim"
                    className="setting-input mono"
                    value={oidcRoleClaim}
                    onChange={(e) => setOidcRoleClaim(e.target.value)}
                    disabled={locked}
                    placeholder="roles"
                  />
                </label>
                <label className="setting-field">
                  <span className="setting-label">Admin Groups (CSV)</span>
                  <input
                    className="setting-input mono"
                    value={oidcAdminGroups}
                    onChange={(e) => setOidcAdminGroups(e.target.value)}
                    disabled={locked}
                    placeholder="traceshark-admins, platform-sec"
                  />
                </label>
                <label className="setting-field">
                  <span className="setting-label">Collector Groups (CSV)</span>
                  <input
                    className="setting-input mono"
                    value={oidcCollectorGroups}
                    onChange={(e) => setOidcCollectorGroups(e.target.value)}
                    disabled={locked}
                    placeholder="traceshark-collectors"
                  />
                </label>
                <label className="setting-field">
                  <span className="setting-label">Analyst Groups (CSV)</span>
                  <input
                    className="setting-input mono"
                    value={oidcAnalystGroups}
                    onChange={(e) => setOidcAnalystGroups(e.target.value)}
                    disabled={locked}
                    placeholder="ml-engineers, secops"
                  />
                </label>
                <label className="setting-field">
                  <span className="setting-label">Auditor Groups (CSV)</span>
                  <input
                    className="setting-input mono"
                    value={oidcAuditorGroups}
                    onChange={(e) => setOidcAuditorGroups(e.target.value)}
                    disabled={locked}
                    placeholder="compliance-auditors"
                  />
                </label>
                <label className="setting-field">
                  <span className="setting-label">
                    Fallback Role When No Group Matches
                  </span>
                  <select
                    className="setting-input"
                    value={oidcDefaultRole}
                    onChange={(e) => setOidcDefaultRole(e.target.value)}
                    disabled={locked}
                  >
                    <option value="">Fail-Closed (Deny)</option>
                    <option value="auditor">auditor</option>
                    <option value="analyst">analyst</option>
                    <option value="collector">collector</option>
                    <option value="admin">admin</option>
                  </select>
                </label>
              </div>
              <label className="setting-toggle-row" style={{ marginTop: 12 }}>
                <div>
                  <div className="setting-toggle-title">
                    Allow Insecure HTTP for Non-Loopback OIDC Discovery / JWKS
                  </div>
                  <div className="settings-help" style={{ margin: 0 }}>
                    Development only. HTTPS is strictly enforced by default.
                  </div>
                </div>
                <input
                  type="checkbox"
                  checked={allowInsecureOidcHttp}
                  onChange={(e) => setAllowInsecureOidcHttp(e.target.checked)}
                  disabled={locked}
                />
              </label>
            </section>
          </div>
        )}

        {/* SECTION 3: PRIVACY & REDACTION */}
        {section === "privacy" && (
          <div className="settings-stack">
            <section className="section-card">
              <h3>Pre-Seal Redaction Pipeline (Hot-Reloads Live)</h3>
              <p className="settings-help">
                All redactions execute <strong>before</strong> frames are hashed
                and Ed25519-signed into the immutable ledger so credentials and
                PII never touch disk.
              </p>
              <label className="setting-toggle-row">
                <div>
                  <div className="setting-toggle-title">
                    Secret &amp; Credential Redaction (Recommended)
                  </div>
                  <div className="settings-help" style={{ margin: 0 }}>
                    Scrubs OpenAI/Anthropic/Google/AWS/GitHub API keys, Bearer
                    JWTs, private PEM blocks, and sensitive JSON fields before
                    sealing.
                  </div>
                </div>
                <input
                  id="toggle-redact-secrets"
                  type="checkbox"
                  checked={redactSecrets}
                  onChange={(e) => setRedactSecrets(e.target.checked)}
                  disabled={locked}
                />
              </label>

              <label className="setting-toggle-row" style={{ marginTop: 12 }}>
                <div>
                  <div className="setting-toggle-title">
                    Optional PII Redaction (Email, SSN, Luhn-Validated Cards)
                  </div>
                  <div className="settings-help" style={{ margin: 0 }}>
                    Automatically masks email addresses, US SSNs, and
                    Luhn-verified payment card numbers across prompts, reasoning
                    thoughts, tool outputs, and responses.
                  </div>
                </div>
                <input
                  id="toggle-redact-pii"
                  type="checkbox"
                  checked={redactPii}
                  onChange={(e) => setRedactPii(e.target.checked)}
                  disabled={locked}
                />
              </label>
            </section>
          </div>
        )}

        {/* SECTION 4: DIRECT LLM REMOTE LOG PULLERS */}
        {section === "pullers" && (
          <div className="settings-stack">
            <section className="section-card">
              <div className="puller-header-row">
                <div>
                  <h3 style={{ marginBottom: 4 }}>
                    Direct Outbound LLM Trace Pullers (Docker &amp; Kubernetes
                    Ready)
                  </h3>
                  <p className="settings-help" style={{ margin: 0 }}>
                    Pull reasoning traces directly from remote LLM APIs and
                    gateways over outbound HTTPS—working identically on laptops,
                    Docker containers, or private K8s pods with{" "}
                    <strong>zero inbound ports</strong>. Built-in cursor
                    deduplication and cloud-metadata SSRF blocking are always
                    active.
                  </p>
                </div>
                <div className="settings-actions">
                  <button
                    id="btn-poll-all-pullers"
                    className="btn"
                    onClick={handlePollAll}
                    disabled={
                      pollingId !== null ||
                      pullSources.filter((s) => s.enabled).length === 0
                    }
                  >
                    {pollingId === "__all__" ? "Polling…" : "Poll All Enabled"}
                  </button>
                  <button
                    id="btn-add-puller"
                    className="btn btn-primary"
                    onClick={() => startNewPuller()}
                    disabled={locked}
                  >
                    + Add Pull Source
                  </button>
                </div>
              </div>

              {lastPullReport && (
                <div
                  className={`settings-banner ${lastPullReport.error ? "banner-err" : "banner-ok"}`}
                  style={{ marginTop: 12 }}
                >
                  <strong>{lastPullReport.source_name}:</strong>{" "}
                  {lastPullReport.error
                    ? lastPullReport.error
                    : `Fetched ${lastPullReport.fetched_items} · Sealed ${lastPullReport.newly_sealed} new · Skipped ${lastPullReport.duplicates_skipped} duplicate(s)`}
                </div>
              )}

              {showPullForm && (
                <form onSubmit={handleSavePuller} className="puller-form-card">
                  <div className="puller-form-head">
                    <strong>
                      {editingPullId
                        ? `Edit Pull Source: ${editingPullId}`
                        : "New Direct LLM Pull Source"}
                    </strong>
                    <button
                      type="button"
                      className="btn"
                      onClick={() => setShowPullForm(false)}
                    >
                      Cancel
                    </button>
                  </div>

                  <div className="preset-strip">
                    {(Object.keys(PULL_PRESETS) as PullSourceKind[]).map((k) => (
                      <button
                        key={k}
                        type="button"
                        className={`preset-chip ${pullDraft.kind === k ? "active" : ""}`}
                        onClick={() => applyPresetToDraft(k)}
                      >
                        {PULL_PRESETS[k].label}
                      </button>
                    ))}
                  </div>
                  <p className="settings-help" style={{ marginTop: 6 }}>
                    {PULL_PRESETS[pullDraft.kind].description}
                  </p>

                  <div className="settings-grid">
                    <label className="setting-field">
                      <span className="setting-label">
                        Source ID (slug, e.g. openai-prod)
                      </span>
                      <input
                        id="input-puller-id"
                        className="setting-input mono"
                        value={pullDraft.id}
                        onChange={(e) =>
                          setPullDraft({ ...pullDraft, id: e.target.value })
                        }
                        disabled={Boolean(editingPullId)}
                        placeholder="openai-prod"
                        required
                      />
                    </label>
                    <label className="setting-field">
                      <span className="setting-label">Display Name</span>
                      <input
                        id="input-puller-name"
                        className="setting-input"
                        value={pullDraft.name}
                        onChange={(e) =>
                          setPullDraft({ ...pullDraft, name: e.target.value })
                        }
                        placeholder="OpenAI Production Completions"
                        required
                      />
                    </label>
                    <label className="setting-field setting-span-2">
                      <span className="setting-label">
                        Remote LLM / Gateway Endpoint URL (HTTPS enforced)
                      </span>
                      <input
                        id="input-puller-url"
                        className="setting-input mono"
                        value={pullDraft.endpoint_url}
                        onChange={(e) =>
                          setPullDraft({
                            ...pullDraft,
                            endpoint_url: e.target.value,
                          })
                        }
                        placeholder="https://api.openai.com/v1/chat/completions"
                        required
                      />
                    </label>
                    <label className="setting-field">
                      <span className="setting-label">Auth Header Name</span>
                      <input
                        className="setting-input mono"
                        value={pullDraft.auth_header}
                        onChange={(e) =>
                          setPullDraft({
                            ...pullDraft,
                            auth_header: e.target.value,
                          })
                        }
                        placeholder="Authorization or x-api-key"
                      />
                    </label>
                    <label className="setting-field">
                      <span className="setting-label">
                        Auth Scheme Prefix (blank for raw key)
                      </span>
                      <input
                        className="setting-input mono"
                        value={pullDraft.auth_scheme}
                        onChange={(e) =>
                          setPullDraft({
                            ...pullDraft,
                            auth_scheme: e.target.value,
                          })
                        }
                        placeholder="Bearer or Basic"
                      />
                    </label>
                    <label className="setting-field">
                      <span className="setting-label">
                        API Key / Secret (write-only)
                      </span>
                      <input
                        id="input-puller-secret"
                        type="password"
                        className="setting-input mono"
                        value={pullDraft.auth_secret ?? ""}
                        onChange={(e) =>
                          setPullDraft({
                            ...pullDraft,
                            auth_secret: e.target.value,
                          })
                        }
                        placeholder={
                          editingPullId
                            ? "Leave blank to preserve existing secret"
                            : "sk-..."
                        }
                      />
                    </label>
                    <label className="setting-field">
                      <span className="setting-label">
                        Poll Interval (seconds, 0 = manual only)
                      </span>
                      <input
                        id="input-puller-interval"
                        type="number"
                        min={0}
                        className="setting-input mono"
                        value={pullDraft.poll_interval_secs}
                        onChange={(e) =>
                          setPullDraft({
                            ...pullDraft,
                            poll_interval_secs: Number(e.target.value),
                          })
                        }
                      />
                    </label>
                    <label className="setting-field">
                      <span className="setting-label">
                        Batch Limit per Poll (1–500)
                      </span>
                      <input
                        type="number"
                        min={1}
                        max={500}
                        className="setting-input mono"
                        value={pullDraft.batch_limit}
                        onChange={(e) =>
                          setPullDraft({
                            ...pullDraft,
                            batch_limit: Number(e.target.value),
                          })
                        }
                      />
                    </label>
                    <label className="setting-field">
                      <span className="setting-label">
                        Provider Hint (optional)
                      </span>
                      <input
                        className="setting-input mono"
                        value={pullDraft.provider_hint ?? ""}
                        onChange={(e) =>
                          setPullDraft({
                            ...pullDraft,
                            provider_hint: e.target.value,
                          })
                        }
                        placeholder="openai, anthropic, gemini, deepseek, ollama"
                      />
                    </label>
                    <label className="setting-field">
                      <span className="setting-label">
                        Trace ID Prefix (optional)
                      </span>
                      <input
                        className="setting-input mono"
                        value={pullDraft.trace_id_prefix ?? ""}
                        onChange={(e) =>
                          setPullDraft({
                            ...pullDraft,
                            trace_id_prefix: e.target.value,
                          })
                        }
                        placeholder="prod-k8s-"
                      />
                    </label>
                    <label className="setting-field setting-span-2">
                      <span className="setting-label">
                        Extra Request Headers (one per line: Header-Name: value)
                      </span>
                      <textarea
                        className="textarea-code"
                        style={{ minHeight: 68 }}
                        value={pullExtraHeadersText}
                        onChange={(e) => setPullExtraHeadersText(e.target.value)}
                        placeholder="OpenAI-Organization: org-..."
                      />
                    </label>
                  </div>

                  <div className="puller-checkbox-row">
                    <label className="inline-check">
                      <input
                        type="checkbox"
                        checked={pullDraft.enabled}
                        onChange={(e) =>
                          setPullDraft({
                            ...pullDraft,
                            enabled: e.target.checked,
                          })
                        }
                      />
                      Enabled for scheduled background polling
                    </label>
                    <label className="inline-check">
                      <input
                        type="checkbox"
                        checked={pullDraft.allow_insecure_http}
                        onChange={(e) =>
                          setPullDraft({
                            ...pullDraft,
                            allow_insecure_http: e.target.checked,
                          })
                        }
                      />
                      Allow plain HTTP for internal non-loopback cluster
                      gateways
                    </label>
                  </div>

                  <div className="settings-actions" style={{ marginTop: 12 }}>
                    <button
                      id="btn-save-puller"
                      type="submit"
                      className="btn btn-primary"
                      disabled={pullSaving}
                    >
                      {pullSaving ? "Saving…" : "Save Pull Source"}
                    </button>
                  </div>
                </form>
              )}

              {pullSources.length === 0 ? (
                <div className="empty-state" style={{ marginTop: 12 }}>
                  <strong>No direct LLM remote pull sources configured yet.</strong>
                  <span>
                    Click <strong>+ Add Pull Source</strong> above to pull
                    traces directly from OpenAI, LiteLLM, Langfuse, LangSmith,
                    vLLM/Ollama, or any HTTPS JSON/NDJSON/OTLP feed—even inside
                    an isolated Docker or Kubernetes network.
                  </span>
                </div>
              ) : (
                <div className="puller-list" style={{ marginTop: 12 }}>
                  {pullSources.map((src) => {
                    const st = pullStatuses[src.id];
                    return (
                      <div key={src.id} className="puller-card">
                        <div className="puller-card-main">
                          <div className="puller-card-head">
                            <strong>{src.name}</strong>
                            <span className="mono muted">#{src.id}</span>
                            <span className="badge badge-info">
                              {PULL_PRESETS[src.kind]?.label ?? src.kind}
                            </span>
                            <span
                              className={`badge ${src.enabled ? "badge-ok" : "badge-warn"}`}
                            >
                              {src.enabled ? "ENABLED" : "PAUSED"}
                            </span>
                            {src.auth_secret_configured && (
                              <span className="badge badge-ok">API Key Set</span>
                            )}
                          </div>
                          <div className="mono puller-url">{src.endpoint_url}</div>
                          <div className="puller-meta">
                            <span>
                              Cadence:{" "}
                              <strong>
                                {src.poll_interval_secs > 0
                                  ? `Every ${src.poll_interval_secs}s`
                                  : "Manual only"}
                              </strong>
                            </span>
                            <span>
                              Batch: <strong>{src.batch_limit}</strong>
                            </span>
                            <span>
                              Total Sealed:{" "}
                              <strong>{st?.total_pulled ?? 0}</strong>
                            </span>
                            <span>
                              Last Poll:{" "}
                              <strong>
                                {st?.last_poll_at
                                  ? new Date(st.last_poll_at).toLocaleTimeString()
                                  : "Never"}
                              </strong>
                            </span>
                          </div>
                          {st?.last_error && (
                            <div className="puller-error">{st.last_error}</div>
                          )}
                        </div>
                        <div className="puller-card-actions">
                          <button
                            id={`btn-poll-${src.id}`}
                            className="btn btn-primary"
                            onClick={() => handlePollOne(src.id)}
                            disabled={pollingId !== null}
                          >
                            {pollingId === src.id ? "Polling…" : "Poll Now"}
                          </button>
                          <button
                            className="btn"
                            onClick={() => startEditPuller(src)}
                            disabled={locked}
                          >
                            Edit
                          </button>
                          <button
                            className="btn btn-danger"
                            onClick={() => handleDeletePuller(src.id)}
                            disabled={locked}
                          >
                            Delete
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </section>
          </div>
        )}

        {/* SECTION 5: REMOTE ARCHIVE & MIRROR */}
        {section === "remote" && (
          <div className="settings-stack">
            <section className="section-card">
              <h3>Remote S3 / Object-Lock (WORM) Ledger Storage</h3>
              <div className="settings-grid">
                <label className="setting-field">
                  <span className="setting-label">S3 Endpoint URL</span>
                  <input
                    className="setting-input mono"
                    value={s3Endpoint}
                    onChange={(e) => setS3Endpoint(e.target.value)}
                    disabled={locked}
                    placeholder="https://s3.us-east-1.amazonaws.com"
                  />
                </label>
                <label className="setting-field">
                  <span className="setting-label">Bucket Name</span>
                  <input
                    className="setting-input mono"
                    value={s3Bucket}
                    onChange={(e) => setS3Bucket(e.target.value)}
                    disabled={locked}
                    placeholder="traceshark-immutable-worm"
                  />
                </label>
                <label className="setting-field">
                  <span className="setting-label">Region</span>
                  <input
                    className="setting-input mono"
                    value={s3Region}
                    onChange={(e) => setS3Region(e.target.value)}
                    disabled={locked}
                  />
                </label>
                <label className="setting-field">
                  <span className="setting-label">Object Key Prefix</span>
                  <input
                    className="setting-input mono"
                    value={s3Prefix}
                    onChange={(e) => setS3Prefix(e.target.value)}
                    disabled={locked}
                  />
                </label>
                <SecretField
                  id="input-s3-access"
                  label="S3 Access Key ID"
                  configured={serverSettings?.remote.s3_access_key_configured ?? false}
                  value={s3AccessKey}
                  onChange={setS3AccessKey}
                  clear={clearS3AccessKey}
                  onClearChange={setClearS3AccessKey}
                  disabled={locked}
                />
                <SecretField
                  id="input-s3-secret"
                  label="S3 Secret Access Key"
                  configured={serverSettings?.remote.s3_secret_key_configured ?? false}
                  value={s3SecretKey}
                  onChange={setS3SecretKey}
                  clear={clearS3SecretKey}
                  onClearChange={setClearS3SecretKey}
                  disabled={locked}
                />
                <SecretField
                  id="input-s3-session"
                  label="S3 Session Token (STS / IRSA, optional)"
                  configured={serverSettings?.remote.s3_session_token_configured ?? false}
                  value={s3SessionToken}
                  onChange={setS3SessionToken}
                  clear={clearS3SessionToken}
                  onClearChange={setClearS3SessionToken}
                  disabled={locked}
                />
                <label className="setting-field">
                  <span className="setting-label">
                    Auto-Push Interval (secs, 0 = manual)
                  </span>
                  <input
                    type="number"
                    min={0}
                    className="setting-input mono"
                    value={s3AutoPushSecs}
                    onChange={(e) => setS3AutoPushSecs(Number(e.target.value))}
                    disabled={locked}
                  />
                </label>
              </div>
            </section>

            <section className="section-card">
              <h3>Remote TraceShark Collector Mirroring</h3>
              <div className="settings-grid">
                <label className="setting-field">
                  <span className="setting-label">Remote Collector URL</span>
                  <input
                    className="setting-input mono"
                    value={remoteCollectorUrl}
                    onChange={(e) => setRemoteCollectorUrl(e.target.value)}
                    disabled={locked}
                    placeholder="https://collector.internal:9740"
                  />
                </label>
                <SecretField
                  id="input-remote-collector-token"
                  label="Remote Collector Bearer Token"
                  configured={
                    serverSettings?.remote.remote_collector_token_configured ?? false
                  }
                  value={remoteCollectorToken}
                  onChange={setRemoteCollectorToken}
                  clear={clearRemoteCollectorToken}
                  onClearChange={setClearRemoteCollectorToken}
                  disabled={locked}
                />
                <label className="setting-field">
                  <span className="setting-label">
                    Mirror Pull Interval (secs, 0 = manual)
                  </span>
                  <input
                    type="number"
                    min={0}
                    className="setting-input mono"
                    value={remotePullIntervalSecs}
                    onChange={(e) =>
                      setRemotePullIntervalSecs(Number(e.target.value))
                    }
                    disabled={locked}
                  />
                </label>
              </div>
              <label className="setting-toggle-row" style={{ marginTop: 12 }}>
                <div>
                  <div className="setting-toggle-title">
                    Allow Insecure Plain HTTP for Non-Loopback Remote Storage
                  </div>
                  <div className="settings-help" style={{ margin: 0 }}>
                    Only enable for internal dev MinIO or cluster-local
                    collectors. HTTPS is enforced by default.
                  </div>
                </div>
                <input
                  type="checkbox"
                  checked={allowInsecureRemoteHttp}
                  onChange={(e) => setAllowInsecureRemoteHttp(e.target.checked)}
                  disabled={locked}
                />
              </label>
            </section>
          </div>
        )}

        {/* SECTION 6: PROXY & RETENTION */}
        {section === "proxy_retention" && (
          <div className="settings-stack">
            <section className="section-card">
              <h3>Reverse-Proxy Capture Upstreams &amp; SSRF Allowlist</h3>
              <p className="settings-help">
                Hot-reloads immediately. Every outbound proxy request is
                verified against the host allowlist below before forwarding.
              </p>
              <div className="settings-grid">
                <label className="setting-field">
                  <span className="setting-label">
                    Proxy Upstreams (one per line: provider=https://host)
                  </span>
                  <textarea
                    className="textarea-code"
                    style={{ minHeight: 130 }}
                    value={proxyUpstreamsText}
                    onChange={(e) => setProxyUpstreamsText(e.target.value)}
                    disabled={locked}
                  />
                </label>
                <label className="setting-field">
                  <span className="setting-label">
                    Allowed Proxy Hosts (SSRF allowlist, one host per line)
                  </span>
                  <textarea
                    className="textarea-code"
                    style={{ minHeight: 130 }}
                    value={allowedProxyHostsText}
                    onChange={(e) => setAllowedProxyHostsText(e.target.value)}
                    disabled={locked}
                  />
                </label>
              </div>
            </section>

            <section className="section-card">
              <h3>Retention &amp; Cold-Tier Archival Compaction</h3>
              <div className="settings-grid">
                <label className="setting-field">
                  <span className="setting-label">
                    Hot Index Retention (days, 0 = unlimited)
                  </span>
                  <input
                    type="number"
                    min={0}
                    className="setting-input mono"
                    value={retHotDays}
                    onChange={(e) => setRetHotDays(Number(e.target.value))}
                    disabled={locked}
                  />
                </label>
                <label className="setting-field">
                  <span className="setting-label">
                    Max Hot Indexed Records (0 = unlimited)
                  </span>
                  <input
                    type="number"
                    min={0}
                    className="setting-input mono"
                    value={retMaxHotRecords}
                    onChange={(e) => setRetMaxHotRecords(Number(e.target.value))}
                    disabled={locked}
                  />
                </label>
                <label className="setting-field">
                  <span className="setting-label">
                    Auto-Compaction Interval (secs, 0 = manual)
                  </span>
                  <input
                    type="number"
                    min={0}
                    className="setting-input mono"
                    value={retCompactIntervalSecs}
                    onChange={(e) =>
                      setRetCompactIntervalSecs(Number(e.target.value))
                    }
                    disabled={locked}
                  />
                </label>
              </div>
              <label className="setting-toggle-row" style={{ marginTop: 12 }}>
                <div>
                  <div className="setting-toggle-title">
                    Archive Immutable Segments to S3 Before Retiring
                  </div>
                  <div className="settings-help" style={{ margin: 0 }}>
                    Pushes sealed <span className="mono">.tslog</span> segments
                    to configured S3/WORM storage during compaction.
                  </div>
                </div>
                <input
                  type="checkbox"
                  checked={retArchiveToS3}
                  onChange={(e) => setRetArchiveToS3(e.target.checked)}
                  disabled={locked}
                />
              </label>
              <label className="setting-toggle-row" style={{ marginTop: 10 }}>
                <div>
                  <div className="setting-toggle-title">
                    Prune Retired Cold Segments Locally (Writes Signed
                    Cold-Tier Anchor)
                  </div>
                  <div className="settings-help" style={{ margin: 0 }}>
                    Reclaims local disk space while preserving full
                    cryptographic hash-chain continuity via an Ed25519-signed
                    Cold-Tier Anchor.
                  </div>
                </div>
                <input
                  type="checkbox"
                  checked={retPruneArchived}
                  onChange={(e) => setRetPruneArchived(e.target.checked)}
                  disabled={locked}
                />
              </label>
              <label className="setting-toggle-row" style={{ marginTop: 10 }}>
                <div>
                  <div className="setting-toggle-title">
                    Allow Local Segment Pruning Without Verified S3 Archive
                    (Not Recommended)
                  </div>
                  <div className="settings-help" style={{ margin: 0 }}>
                    Safety override permitting local retirement even if no S3
                    bucket is configured.
                  </div>
                </div>
                <input
                  type="checkbox"
                  checked={retAllowLocalPrune}
                  onChange={(e) => setRetAllowLocalPrune(e.target.checked)}
                  disabled={locked}
                />
              </label>
            </section>
          </div>
        )}
      </main>
    </div>
  );
}

interface SecretFieldProps {
  id: string;
  label: string;
  configured: boolean;
  value: string;
  onChange: (val: string) => void;
  clear: boolean;
  onClearChange: (val: boolean) => void;
  disabled: boolean;
}

function SecretField({
  id,
  label,
  configured,
  value,
  onChange,
  clear,
  onClearChange,
  disabled,
}: SecretFieldProps) {
  return (
    <div className="setting-field">
      <div className="secret-label-row">
        <span className="setting-label">{label}</span>
        {configured && !clear && <span className="badge badge-ok">Configured</span>}
        {clear && <span className="badge badge-warn">Will Clear</span>}
      </div>
      <div className="secret-input-row">
        <input
          id={id}
          type="password"
          className="setting-input mono"
          value={value}
          onChange={(e) => {
            onChange(e.target.value);
            if (clear && e.target.value) onClearChange(false);
          }}
          disabled={disabled || clear}
          placeholder={
            configured ? "•••••••• (leave blank to keep)" : "Not configured"
          }
        />
        {configured && (
          <label className="inline-check" style={{ whiteSpace: "nowrap" }}>
            <input
              type="checkbox"
              checked={clear}
              onChange={(e) => onClearChange(e.target.checked)}
              disabled={disabled}
            />
            Clear
          </label>
        )}
      </div>
    </div>
  );
}
