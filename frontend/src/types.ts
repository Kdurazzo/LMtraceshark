// Copyright 2026 Ken@Durazzo.us
// SPDX-License-Identifier: Apache-2.0

export type FrameKind =
  | "reasoning"
  | "tool_call"
  | "skill_invocation"
  | "agent_handoff"
  | "completion"
  | "error";

export type FrameStatus = "ok" | "error" | "partial" | "rate_limited";

export interface TokenUsage {
  input: number;
  output: number;
  reasoning: number;
  cached: number;
  total: number;
}

export interface AgentContext {
  agent_id: string;
  agent_name: string;
  role: string;
  handoff_from?: string | null;
  handoff_to?: string | null;
  depth: number;
}

export interface ReasoningBlock {
  index: number;
  title: string;
  content: string;
  redacted: boolean;
  signature?: string | null;
  token_estimate: number;
  step_count: number;
}

export interface ToolCall {
  call_id: string;
  name: string;
  arguments: unknown;
  result?: unknown;
  duration_ms?: number | null;
  is_error: boolean;
}

export interface SkillCall {
  name: string;
  source: string;
  trigger: string;
  duration_ms?: number | null;
  status: string;
  summary: string;
}

export interface MessageItem {
  role: string;
  content: string;
}

export interface TraceFrame {
  frame_id: string;
  trace_id: string;
  span_id: string;
  parent_span_id?: string | null;
  timestamp: string;
  ingestion_source: string;
  source_host: string;
  dest_host: string;
  endpoint: string;
  provider: string;
  model: string;
  protocol: string;
  frame_kind: FrameKind;
  status: FrameStatus;
  http_status?: number | null;
  latency_ms: number;
  time_to_first_token_ms?: number | null;
  tokens: TokenUsage;
  cost_usd: number;
  agent: AgentContext;
  reasoning_blocks: ReasoningBlock[];
  tool_calls: ToolCall[];
  skills: SkillCall[];
  messages: MessageItem[];
  response_text: string;
  error_message?: string | null;
  tags: string[];
  attributes: Record<string, unknown>;
  redaction_count: number;
  raw_payload?: unknown;
}

export interface SealedRecord {
  seq: number;
  sealed_at: string;
  prev_hash: string;
  payload_hash: string;
  record_hash: string;
  signature: string;
  signer_key_id: string;
  frame: TraceFrame;
}

export interface TraceSummary {
  seq: number;
  frame_id: string;
  trace_id: string;
  span_id: string;
  parent_span_id?: string | null;
  timestamp: string;
  source_host: string;
  dest_host: string;
  provider: string;
  model: string;
  protocol: string;
  frame_kind: FrameKind;
  status: FrameStatus;
  http_status?: number | null;
  latency_ms: number;
  tokens: TokenUsage;
  cost_usd: number;
  agent_name: string;
  reasoning_steps: number;
  reasoning_ratio: number;
  tool_names: string[];
  skill_names: string[];
  info: string;
  record_hash: string;
  redaction_count: number;
  tags: string[];
}

export interface TraceListResponse {
  items: TraceSummary[];
  total_scanned: number;
  total_matched: number;
  eval_us: number;
  filter: string;
}

export interface FieldDescriptor {
  name: string;
  value_type: string;
  category: string;
  description: string;
  example: string;
}

export interface FilterValidation {
  valid: boolean;
  normalized?: string | null;
  error?: string | null;
  column?: number | null;
}

export interface TraceFlowOverview {
  trace_id: string;
  frame_count: number;
  start_timestamp: string;
  end_timestamp: string;
  total_latency_ms: number;
  total_tokens: number;
  reasoning_tokens: number;
  total_cost_usd: number;
  providers: string[];
  models: string[];
  has_error: boolean;
}

export interface FlowDetailResponse {
  trace_id: string;
  frames: SealedRecord[];
  total_tokens: number;
  reasoning_tokens: number;
  total_latency_ms: number;
  total_cost_usd: number;
  providers: string[];
  models: string[];
  tools_used: string[];
  skills_used: string[];
}

export interface EndpointStat {
  provider: string;
  model: string;
  dest_host: string;
  frames: number;
  errors: number;
  input_tokens: number;
  reasoning_tokens: number;
  output_tokens: number;
  total_tokens: number;
  avg_latency_ms: number;
  total_cost_usd: number;
}

export interface ConversationStat {
  source_agent: string;
  target: string;
  kind: string;
  calls: number;
  tokens: number;
  errors: number;
}

export interface IoGraphPoint {
  label: string;
  seq_start: number;
  seq_end: number;
  frames: number;
  reasoning_tokens: number;
  other_tokens: number;
  avg_latency_ms: number;
  tool_calls: number;
}

export interface StatsResponse {
  total_frames: number;
  total_flows: number;
  total_tokens: number;
  reasoning_tokens: number;
  total_cost_usd: number;
  error_count: number;
  total_redactions: number;
  endpoints: EndpointStat[];
  conversations: ConversationStat[];
  io_graph: IoGraphPoint[];
}

export interface LedgerVerificationReport {
  valid: boolean;
  total_records: number;
  verified_records: number;
  head_seq: number;
  head_hash: string;
  signer_key_id: string;
  public_key_hex: string;
  checked_at: string;
  duration_ms: number;
  failures: Array<{
    seq: number;
    segment: string;
    line: number;
    reason: string;
  }>;
}

export interface RemoteSyncResult {
  direction: string;
  backend: string;
  records_synced: number;
  segments_transferred: number;
  head_seq: number;
  head_hash: string;
  verified?: LedgerVerificationReport | null;
}

export interface RemoteStatus {
  read_only: boolean;
  s3_configured: boolean;
  s3_endpoint?: string | null;
  s3_bucket?: string | null;
  s3_region: string;
  s3_prefix: string;
  s3_auto_push_secs: number;
  collector_configured: boolean;
  remote_collector_url?: string | null;
  remote_pull_interval_secs: number;
  last_sync?: RemoteSyncResult | null;
}

export interface Principal {
  subject: string;
  email?: string | null;
  display_name?: string | null;
  role: "admin" | "analyst" | "collector" | "auditor";
  auth_method: string;
  permissions: string[];
}

export interface ColdTierAnchor {
  version: number;
  retired_up_to_seq: number;
  retired_head_hash: string;
  retired_segments: string[];
  cold_backend: string;
  anchored_at: string;
  signer_key_id: string;
  signature: string;
}

export interface RetentionStatus {
  hot_days: number;
  max_hot_records: number;
  compact_interval_secs: number;
  archive_to_s3: boolean;
  prune_archived_segments: boolean;
  s3_ready_for_cold_tier: boolean;
  hot_indexed_records: number;
  local_segment_count: number;
  local_ledger_bytes: number;
  sqlite_index_bytes: number;
  cold_anchor?: ColdTierAnchor | null;
}

export interface CompactionReport {
  executed_at: string;
  hot_rows_pruned: number;
  sqlite_bytes_before: number;
  sqlite_bytes_after: number;
  archived_to_s3: boolean;
  cold_segments_retired: string[];
  cold_anchor?: ColdTierAnchor | null;
  notes: string[];
}

export interface ServerInfo {
  name: string;
  version: string;
  license: string;
  bind_addr?: string;
  otlp_grpc_addr?: string | null;
  total_traces: number;
  head_seq: number;
  head_hash: string;
  signer_key_id: string;
  public_key_hex: string;
  redact_secrets: boolean;
  redact_pii: boolean;
  read_only: boolean;
  config_locked?: boolean;
  auth_enabled: boolean;
  oidc_enabled: boolean;
  oidc_issuer?: string | null;
  principal?: Principal | null;
  proxy_providers: string[];
  pull_sources_count?: number;
  remote_s3_configured: boolean;
  remote_collector_configured: boolean;
}

export type PullSourceKind =
  | "openai_stored_completions"
  | "litellm_logs"
  | "langfuse"
  | "langsmith"
  | "gateway_http"
  | "generic_http";

export interface SanitizedPullSource {
  id: string;
  name: string;
  kind: PullSourceKind;
  enabled: boolean;
  endpoint_url: string;
  auth_header: string;
  auth_scheme: string;
  auth_secret_configured: boolean;
  provider_hint?: string | null;
  trace_id_prefix?: string | null;
  poll_interval_secs: number;
  batch_limit: number;
  allow_insecure_http: boolean;
  extra_headers: Record<string, string>;
}

export interface PullSourceStatusView {
  source_id: string;
  last_poll_at?: string | null;
  last_cursor?: string | null;
  last_pulled_count: number;
  total_pulled: number;
  last_error?: string | null;
}

export interface PullExecutionReport {
  source_id: string;
  source_name: string;
  kind: PullSourceKind;
  fetched_items: number;
  newly_sealed: number;
  duplicates_skipped: number;
  polled_at: string;
  error?: string | null;
}

export interface PullersListResponse {
  sources: SanitizedPullSource[];
  statuses: Record<string, PullSourceStatusView>;
  locked: boolean;
  read_only: boolean;
}

export interface UpsertPullSourceRequest {
  id: string;
  name: string;
  kind: PullSourceKind;
  enabled: boolean;
  endpoint_url: string;
  auth_header: string;
  auth_scheme: string;
  auth_secret?: string;
  clear_auth_secret?: boolean;
  provider_hint?: string | null;
  trace_id_prefix?: string | null;
  poll_interval_secs: number;
  batch_limit: number;
  allow_insecure_http: boolean;
  extra_headers: Record<string, string>;
}

export interface SanitizedAuthSettings {
  enabled: boolean;
  admin_token_configured: boolean;
  collector_token_configured: boolean;
  analyst_token_configured: boolean;
  auditor_token_configured: boolean;
  oidc_issuer?: string | null;
  oidc_audience?: string | null;
  oidc_jwks_uri?: string | null;
  oidc_role_claim: string;
  oidc_admin_groups: string[];
  oidc_collector_groups: string[];
  oidc_analyst_groups: string[];
  oidc_auditor_groups: string[];
  oidc_default_role?: string | null;
  allow_insecure_oidc_http: boolean;
}

export interface SanitizedRemoteSettings {
  s3_endpoint?: string | null;
  s3_bucket?: string | null;
  s3_region: string;
  s3_prefix: string;
  s3_access_key_configured: boolean;
  s3_secret_key_configured: boolean;
  s3_session_token_configured: boolean;
  s3_auto_push_secs: number;
  remote_collector_url?: string | null;
  remote_collector_token_configured: boolean;
  remote_pull_interval_secs: number;
  allow_insecure_http: boolean;
}

export interface RetentionSettings {
  hot_days: number;
  max_hot_records: number;
  compact_interval_secs: number;
  archive_to_s3: boolean;
  prune_archived_segments: boolean;
  allow_local_prune_without_s3: boolean;
}

export interface SanitizedSettings {
  locked: boolean;
  restart_required: boolean;
  running_bind_addr: string;
  running_otlp_grpc_addr?: string | null;
  host: string;
  port: number;
  otlp_grpc_port: number;
  max_body_bytes: number;
  redact_secrets: boolean;
  redact_pii: boolean;
  read_only: boolean;
  cors_origin?: string | null;
  proxy_upstreams: Record<string, string>;
  allowed_proxy_hosts: string[];
  auth: SanitizedAuthSettings;
  remote: SanitizedRemoteSettings;
  retention: RetentionSettings;
  pull_sources: SanitizedPullSource[];
}

export interface SettingsUpdateRequest {
  host?: string;
  port?: number;
  otlp_grpc_port?: number;
  max_body_bytes?: number;
  redact_secrets?: boolean;
  redact_pii?: boolean;
  read_only?: boolean;
  cors_origin?: string;
  proxy_upstreams?: Record<string, string>;
  allowed_proxy_hosts?: string[];
  auth?: {
    enabled?: boolean;
    admin_token?: string;
    clear_admin_token?: boolean;
    collector_token?: string;
    clear_collector_token?: boolean;
    analyst_token?: string;
    clear_analyst_token?: boolean;
    auditor_token?: string;
    clear_auditor_token?: boolean;
    oidc_issuer?: string;
    oidc_audience?: string;
    oidc_jwks_uri?: string;
    oidc_role_claim?: string;
    oidc_admin_groups?: string[];
    oidc_collector_groups?: string[];
    oidc_analyst_groups?: string[];
    oidc_auditor_groups?: string[];
    oidc_default_role?: string;
    allow_insecure_oidc_http?: boolean;
  };
  remote?: {
    s3_endpoint?: string;
    s3_bucket?: string;
    s3_region?: string;
    s3_prefix?: string;
    s3_access_key_id?: string;
    clear_s3_access_key_id?: boolean;
    s3_secret_access_key?: string;
    clear_s3_secret_access_key?: boolean;
    s3_session_token?: string;
    clear_s3_session_token?: boolean;
    s3_auto_push_secs?: number;
    remote_collector_url?: string;
    remote_collector_token?: string;
    clear_remote_collector_token?: boolean;
    remote_pull_interval_secs?: number;
    allow_insecure_http?: boolean;
  };
  retention?: RetentionSettings;
}
