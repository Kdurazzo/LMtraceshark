// Copyright 2026 Ken@Durazzo.us
// SPDX-License-Identifier: Apache-2.0

use crate::api::AppState;
use crate::capture::demo;
use crate::capture::remote_puller::validate_pull_source;
use crate::config::{PullSourceKind, RemotePullSource};
use crate::dissector::{self, CaptureContext};
use crate::filter::{fields, CompiledFilter, FilterValidation};
use crate::model::{FrameStatus, IngestionSource, SealedRecord, TraceSummary};
use crate::security::auth::Principal;
use crate::settings::{
    apply_settings_update, PersistedSettings, SanitizedPullSource, SanitizedSettings,
    SettingsUpdateRequest,
};
use crate::storage::{remote, retention};
use axum::body::Bytes;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::time::Instant;

pub async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, Json(serde_json::json!({ "status": "ok" })))
}

pub async fn readyz(State(state): State<AppState>) -> impl IntoResponse {
    match state.store.count() {
        Ok(total) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "status": "ready",
                "head_seq": state.store.head_seq(),
                "total_traces": total,
                "read_only": state.store.is_read_only()
            })),
        ),
        Err(e) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "status": "unavailable", "error": e.to_string() })),
        ),
    }
}

pub async fn get_auth_me(Extension(principal): Extension<Principal>) -> impl IntoResponse {
    Json(principal)
}

pub async fn get_info(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
) -> impl IntoResponse {
    let total = state.store.count().unwrap_or(0);
    let cfg = state.config.read().await.clone();
    let upstreams: Vec<String> = cfg.proxy_upstreams.keys().cloned().collect();
    Json(serde_json::json!({
        "name": "TraceShark",
        "version": env!("CARGO_PKG_VERSION"),
        "license": "Apache-2.0",
        "bind_addr": state.running.bind_addr,
        "otlp_grpc_addr": state.running.otlp_grpc_addr,
        "total_traces": total,
        "head_seq": state.store.head_seq(),
        "head_hash": state.store.head_hash(),
        "signer_key_id": state.store.signer_key_id(),
        "public_key_hex": state.store.public_key_hex(),
        "redact_secrets": cfg.redact_secrets,
        "redact_pii": cfg.redact_pii,
        "read_only": state.store.is_read_only(),
        "config_locked": cfg.lock_config,
        "auth_enabled": state.auth.is_enabled().await,
        "oidc_enabled": state.auth.oidc_enabled().await,
        "oidc_issuer": state.auth.oidc_issuer().await,
        "principal": principal,
        "proxy_providers": upstreams,
        "pull_sources_count": cfg.pull_sources.len(),
        "remote_s3_configured": cfg.remote.s3_configured(),
        "remote_collector_configured": cfg.remote.collector_configured(),
    }))
}

#[derive(Debug, Deserialize)]
pub struct TraceListQuery {
    pub filter: Option<String>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct TraceListResponse {
    pub items: Vec<TraceSummary>,
    pub total_scanned: usize,
    pub total_matched: usize,
    pub eval_us: u128,
    pub filter: String,
}

pub async fn list_traces(
    State(state): State<AppState>,
    Query(q): Query<TraceListQuery>,
) -> impl IntoResponse {
    let filter_str = q.filter.unwrap_or_default();
    let compiled = match CompiledFilter::compile(&filter_str) {
        Ok(c) => c,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": err.message,
                    "column": err.column
                })),
            )
                .into_response();
        }
    };

    let limit = q.limit.unwrap_or(500).min(5000);
    let offset = q.offset.unwrap_or(0);

    let all = match state.store.list_all(50_000, 0) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };

    let started = Instant::now();
    let total_scanned = all.len();
    let matched: Vec<TraceSummary> = all
        .iter()
        .filter(|rec| compiled.matches(rec))
        .map(TraceSummary::from)
        .collect();
    let eval_us = started.elapsed().as_micros();
    let total_matched = matched.len();
    let items: Vec<TraceSummary> = matched.into_iter().skip(offset).take(limit).collect();

    Json(TraceListResponse {
        items,
        total_scanned,
        total_matched,
        eval_us,
        filter: filter_str,
    })
    .into_response()
}

pub async fn get_trace(
    State(state): State<AppState>,
    Path(seq): Path<u64>,
) -> impl IntoResponse {
    match state.store.get_by_seq(seq) {
        Ok(Some(record)) => Json(record).into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": format!("frame #{} not found", seq) })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub async fn list_flows(State(state): State<AppState>) -> impl IntoResponse {
    match state.store.list_trace_ids(200) {
        Ok(flows) => Json(flows).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Debug, Serialize)]
pub struct FlowDetailResponse {
    pub trace_id: String,
    pub frames: Vec<SealedRecord>,
    pub total_tokens: u64,
    pub reasoning_tokens: u64,
    pub total_latency_ms: u64,
    pub total_cost_usd: f64,
    pub providers: Vec<String>,
    pub models: Vec<String>,
    pub tools_used: Vec<String>,
    pub skills_used: Vec<String>,
}

pub async fn get_flow(
    State(state): State<AppState>,
    Path(trace_id): Path<String>,
) -> impl IntoResponse {
    let frames = match state.store.get_by_trace_id(&trace_id) {
        Ok(f) => f,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };

    if frames.is_empty() {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": format!("trace flow '{}' not found", trace_id) })),
        )
            .into_response();
    }

    let mut total_tokens = 0u64;
    let mut reasoning_tokens = 0u64;
    let mut total_latency_ms = 0u64;
    let mut total_cost_usd = 0.0f64;
    let mut providers = std::collections::BTreeSet::new();
    let mut models = std::collections::BTreeSet::new();
    let mut tools = std::collections::BTreeSet::new();
    let mut skills = std::collections::BTreeSet::new();

    for r in &frames {
        let f = &r.frame;
        total_tokens += f.tokens.total;
        reasoning_tokens += f.tokens.reasoning;
        total_latency_ms += f.latency_ms;
        total_cost_usd += f.cost_usd;
        providers.insert(f.provider.clone());
        models.insert(f.model.clone());
        for t in &f.tool_calls {
            tools.insert(t.name.clone());
        }
        for s in &f.skills {
            skills.insert(s.name.clone());
        }
    }

    Json(FlowDetailResponse {
        trace_id,
        frames,
        total_tokens,
        reasoning_tokens,
        total_latency_ms,
        total_cost_usd,
        providers: providers.into_iter().collect(),
        models: models.into_iter().collect(),
        tools_used: tools.into_iter().collect(),
        skills_used: skills.into_iter().collect(),
    })
    .into_response()
}

#[derive(Debug, Deserialize)]
pub struct ValidateFilterRequest {
    pub filter: String,
}

pub async fn validate_filter(Json(req): Json<ValidateFilterRequest>) -> Json<FilterValidation> {
    Json(CompiledFilter::validate(&req.filter))
}

pub async fn get_fields() -> impl IntoResponse {
    Json(fields::field_catalog())
}

#[derive(Debug, Deserialize)]
pub struct ExportFilteredQuery {
    pub filter: Option<String>,
    pub format: Option<String>,
}

/// Wireshark-style "Export Specified Packets": downloads all cryptographically sealed frames
/// matching the active Display Filter in NDJSON (`.tslog`), JSON, or CSV format.
pub async fn export_filtered(
    State(state): State<AppState>,
    Query(q): Query<ExportFilteredQuery>,
) -> impl IntoResponse {
    let compiled = match CompiledFilter::compile(q.filter.as_deref().unwrap_or("")) {
        Ok(c) => c,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": err.message, "column": err.column })),
            )
                .into_response();
        }
    };

    let all = match state.store.list_all(50_000, 0) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };

    let matched: Vec<&SealedRecord> = all.iter().filter(|r| compiled.matches(r)).collect();
    let fmt = q
        .format
        .unwrap_or_else(|| "ndjson".to_string())
        .to_ascii_lowercase();

    match fmt.as_str() {
        "json" => {
            let body = serde_json::to_string_pretty(&matched).unwrap_or_else(|_| "[]".into());
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "application/json; charset=utf-8"),
                    (
                        header::CONTENT_DISPOSITION,
                        "attachment; filename=\"traceshark-export.json\"",
                    ),
                ],
                body,
            )
                .into_response()
        }
        "csv" => {
            let mut out = String::from(
                "seq,timestamp,trace_id,provider,model,kind,status,latency_ms,tokens_input,tokens_reasoning,tokens_output,tokens_total,cost_usd,agent,tools,skills,redactions,record_hash\n",
            );
            for rec in matched {
                let f = &rec.frame;
                let tools = f
                    .tool_calls
                    .iter()
                    .map(|t| t.name.as_str())
                    .collect::<Vec<_>>()
                    .join("|");
                let skills = f
                    .skills
                    .iter()
                    .map(|s| s.name.as_str())
                    .collect::<Vec<_>>()
                    .join("|");
                out.push_str(&format!(
                    "{},{},{},{},{},{},{},{},{},{},{},{},{:.6},{},{},{},{},{}\n",
                    rec.seq,
                    csv_escape(&f.timestamp.to_rfc3339()),
                    csv_escape(&f.trace_id),
                    csv_escape(&f.provider),
                    csv_escape(&f.model),
                    f.frame_kind.as_str(),
                    f.status.as_str(),
                    f.latency_ms,
                    f.tokens.input,
                    f.tokens.reasoning,
                    f.tokens.output,
                    f.tokens.total,
                    f.cost_usd,
                    csv_escape(&f.agent.agent_name),
                    csv_escape(&tools),
                    csv_escape(&skills),
                    f.redaction_count,
                    rec.record_hash
                ));
            }
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
                    (
                        header::CONTENT_DISPOSITION,
                        "attachment; filename=\"traceshark-export.csv\"",
                    ),
                ],
                out,
            )
                .into_response()
        }
        _ => {
            let mut ndjson = String::new();
            for rec in matched {
                if let Ok(line) = serde_json::to_string(rec) {
                    ndjson.push_str(&line);
                    ndjson.push('\n');
                }
            }
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "application/x-ndjson; charset=utf-8"),
                    (
                        header::CONTENT_DISPOSITION,
                        "attachment; filename=\"traceshark-export.tslog\"",
                    ),
                ],
                ndjson,
            )
                .into_response()
        }
    }
}

fn csv_escape(s: &str) -> String {
    // Neutralize CSV formula injection (Excel / Google Sheets) on untrusted LLM output
    let neutralized = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{}", s)
    } else {
        s.to_string()
    };
    if neutralized.contains(',')
        || neutralized.contains('"')
        || neutralized.contains('\n')
        || neutralized.contains('\r')
    {
        format!("\"{}\"", neutralized.replace('"', "\"\""))
    } else {
        neutralized
    }
}

#[derive(Debug, Deserialize)]
pub struct StatsQuery {
    pub filter: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct EndpointStat {
    pub provider: String,
    pub model: String,
    pub dest_host: String,
    pub frames: u64,
    pub errors: u64,
    pub input_tokens: u64,
    pub reasoning_tokens: u64,
    pub output_tokens: u64,
    pub total_tokens: u64,
    pub avg_latency_ms: u64,
    pub total_cost_usd: f64,
}

#[derive(Debug, Serialize)]
pub struct ConversationStat {
    pub source_agent: String,
    pub target: String,
    pub kind: String,
    pub calls: u64,
    pub tokens: u64,
    pub errors: u64,
}

#[derive(Debug, Serialize)]
pub struct IoGraphPoint {
    pub label: String,
    pub seq_start: u64,
    pub seq_end: u64,
    pub frames: u64,
    pub reasoning_tokens: u64,
    pub other_tokens: u64,
    pub avg_latency_ms: u64,
    pub tool_calls: u64,
}

#[derive(Debug, Serialize)]
pub struct StatsResponse {
    pub total_frames: u64,
    pub total_flows: usize,
    pub total_tokens: u64,
    pub reasoning_tokens: u64,
    pub total_cost_usd: f64,
    pub error_count: u64,
    pub total_redactions: u64,
    pub endpoints: Vec<EndpointStat>,
    pub conversations: Vec<ConversationStat>,
    pub io_graph: Vec<IoGraphPoint>,
}

pub async fn get_stats(
    State(state): State<AppState>,
    Query(q): Query<StatsQuery>,
) -> impl IntoResponse {
    let compiled = match CompiledFilter::compile(q.filter.as_deref().unwrap_or("")) {
        Ok(c) => c,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": err.message, "column": err.column })),
            )
                .into_response();
        }
    };

    let all = match state.store.list_all(50_000, 0) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };

    let matched: Vec<&SealedRecord> = all.iter().filter(|r| compiled.matches(r)).collect();

    let mut flows = std::collections::HashSet::new();
    let mut total_tokens = 0u64;
    let mut reasoning_tokens = 0u64;
    let mut total_cost_usd = 0.0f64;
    let mut error_count = 0u64;
    let mut total_redactions = 0u64;

    #[derive(Default)]
    struct EndpointAccum {
        frames: u64,
        errors: u64,
        input_tokens: u64,
        reasoning_tokens: u64,
        output_tokens: u64,
        total_tokens: u64,
        latency_sum: u64,
        cost_usd: f64,
    }

    let mut ep_map: BTreeMap<(String, String, String), EndpointAccum> = BTreeMap::new();
    let mut conv_map: HashMap<(String, String, String), (u64, u64, u64)> = HashMap::new();

    for rec in &matched {
        let f = &rec.frame;
        flows.insert(f.trace_id.as_str());
        total_tokens += f.tokens.total;
        reasoning_tokens += f.tokens.reasoning;
        total_cost_usd += f.cost_usd;
        total_redactions += f.redaction_count as u64;
        let is_err = f.status == FrameStatus::Error || f.status == FrameStatus::RateLimited;
        if is_err {
            error_count += 1;
        }

        let ep_key = (f.provider.clone(), f.model.clone(), f.dest_host.clone());
        let e = ep_map.entry(ep_key).or_default();
        e.frames += 1;
        if is_err {
            e.errors += 1;
        }
        e.input_tokens += f.tokens.input;
        e.reasoning_tokens += f.tokens.reasoning;
        e.output_tokens += f.tokens.output;
        e.total_tokens += f.tokens.total;
        e.latency_sum += f.latency_ms;
        e.cost_usd += f.cost_usd;

        let agent = if f.agent.agent_name.is_empty() {
            f.source_host.clone()
        } else {
            f.agent.agent_name.clone()
        };

        let c_model = conv_map
            .entry((
                agent.clone(),
                format!("{}:{}", f.provider, f.model),
                "llm".to_string(),
            ))
            .or_insert((0, 0, 0));
        c_model.0 += 1;
        c_model.1 += f.tokens.total;
        if is_err {
            c_model.2 += 1;
        }

        for tc in &f.tool_calls {
            let c_tool = conv_map
                .entry((agent.clone(), tc.name.clone(), "tool".to_string()))
                .or_insert((0, 0, 0));
            c_tool.0 += 1;
            if tc.is_error {
                c_tool.2 += 1;
            }
        }

        for sk in &f.skills {
            let c_skill = conv_map
                .entry((agent.clone(), sk.name.clone(), "skill".to_string()))
                .or_insert((0, 0, 0));
            c_skill.0 += 1;
        }
    }

    let endpoints: Vec<EndpointStat> = ep_map
        .into_iter()
        .map(|((provider, model, dest_host), v)| EndpointStat {
            provider,
            model,
            dest_host,
            frames: v.frames,
            errors: v.errors,
            input_tokens: v.input_tokens,
            reasoning_tokens: v.reasoning_tokens,
            output_tokens: v.output_tokens,
            total_tokens: v.total_tokens,
            avg_latency_ms: v.latency_sum.checked_div(v.frames).unwrap_or(0),
            total_cost_usd: (v.cost_usd * 1_000_000.0).round() / 1_000_000.0,
        })
        .collect();

    let mut conversations: Vec<ConversationStat> = conv_map
        .into_iter()
        .map(|((source_agent, target, kind), v)| ConversationStat {
            source_agent,
            target,
            kind,
            calls: v.0,
            tokens: v.1,
            errors: v.2,
        })
        .collect();
    conversations.sort_by(|a, b| b.calls.cmp(&a.calls).then(b.tokens.cmp(&a.tokens)));

    let mut io_graph = Vec::new();
    if !matched.is_empty() {
        let bucket_size = matched.len().div_ceil(16);
        for chunk in matched.chunks(bucket_size.max(1)) {
            let seq_start = chunk.first().map(|r| r.seq).unwrap_or(0);
            let seq_end = chunk.last().map(|r| r.seq).unwrap_or(0);
            let r_tok: u64 = chunk.iter().map(|r| r.frame.tokens.reasoning).sum();
            let o_tok: u64 = chunk
                .iter()
                .map(|r| r.frame.tokens.input + r.frame.tokens.output)
                .sum();
            let lat_sum: u64 = chunk.iter().map(|r| r.frame.latency_ms).sum();
            let tools: u64 = chunk.iter().map(|r| r.frame.tool_calls.len() as u64).sum();
            let label = if seq_start == seq_end {
                format!("#{}", seq_start)
            } else {
                format!("#{}-{}", seq_start, seq_end)
            };
            io_graph.push(IoGraphPoint {
                label,
                seq_start,
                seq_end,
                frames: chunk.len() as u64,
                reasoning_tokens: r_tok,
                other_tokens: o_tok,
                avg_latency_ms: lat_sum / (chunk.len() as u64).max(1),
                tool_calls: tools,
            });
        }
    }

    Json(StatsResponse {
        total_frames: matched.len() as u64,
        total_flows: flows.len(),
        total_tokens,
        reasoning_tokens,
        total_cost_usd: (total_cost_usd * 1_000_000.0).round() / 1_000_000.0,
        error_count,
        total_redactions,
        endpoints,
        conversations,
        io_graph,
    })
    .into_response()
}

pub async fn verify_ledger(State(state): State<AppState>) -> impl IntoResponse {
    match state.store.verify_ledger() {
        Ok(report) => Json(report).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

/// Expose public Ed25519 verifying key + head anchor so remote local analyzers can pin & verify.
pub async fn get_ledger_pubkey(State(state): State<AppState>) -> impl IntoResponse {
    Json(serde_json::json!({
        "signer_key_id": state.store.signer_key_id(),
        "public_key_hex": state.store.public_key_hex(),
        "head_seq": state.store.head_seq(),
        "head_hash": state.store.head_hash(),
    }))
}

#[derive(Debug, Deserialize)]
pub struct LedgerExportQuery {
    pub from_seq: Option<u64>,
    pub limit: Option<usize>,
}

/// Stream ordered `SealedRecord`s for cryptographically verified remote-to-local mirroring.
pub async fn export_ledger_range(
    State(state): State<AppState>,
    Query(q): Query<LedgerExportQuery>,
) -> impl IntoResponse {
    let from_seq = q.from_seq.unwrap_or(1).max(1);
    let limit = q.limit.unwrap_or(500).min(2000);
    match state.store.read_ledger_range(from_seq, limit) {
        Ok(records) => Json(records).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

/// Report remote S3 / remote collector configuration and last sync summary (never exposes secrets).
pub async fn get_remote_status(State(state): State<AppState>) -> impl IntoResponse {
    let r = state.config.read().await.remote.clone();
    let last = state
        .last_remote_sync
        .lock()
        .ok()
        .and_then(|g| g.clone());
    Json(serde_json::json!({
        "read_only": state.store.is_read_only(),
        "s3_configured": r.s3_configured(),
        "s3_endpoint": r.s3_endpoint,
        "s3_bucket": r.s3_bucket,
        "s3_region": r.s3_region,
        "s3_prefix": r.s3_prefix,
        "s3_auto_push_secs": r.s3_auto_push_secs,
        "collector_configured": r.collector_configured(),
        "remote_collector_url": r.remote_collector_url,
        "remote_pull_interval_secs": r.remote_pull_interval_secs,
        "last_sync": last,
    }))
}

pub async fn trigger_remote_push(State(state): State<AppState>) -> impl IntoResponse {
    let remote_cfg = state.config.read().await.remote.clone();
    match remote::push_to_s3(&state.http_client, &state.store, &remote_cfg).await {
        Ok(res) => {
            if let Ok(mut guard) = state.last_remote_sync.lock() {
                *guard = Some(res.clone());
            }
            (StatusCode::OK, Json(res)).into_response()
        }
        Err(msg) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize, Default)]
pub struct PullRequestBody {
    pub source: Option<String>,
}

pub async fn trigger_remote_pull(
    State(state): State<AppState>,
    body: Option<Json<PullRequestBody>>,
) -> impl IntoResponse {
    let preferred = body
        .and_then(|b| b.0.source)
        .unwrap_or_default()
        .to_ascii_lowercase();
    let remote_cfg = state.config.read().await.remote.clone();

    let result = if preferred == "s3"
        || (preferred.is_empty() && remote_cfg.s3_configured() && !remote_cfg.collector_configured())
    {
        remote::pull_from_s3(&state.http_client, &state.store, &remote_cfg).await
    } else if remote_cfg.collector_configured() {
        remote::pull_from_collector(&state.http_client, &state.store, &remote_cfg).await
    } else {
        Err("No remote storage configured. Set TRACESHARK_REMOTE_COLLECTOR_URL or TRACESHARK_S3_* variables.".to_string())
    };

    match result {
        Ok(res) => {
            if let Ok(mut guard) = state.last_remote_sync.lock() {
                *guard = Some(res.clone());
            }
            (StatusCode::OK, Json(res)).into_response()
        }
        Err(msg) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response(),
    }
}

pub async fn get_retention_status(State(state): State<AppState>) -> impl IntoResponse {
    let (ret_cfg, rem_cfg) = {
        let cfg = state.config.read().await;
        (cfg.retention.clone(), cfg.remote.clone())
    };
    match retention::get_retention_status(&state.store, &ret_cfg, &rem_cfg) {
        Ok(status) => {
            let last = state.last_compaction.lock().ok().and_then(|g| g.clone());
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "status": status,
                    "last_compaction": last
                })),
            )
                .into_response()
        }
        Err(msg) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response(),
    }
}

pub async fn trigger_retention_compact(State(state): State<AppState>) -> impl IntoResponse {
    let (ret_cfg, rem_cfg) = {
        let cfg = state.config.read().await;
        (cfg.retention.clone(), cfg.remote.clone())
    };
    match retention::run_compaction(&state.http_client, &state.store, &ret_cfg, &rem_cfg).await {
        Ok(report) => {
            if let Ok(mut guard) = state.last_compaction.lock() {
                *guard = Some(report.clone());
            }
            (StatusCode::OK, Json(report)).into_response()
        }
        Err(msg) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct IngestQuery {
    pub provider: Option<String>,
    pub trace_id: Option<String>,
    pub agent: Option<String>,
    pub source_host: Option<String>,
}

pub async fn ingest_traces(
    State(state): State<AppState>,
    Query(q): Query<IngestQuery>,
    body: Bytes,
) -> impl IntoResponse {
    if state.store.is_read_only() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "read_only_mode",
                "message": "Local analyzer is in read-only mode; use remote pull to mirror remote logs"
            })),
        )
            .into_response();
    }

    let text = match std::str::from_utf8(&body) {
        Ok(s) => s,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "request body must be valid UTF-8 JSON or NDJSON" })),
            )
                .into_response();
        }
    };

    let ctx = CaptureContext {
        ingestion_source: IngestionSource::Import,
        source_host: q.source_host.unwrap_or_else(|| "ingest-api".to_string()),
        provider_hint: q.provider,
        trace_id_hint: q.trace_id,
        agent_name_hint: q.agent,
        ..CaptureContext::default()
    };

    let frames = match dissector::dissect_text_batch(text, &ctx) {
        Ok(f) => f,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": e })),
            )
                .into_response();
        }
    };

    let mut sealed_seqs = Vec::with_capacity(frames.len());
    for frame in frames {
        match state.store.append_frame(frame) {
            Ok(rec) => sealed_seqs.push(rec.seq),
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "error": e.to_string() })),
                )
                    .into_response();
            }
        }
    }

    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "ingested": sealed_seqs.len(),
            "seqs": sealed_seqs,
            "head_hash": state.store.head_hash()
        })),
    )
        .into_response()
}

pub async fn ingest_otlp(
    State(state): State<AppState>,
    Json(payload): Json<serde_json::Value>,
) -> impl IntoResponse {
    if state.store.is_read_only() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "read_only_mode" })),
        )
            .into_response();
    }

    let ctx = CaptureContext {
        ingestion_source: IngestionSource::Otlp,
        ..CaptureContext::default()
    };
    let frames = match dissector::dissect_json(&payload, &ctx) {
        Ok(f) => f,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": e })),
            )
                .into_response();
        }
    };

    let mut count = 0usize;
    for frame in frames {
        if let Err(e) = state.store.append_frame(frame) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": e.to_string() })),
            )
                .into_response();
        }
        count += 1;
    }

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "partialSuccess": {},
            "traceshark_ingested": count
        })),
    )
        .into_response()
}

pub async fn seed_demo(State(state): State<AppState>) -> impl IntoResponse {
    if state.store.is_read_only() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "read_only_mode" })),
        )
            .into_response();
    }

    let frames = demo::generate_demo_frames();
    let mut seqs = Vec::with_capacity(frames.len());
    for f in frames {
        match state.store.append_frame(f) {
            Ok(rec) => seqs.push(rec.seq),
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "error": e.to_string() })),
                )
                    .into_response();
            }
        }
    }

    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "seeded": seqs.len(),
            "seqs": seqs,
            "head_hash": state.store.head_hash()
        })),
    )
        .into_response()
}

/// Return full sanitized runtime configuration (never exposes secrets or tokens).
pub async fn get_settings(State(state): State<AppState>) -> impl IntoResponse {
    let cfg = state.config.read().await;
    Json(SanitizedSettings::from_config(&cfg, &state.running)).into_response()
}

/// Validate, persist (`<data_dir>/settings.json` mode `0600`), and live hot-reload settings.
pub async fn update_settings(
    State(state): State<AppState>,
    Json(req): Json<SettingsUpdateRequest>,
) -> impl IntoResponse {
    let mut cfg = state.config.write().await;
    if cfg.lock_config {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "config_locked",
                "message": "Configuration is locked (--lock-config / TRACESHARK_LOCK_CONFIG=true)"
            })),
        )
            .into_response();
    }

    let next = match apply_settings_update(&cfg, req) {
        Ok(n) => n,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": msg })),
            )
                .into_response();
        }
    };

    if let Err(msg) = PersistedSettings::from_config(&next).save(&next.data_dir) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response();
    }

    *cfg = next.clone();
    let sanitized = SanitizedSettings::from_config(&cfg, &state.running);
    drop(cfg);

    // Hot-reload live AuthEngine (RBAC/OIDC toggle & credentials) and pre-seal redaction flags
    state.auth.reload(next.auth).await;
    state
        .store
        .set_redaction(next.redact_secrets, next.redact_pii);

    (StatusCode::OK, Json(sanitized)).into_response()
}

/// List configured direct LLM remote pull sources (sanitized) along with live cursor/poll status.
pub async fn list_pullers(State(state): State<AppState>) -> impl IntoResponse {
    let cfg = state.config.read().await;
    let sources: Vec<SanitizedPullSource> = cfg
        .pull_sources
        .iter()
        .map(SanitizedPullSource::from_source)
        .collect();
    let statuses = state.puller.statuses();
    Json(serde_json::json!({
        "sources": sources,
        "statuses": statuses,
        "locked": cfg.lock_config,
        "read_only": state.store.is_read_only()
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
pub struct UpsertPullSourceRequest {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub kind: PullSourceKind,
    #[serde(default = "default_true_flag")]
    pub enabled: bool,
    pub endpoint_url: String,
    #[serde(default = "default_auth_header_name")]
    pub auth_header: String,
    #[serde(default = "default_auth_scheme_name")]
    pub auth_scheme: String,
    pub auth_secret: Option<String>,
    #[serde(default)]
    pub clear_auth_secret: bool,
    pub provider_hint: Option<String>,
    pub trace_id_prefix: Option<String>,
    #[serde(default)]
    pub poll_interval_secs: u64,
    #[serde(default = "default_pull_batch_limit")]
    pub batch_limit: usize,
    #[serde(default)]
    pub allow_insecure_http: bool,
    #[serde(default)]
    pub extra_headers: BTreeMap<String, String>,
}

fn default_true_flag() -> bool {
    true
}
fn default_auth_header_name() -> String {
    "Authorization".to_string()
}
fn default_auth_scheme_name() -> String {
    "Bearer".to_string()
}
fn default_pull_batch_limit() -> usize {
    50
}

/// Create or update a direct LLM remote pull source and persist to `settings.json`.
pub async fn upsert_puller(
    State(state): State<AppState>,
    Json(req): Json<UpsertPullSourceRequest>,
) -> impl IntoResponse {
    let mut cfg = state.config.write().await;
    if cfg.lock_config {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "config_locked",
                "message": "Configuration is locked (--lock-config / TRACESHARK_LOCK_CONFIG=true)"
            })),
        )
            .into_response();
    }

    let trimmed_id = req.id.trim().to_string();
    let existing_pos = cfg.pull_sources.iter().position(|s| s.id == trimmed_id);
    if existing_pos.is_none() && cfg.pull_sources.len() >= 64 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "maximum of 64 pull sources reached" })),
        )
            .into_response();
    }

    let existing_secret = existing_pos.and_then(|pos| cfg.pull_sources[pos].auth_secret.clone());

    let resolved_secret = if req.clear_auth_secret {
        None
    } else if let Some(sec) = req.auth_secret.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(sec.to_string())
    } else {
        existing_secret
    };

    let cleaned_extra_headers: BTreeMap<String, String> = req
        .extra_headers
        .into_iter()
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .filter(|(k, _)| !k.is_empty())
        .collect();

    let src = RemotePullSource {
        id: trimmed_id,
        name: req.name.trim().to_string(),
        kind: req.kind,
        enabled: req.enabled,
        endpoint_url: req.endpoint_url.trim().to_string(),
        auth_header: req.auth_header.trim().to_string(),
        auth_scheme: req.auth_scheme.trim().to_string(),
        auth_secret: resolved_secret,
        provider_hint: req
            .provider_hint
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        trace_id_prefix: req
            .trace_id_prefix
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        poll_interval_secs: req.poll_interval_secs,
        batch_limit: req.batch_limit,
        allow_insecure_http: req.allow_insecure_http,
        extra_headers: cleaned_extra_headers,
    };

    if let Err(msg) = validate_pull_source(&src) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response();
    }

    let mut next_sources = cfg.pull_sources.clone();
    if let Some(pos) = existing_pos {
        next_sources[pos] = src.clone();
    } else {
        next_sources.push(src.clone());
    }

    let mut next_cfg = cfg.clone();
    next_cfg.pull_sources = next_sources;
    if let Err(msg) = PersistedSettings::from_config(&next_cfg).save(&next_cfg.data_dir) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response();
    }
    *cfg = next_cfg;

    (StatusCode::OK, Json(SanitizedPullSource::from_source(&src))).into_response()
}

/// Remove a configured direct LLM remote pull source and persist `settings.json`.
pub async fn delete_puller(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let mut cfg = state.config.write().await;
    if cfg.lock_config {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "config_locked",
                "message": "Configuration is locked (--lock-config / TRACESHARK_LOCK_CONFIG=true)"
            })),
        )
            .into_response();
    }

    let before = cfg.pull_sources.len();
    let mut next_cfg = cfg.clone();
    next_cfg.pull_sources.retain(|s| s.id != id);
    if next_cfg.pull_sources.len() == before {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": format!("pull source '{}' not found", id) })),
        )
            .into_response();
    }

    if let Err(msg) = PersistedSettings::from_config(&next_cfg).save(&next_cfg.data_dir) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response();
    }
    *cfg = next_cfg;
    state.puller.remove_state(&id);

    (StatusCode::OK, Json(serde_json::json!({ "deleted": id }))).into_response()
}

/// Immediately execute one outbound pull cycle against a specific configured LLM source.
pub async fn poll_puller(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let src = {
        let cfg = state.config.read().await;
        cfg.pull_sources.iter().find(|s| s.id == id).cloned()
    };
    let Some(src) = src else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": format!("pull source '{}' not found", id) })),
        )
            .into_response();
    };

    let report = state
        .puller
        .poll_source(&state.http_client, &state.store, &src)
        .await;
    (StatusCode::OK, Json(report)).into_response()
}

/// Immediately poll all enabled direct LLM remote pull sources.
pub async fn poll_all_pullers(State(state): State<AppState>) -> impl IntoResponse {
    let sources: Vec<RemotePullSource> = {
        let cfg = state.config.read().await;
        cfg.pull_sources
            .iter()
            .filter(|s| s.enabled)
            .cloned()
            .collect()
    };
    let mut reports = Vec::with_capacity(sources.len());
    for src in &sources {
        reports.push(
            state
                .puller
                .poll_source(&state.http_client, &state.store, src)
                .await,
        );
    }
    (StatusCode::OK, Json(serde_json::json!({ "reports": reports }))).into_response()
}
