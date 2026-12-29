// Copyright 2026 TraceShark Contributors
// SPDX-License-Identifier: Apache-2.0

use crate::api::AppState;
use crate::capture::demo;
use crate::dissector::{self, CaptureContext};
use crate::filter::{fields, CompiledFilter, FilterValidation};
use crate::model::{FrameStatus, IngestionSource, SealedRecord, TraceSummary};
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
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
                "total_traces": total
            })),
        ),
        Err(e) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "status": "unavailable", "error": e.to_string() })),
        ),
    }
}

pub async fn get_info(State(state): State<AppState>) -> impl IntoResponse {
    let total = state.store.count().unwrap_or(0);
    let upstreams: Vec<String> = state.config.proxy_upstreams.keys().cloned().collect();
    Json(serde_json::json!({
        "name": "TraceShark",
        "version": env!("CARGO_PKG_VERSION"),
        "license": "Apache-2.0",
        "total_traces": total,
        "head_seq": state.store.head_seq(),
        "head_hash": state.store.head_hash(),
        "signer_key_id": state.store.signer_key_id(),
        "public_key_hex": state.store.public_key_hex(),
        "redact_secrets": state.config.redact_secrets,
        "auth_enabled": state.config.api_token.is_some(),
        "proxy_providers": upstreams,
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

        // Agent -> Model conversation
        let c_model = conv_map
            .entry((agent.clone(), format!("{}:{}", f.provider, f.model), "llm".to_string()))
            .or_insert((0, 0, 0));
        c_model.0 += 1;
        c_model.1 += f.tokens.total;
        if is_err {
            c_model.2 += 1;
        }

        // Agent -> Tool conversations
        for tc in &f.tool_calls {
            let c_tool = conv_map
                .entry((agent.clone(), tc.name.clone(), "tool".to_string()))
                .or_insert((0, 0, 0));
            c_tool.0 += 1;
            if tc.is_error {
                c_tool.2 += 1;
            }
        }

        // Agent -> Skill conversations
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

    // Build Wireshark-style I/O graph buckets (up to 16 evenly distributed buckets)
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
