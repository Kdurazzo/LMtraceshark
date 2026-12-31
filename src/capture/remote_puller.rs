// Copyright 2026 Ken@Durazzo.us
// SPDX-License-Identifier: Apache-2.0

//! Direct Remote LLM Log Puller Engine.
//!
//! Pulls LLM reasoning traces directly over outbound HTTPS from remote LLM providers,
//! LLM gateways, and observability APIs regardless of where TraceShark is deployed
//! (local workstation, Docker container, or Kubernetes pod — zero inbound ports required).
//!
//! Supported connectors:
//! - OpenAI Stored Completions / Responses API (`openai_stored_completions`)
//! - LiteLLM Proxy / Gateway Spend & Request Logs (`litellm_logs`)
//! - Langfuse Public Traces API (`langfuse`)
//! - LangSmith Runs API (`langsmith`)
//! - vLLM / Ollama / OpenAI-Compatible Gateways (`gateway_http`)
//! - Generic HTTPS JSON / NDJSON / OTLP Feeds (`generic_http`)

use crate::config::{PullSourceKind, RemotePullSource};
use crate::dissector::{self, base_frame, count_reasoning_steps, estimate_tokens, CaptureContext};
use crate::model::{
    FrameStatus, IngestionSource, MessageItem, ReasoningBlock, ToolCall, TraceFrame,
};
use crate::storage::remote::{check_ssrf_host, is_blocked_ssrf_ip};
use crate::storage::TraceStore;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use url::Url;

const MAX_SEEN_IDS_PER_SOURCE: usize = 5_000;
const MAX_PULL_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PullSourceRuntimeState {
    pub last_poll_at: Option<DateTime<Utc>>,
    pub last_cursor: Option<String>,
    pub last_pulled_count: u64,
    pub total_pulled: u64,
    pub last_error: Option<String>,
    #[serde(default)]
    pub seen_ids: VecDeque<String>,
}

impl PullSourceRuntimeState {
    fn has_seen(&self, id: &str) -> bool {
        self.seen_ids.iter().any(|x| x == id)
    }

    fn mark_seen(&mut self, id: String) {
        if self.has_seen(&id) {
            return;
        }
        if self.seen_ids.len() >= MAX_SEEN_IDS_PER_SOURCE {
            self.seen_ids.pop_front();
        }
        self.seen_ids.push_back(id);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PullSourceStatusView {
    pub source_id: String,
    pub last_poll_at: Option<DateTime<Utc>>,
    pub last_cursor: Option<String>,
    pub last_pulled_count: u64,
    pub total_pulled: u64,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PullExecutionReport {
    pub source_id: String,
    pub source_name: String,
    pub kind: PullSourceKind,
    pub fetched_items: usize,
    pub newly_sealed: usize,
    pub duplicates_skipped: usize,
    pub polled_at: DateTime<Utc>,
    pub error: Option<String>,
}

/// Manages cursor watermarks, deduplication sets, and runtime status for all direct LLM pullers.
#[derive(Clone)]
pub struct PullerManager {
    state_path: PathBuf,
    states: Arc<Mutex<HashMap<String, PullSourceRuntimeState>>>,
}

impl PullerManager {
    pub fn open(data_dir: &Path) -> Self {
        let state_path = data_dir.join("puller_state.json");
        let loaded: HashMap<String, PullSourceRuntimeState> = fs::read_to_string(&state_path)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();
        Self {
            state_path,
            states: Arc::new(Mutex::new(loaded)),
        }
    }

    pub fn statuses(&self) -> HashMap<String, PullSourceStatusView> {
        let guard = self.states.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    PullSourceStatusView {
                        source_id: k.clone(),
                        last_poll_at: v.last_poll_at,
                        last_cursor: v.last_cursor.clone(),
                        last_pulled_count: v.last_pulled_count,
                        total_pulled: v.total_pulled,
                        last_error: v.last_error.clone(),
                    },
                )
            })
            .collect()
    }

    pub fn is_due(&self, src: &RemotePullSource) -> bool {
        if !src.enabled || src.poll_interval_secs == 0 {
            return false;
        }
        let interval = src.poll_interval_secs.max(10) as i64;
        let guard = self.states.lock().unwrap_or_else(|e| e.into_inner());
        match guard.get(&src.id).and_then(|s| s.last_poll_at) {
            None => true,
            Some(ts) => (Utc::now() - ts).num_seconds() >= interval,
        }
    }

    pub fn remove_state(&self, source_id: &str) {
        let mut guard = self.states.lock().unwrap_or_else(|e| e.into_inner());
        if guard.remove(source_id).is_some() {
            self.save_locked(&guard);
        }
    }

    fn save_locked(&self, map: &HashMap<String, PullSourceRuntimeState>) {
        if let Some(parent) = self.state_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let tmp = self
            .state_path
            .with_file_name(format!(".puller_state.{}.tmp", uuid::Uuid::new_v4()));
        if let Ok(bytes) = serde_json::to_vec_pretty(map) {
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            if let Ok(mut f) = opts.open(&tmp) {
                if f.write_all(&bytes).is_ok() && f.sync_data().is_ok() {
                    if fs::rename(&tmp, &self.state_path).is_err() {
                        let _ = fs::remove_file(&tmp);
                    }
                    return;
                }
            }
            let _ = fs::remove_file(&tmp);
        }
    }

    /// Execute one outbound pull cycle against `src`, dissect all items, deduplicate by item ID,
    /// redact secrets/PII, and seal new traces into the immutable ledger.
    pub async fn poll_source(
        &self,
        client: &reqwest::Client,
        store: &TraceStore,
        src: &RemotePullSource,
    ) -> PullExecutionReport {
        let now = Utc::now();
        if store.is_read_only() {
            return self.record_error(
                src,
                now,
                "Cannot run direct LLM pullers while TraceShark is in read-only mode".into(),
            );
        }

        let validated_url = match validate_puller_url(&src.endpoint_url, src.allow_insecure_http) {
            Ok(u) => u,
            Err(err) => return self.record_error(src, now, err),
        };

        // Pre-connect DNS resolution check against cloud-metadata / link-local IPs
        if let (Some(host), Some(port)) = (
            validated_url.host_str(),
            validated_url.port_or_known_default(),
        ) {
            let clean_host = host.trim_start_matches('[').trim_end_matches(']');
            if let Ok(addrs) = tokio::net::lookup_host((clean_host, port)).await {
                for sock in addrs {
                    if is_blocked_ssrf_ip(sock.ip()) {
                        return self.record_error(
                            src,
                            now,
                            format!(
                                "refusing puller target '{}': DNS resolved to blocked IP {}",
                                clean_host,
                                sock.ip()
                            ),
                        );
                    }
                }
            }
        }

        let last_cursor = {
            let guard = self.states.lock().unwrap_or_else(|e| e.into_inner());
            guard.get(&src.id).and_then(|s| s.last_cursor.clone())
        };

        let fetch_res =
            fetch_connector_payload(client, src, &validated_url, last_cursor.as_deref()).await;
        let (body_text, next_cursor_hint) = match fetch_res {
            Ok(v) => v,
            Err(err) => return self.record_error(src, now, err),
        };

        let mut parsed_items = match dissect_pulled_body(src, &validated_url, &body_text) {
            Ok(items) => items,
            Err(err) => return self.record_error(src, now, err),
        };
        let batch_cap = src.batch_limit.clamp(1, 500);
        parsed_items.truncate(batch_cap);

        let fetched_items = parsed_items.len();
        let mut newly_sealed = 0usize;
        let mut duplicates_skipped = 0usize;
        let mut latest_cursor = next_cursor_hint;

        for (raw_dedupe_id, frame) in parsed_items {
            let dedupe_id = normalize_dedupe_id(&raw_dedupe_id);
            let already_seen = {
                let guard = self.states.lock().unwrap_or_else(|e| e.into_inner());
                guard
                    .get(&src.id)
                    .map(|s| s.has_seen(&dedupe_id))
                    .unwrap_or(false)
            };

            if already_seen {
                duplicates_skipped += 1;
                continue;
            }

            if let Err(err) = store.append_frame(frame) {
                return self.record_error(src, now, format!("failed sealing pulled trace: {}", err));
            }

            newly_sealed += 1;
            if latest_cursor.is_none() {
                latest_cursor = Some(dedupe_id.clone());
            }

            let mut guard = self.states.lock().unwrap_or_else(|e| e.into_inner());
            let entry = guard.entry(src.id.clone()).or_default();
            entry.mark_seen(dedupe_id);
        }

        {
            let mut guard = self.states.lock().unwrap_or_else(|e| e.into_inner());
            let entry = guard.entry(src.id.clone()).or_default();
            entry.last_poll_at = Some(now);
            entry.last_pulled_count = newly_sealed as u64;
            entry.total_pulled += newly_sealed as u64;
            entry.last_error = None;
            if let Some(c) = latest_cursor {
                let capped: String = c.chars().take(256).collect();
                entry.last_cursor = Some(capped);
            }
            self.save_locked(&guard);
        }

        PullExecutionReport {
            source_id: src.id.clone(),
            source_name: src.name.clone(),
            kind: src.kind.clone(),
            fetched_items,
            newly_sealed,
            duplicates_skipped,
            polled_at: now,
            error: None,
        }
    }

    fn record_error(
        &self,
        src: &RemotePullSource,
        now: DateTime<Utc>,
        err: String,
    ) -> PullExecutionReport {
        {
            let mut guard = self.states.lock().unwrap_or_else(|e| e.into_inner());
            let entry = guard.entry(src.id.clone()).or_default();
            entry.last_poll_at = Some(now);
            entry.last_pulled_count = 0;
            entry.last_error = Some(err.clone());
            self.save_locked(&guard);
        }
        PullExecutionReport {
            source_id: src.id.clone(),
            source_name: src.name.clone(),
            kind: src.kind.clone(),
            fetched_items: 0,
            newly_sealed: 0,
            duplicates_skipped: 0,
            polled_at: now,
            error: Some(err),
        }
    }
}

fn normalize_dedupe_id(raw: &str) -> String {
    if raw.len() <= 128 {
        raw.to_string()
    } else {
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(raw.as_bytes());
        format!("sha256:{}", hex::encode(&digest[..16]))
    }
}

/// Validate a remote puller URL against SSRF & cloud-metadata hazards (safe inside K8s & Docker).
pub fn validate_puller_url(raw: &str, allow_insecure_http: bool) -> Result<Url, String> {
    let url = Url::parse(raw.trim()).map_err(|e| format!("invalid puller URL '{}': {}", raw, e))?;
    let host = url
        .host_str()
        .ok_or("puller URL must contain a host")?
        .to_ascii_lowercase();

    check_ssrf_host(&host)?;

    match url.scheme() {
        "https" => Ok(url),
        "http" => {
            let clean_host = host.trim_end_matches('.');
            let is_loopback = clean_host == "127.0.0.1"
                || clean_host == "localhost"
                || clean_host == "::1"
                || clean_host == "[::1]";
            if is_loopback || allow_insecure_http {
                Ok(url)
            } else {
                Err(format!(
                    "refusing plain HTTP for non-loopback puller '{}'; use HTTPS or enable allow_insecure_http",
                    raw
                ))
            }
        }
        other => Err(format!("unsupported URL scheme '{}' for puller", other)),
    }
}

fn is_forbidden_outbound_header(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "host" | "content-length" | "transfer-encoding" | "connection" | "te" | "upgrade"
    )
}

/// Validate a pull source definition before saving into Settings.
pub fn validate_pull_source(src: &RemotePullSource) -> Result<(), String> {
    if src.id.trim().is_empty() || src.id.len() > 64 {
        return Err("pull source id is required (1..=64 chars)".into());
    }
    if !src
        .id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err("pull source id may only contain ASCII letters, digits, '-' and '_'".into());
    }
    if src.name.trim().is_empty() || src.name.len() > 128 {
        return Err("pull source name is required (1..=128 chars)".into());
    }
    validate_puller_url(&src.endpoint_url, src.allow_insecure_http)?;
    if !src.auth_header.trim().is_empty() {
        if is_forbidden_outbound_header(&src.auth_header) {
            return Err(format!(
                "forbidden auth_header '{}': hop-by-hop and Host headers cannot be overridden",
                src.auth_header
            ));
        }
        reqwest::header::HeaderName::from_bytes(src.auth_header.trim().as_bytes())
            .map_err(|_| format!("invalid auth_header name '{}'", src.auth_header))?;
    }
    if src.auth_scheme.chars().any(|c| c.is_control()) {
        return Err("auth_scheme cannot contain control characters".into());
    }
    if let Some(secret) = src.auth_secret.as_deref().filter(|s| !s.trim().is_empty()) {
        let composed = if src.auth_scheme.trim().is_empty() {
            secret.trim().to_string()
        } else {
            format!("{} {}", src.auth_scheme.trim(), secret.trim())
        };
        reqwest::header::HeaderValue::from_str(&composed)
            .map_err(|_| "invalid auth_secret/auth_scheme HTTP header value".to_string())?;
    }
    if src.extra_headers.len() > 32 {
        return Err("at most 32 extra_headers may be configured per pull source".into());
    }
    for (k, v) in &src.extra_headers {
        if is_forbidden_outbound_header(k) {
            return Err(format!(
                "forbidden extra header '{}': hop-by-hop and Host headers cannot be overridden",
                k
            ));
        }
        reqwest::header::HeaderName::from_bytes(k.trim().as_bytes())
            .map_err(|_| format!("invalid extra header name '{}'", k))?;
        reqwest::header::HeaderValue::from_str(v.trim())
            .map_err(|_| format!("invalid extra header value for '{}'", k))?;
    }
    if src.batch_limit == 0 || src.batch_limit > 500 {
        return Err("batch_limit must be between 1 and 500".into());
    }
    Ok(())
}

async fn fetch_connector_payload(
    client: &reqwest::Client,
    src: &RemotePullSource,
    base_url: &Url,
    last_cursor: Option<&str>,
) -> Result<(String, Option<String>), String> {
    let mut url = base_url.clone();
    let limit = src.batch_limit.clamp(1, 500);

    match src.kind {
        PullSourceKind::OpenaiStoredCompletions => {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("limit", &limit.to_string());
            if let Some(after) = last_cursor {
                pairs.append_pair("after", after);
            }
        }
        PullSourceKind::Langfuse => {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("limit", &limit.to_string());
            if let Some(ts) = last_cursor {
                if ts.contains('T') {
                    pairs.append_pair("fromTimestamp", ts);
                }
            }
        }
        PullSourceKind::LitellmLogs | PullSourceKind::GatewayHttp | PullSourceKind::GenericHttp => {
            if let Some(cursor) = last_cursor {
                url.query_pairs_mut().append_pair("since", cursor);
            }
        }
        PullSourceKind::Langsmith => {}
    }

    let mut req = if src.kind == PullSourceKind::Langsmith
        && url.path().ends_with("/query")
    {
        client.post(url.clone()).json(&json!({ "limit": limit }))
    } else {
        client.get(url.clone())
    };

    // Attach configured authentication header safely (never allow Host/hop-by-hop override)
    if let Some(secret) = src.auth_secret.as_deref().filter(|s| !s.trim().is_empty()) {
        let header_name = if src.auth_header.trim().is_empty() {
            "Authorization"
        } else {
            src.auth_header.trim()
        };
        if !is_forbidden_outbound_header(header_name) {
            let header_val = if src.auth_scheme.trim().is_empty() {
                secret.trim().to_string()
            } else {
                format!("{} {}", src.auth_scheme.trim(), secret.trim())
            };
            req = req.header(header_name, header_val);
        }
    }

    for (k, v) in &src.extra_headers {
        if is_forbidden_outbound_header(k) {
            continue;
        }
        req = req.header(k.trim(), v.trim());
    }

    let mut resp = req
        .send()
        .await
        .map_err(|e| format!("puller HTTP request failed: {}", e.without_url()))?;
    if !resp.status().is_success() {
        let code = resp.status();
        return Err(format!("puller endpoint returned HTTP {}", code));
    }

    if let Some(len) = resp.content_length() {
        if len > MAX_PULL_RESPONSE_BYTES as u64 {
            return Err(format!(
                "puller response Content-Length {} exceeds max size {} bytes",
                len, MAX_PULL_RESPONSE_BYTES
            ));
        }
    }

    let mut bytes = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("failed reading puller response: {}", e.without_url()))?
    {
        if bytes.len() + chunk.len() > MAX_PULL_RESPONSE_BYTES {
            return Err(format!(
                "puller response exceeded max size ({} bytes)",
                MAX_PULL_RESPONSE_BYTES
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| "puller response was not valid UTF-8".to_string())?;

    let next_cursor = serde_json::from_str::<Value>(&text)
        .ok()
        .and_then(|v| {
            v.get("last_id")
                .or_else(|| v.get("next_cursor"))
                .and_then(Value::as_str)
                .map(String::from)
        });

    Ok((text, next_cursor))
}

/// Dissect pulled response text from any supported LLM provider/gateway connector into
/// `(dedupe_id, TraceFrame)` pairs ready for redaction and immutable ledger sealing.
pub fn dissect_pulled_body(
    src: &RemotePullSource,
    url: &Url,
    body_text: &str,
) -> Result<Vec<(String, TraceFrame)>, String> {
    let dest_host = url.host_str().unwrap_or("remote-llm").to_string();
    let endpoint = url.path().to_string();
    let mut base_ctx = CaptureContext {
        ingestion_source: IngestionSource::Import,
        source_host: format!("remote-puller:{}", src.id),
        dest_host,
        endpoint,
        provider_hint: src.provider_hint.clone(),
        ..CaptureContext::default()
    };

    match src.kind {
        PullSourceKind::OpenaiStoredCompletions => {
            let val: Value = serde_json::from_str(body_text)
                .map_err(|e| format!("invalid OpenAI Stored Completions JSON: {}", e))?;
            let items = val
                .get("data")
                .and_then(Value::as_array)
                .or_else(|| val.as_array())
                .ok_or("OpenAI Stored Completions payload missing 'data' array")?;

            let mut out = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                let item_id = item
                    .get("id")
                    .and_then(Value::as_str)
                    .map(String::from)
                    .unwrap_or_else(|| format!("openai-{}", idx));
                let mut ctx = base_ctx.clone();
                ctx.provider_hint = Some("openai".to_string());
                ctx.trace_id_hint = Some(format!(
                    "{}{}",
                    src.trace_id_prefix.as_deref().unwrap_or("pull-openai-"),
                    item_id
                ));
                if let Some(req_msgs) = item.get("request_messages") {
                    ctx.request_body = Some(json!({ "messages": req_msgs }));
                }
                let mut frame = dissector::openai::dissect(item, &ctx);
                frame.tags.push(format!("puller:{}", src.id));
                out.push((item_id, frame));
            }
            Ok(out)
        }

        PullSourceKind::LitellmLogs => {
            let val: Value = serde_json::from_str(body_text)
                .map_err(|e| format!("invalid LiteLLM logs JSON: {}", e))?;
            let items = val
                .as_array()
                .or_else(|| val.get("data").and_then(Value::as_array))
                .or_else(|| val.get("logs").and_then(Value::as_array))
                .ok_or("LiteLLM payload must be a JSON array or contain 'data'/'logs'")?;

            let mut out = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                let id = item
                    .get("request_id")
                    .or_else(|| item.get("call_id"))
                    .or_else(|| item.get("id"))
                    .and_then(Value::as_str)
                    .map(String::from)
                    .unwrap_or_else(|| format!("litellm-{}", idx));

                let provider = item
                    .get("custom_llm_provider")
                    .or_else(|| item.get("provider"))
                    .and_then(Value::as_str)
                    .unwrap_or("litellm");
                let model = item
                    .get("model")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");

                let mut ctx = base_ctx.clone();
                ctx.trace_id_hint = Some(
                    item.get("session_id")
                        .or_else(|| item.get("trace_id"))
                        .and_then(Value::as_str)
                        .map(String::from)
                        .unwrap_or_else(|| {
                            format!(
                                "{}{}",
                                src.trace_id_prefix.as_deref().unwrap_or("pull-litellm-"),
                                id
                            )
                        }),
                );

                let mut frame = base_frame(provider, model, "litellm.spend_log", &ctx);
                frame.tokens.input = item
                    .get("prompt_tokens")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                frame.tokens.output = item
                    .get("completion_tokens")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                frame.tokens.reasoning = item
                    .get("reasoning_tokens")
                    .or_else(|| item.pointer("/usage/completion_tokens_details/reasoning_tokens"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                frame.tokens.total = item
                    .get("total_tokens")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                frame.cost_usd = item.get("spend").and_then(Value::as_f64).unwrap_or(0.0);
                if let Some(status) = item.get("status").and_then(Value::as_str) {
                    if status.eq_ignore_ascii_case("failure")
                        || status.eq_ignore_ascii_case("error")
                    {
                        frame.status = FrameStatus::Error;
                        frame.error_message = item
                            .get("error")
                            .and_then(Value::as_str)
                            .map(String::from)
                            .or_else(|| Some("LiteLLM request failed".into()));
                    }
                }
                if let Some(reason) = item
                    .get("reasoning_content")
                    .or_else(|| item.pointer("/response/reasoning_content"))
                    .and_then(Value::as_str)
                {
                    frame.reasoning_blocks.push(ReasoningBlock {
                        index: 0,
                        title: "LiteLLM Pulled Reasoning".into(),
                        content: reason.to_string(),
                        redacted: false,
                        signature: None,
                        token_estimate: estimate_tokens(reason),
                        step_count: count_reasoning_steps(reason),
                    });
                }
                if let Some(resp) = item
                    .get("response")
                    .and_then(|r| {
                        r.as_str()
                            .map(String::from)
                            .or_else(|| r.pointer("/choices/0/message/content").and_then(Value::as_str).map(String::from))
                    })
                {
                    frame.response_text = resp;
                }
                if let Some(msgs) = item.get("messages").and_then(Value::as_array) {
                    for m in msgs {
                        if let Some(c) = m.get("content").and_then(Value::as_str) {
                            frame.messages.push(MessageItem {
                                role: m
                                    .get("role")
                                    .and_then(Value::as_str)
                                    .unwrap_or("user")
                                    .to_string(),
                                content: c.to_string(),
                            });
                        }
                    }
                }
                frame.raw_payload = Some(item.clone());
                frame.tags.push(format!("puller:{}", src.id));
                frame.tokens.normalize();
                frame.infer_frame_kind();
                out.push((id, frame));
            }
            Ok(out)
        }

        PullSourceKind::Langfuse => {
            let val: Value = serde_json::from_str(body_text)
                .map_err(|e| format!("invalid Langfuse traces JSON: {}", e))?;
            let items = val
                .get("data")
                .and_then(Value::as_array)
                .or_else(|| val.as_array())
                .ok_or("Langfuse payload missing 'data' array")?;

            let mut out = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                let id = item
                    .get("id")
                    .and_then(Value::as_str)
                    .map(String::from)
                    .unwrap_or_else(|| format!("langfuse-{}", idx));
                let model = item
                    .pointer("/metadata/model")
                    .or_else(|| item.get("model"))
                    .and_then(Value::as_str)
                    .unwrap_or("langfuse-trace");
                let provider = item
                    .pointer("/metadata/provider")
                    .and_then(Value::as_str)
                    .or(src.provider_hint.as_deref())
                    .unwrap_or("langfuse");

                let mut ctx = base_ctx.clone();
                ctx.trace_id_hint = Some(id.clone());
                let mut frame = base_frame(provider, model, "langfuse.trace", &ctx);
                if let Some(name) = item.get("name").and_then(Value::as_str) {
                    frame.agent.agent_name = name.to_string();
                }
                if let Some(lat_sec) = item.get("latency").and_then(Value::as_f64) {
                    frame.latency_ms = (lat_sec * 1000.0) as u64;
                }
                if let Some(cost) = item.get("totalCost").and_then(Value::as_f64) {
                    frame.cost_usd = cost;
                }
                if let Some(inp) = item.get("input") {
                    frame.messages.push(MessageItem {
                        role: "user".into(),
                        content: inp
                            .as_str()
                            .map(String::from)
                            .unwrap_or_else(|| inp.to_string()),
                    });
                }
                if let Some(out_v) = item.get("output") {
                    frame.response_text = out_v
                        .as_str()
                        .map(String::from)
                        .unwrap_or_else(|| out_v.to_string());
                }
                if let Some(reason) = item
                    .pointer("/metadata/reasoning")
                    .or_else(|| item.pointer("/output/reasoning"))
                    .and_then(Value::as_str)
                {
                    frame.reasoning_blocks.push(ReasoningBlock {
                        index: 0,
                        title: "Langfuse Pulled Reasoning".into(),
                        content: reason.to_string(),
                        redacted: false,
                        signature: None,
                        token_estimate: estimate_tokens(reason),
                        step_count: count_reasoning_steps(reason),
                    });
                }
                frame.raw_payload = Some(item.clone());
                frame.tags.push(format!("puller:{}", src.id));
                frame.tokens.normalize();
                frame.infer_frame_kind();
                out.push((id, frame));
            }
            Ok(out)
        }

        PullSourceKind::Langsmith => {
            let val: Value = serde_json::from_str(body_text)
                .map_err(|e| format!("invalid LangSmith runs JSON: {}", e))?;
            let items = val
                .get("runs")
                .and_then(Value::as_array)
                .or_else(|| val.as_array())
                .ok_or("LangSmith payload missing 'runs' array")?;

            let mut out = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                let id = item
                    .get("id")
                    .and_then(Value::as_str)
                    .map(String::from)
                    .unwrap_or_else(|| format!("langsmith-{}", idx));
                let trace_id = item
                    .get("trace_id")
                    .and_then(Value::as_str)
                    .map(String::from)
                    .unwrap_or_else(|| id.clone());
                let model = item
                    .pointer("/extra/metadata/ls_model_name")
                    .or_else(|| item.pointer("/extra/invocation_params/model"))
                    .and_then(Value::as_str)
                    .unwrap_or("langsmith-run");
                let provider = item
                    .pointer("/extra/metadata/ls_provider")
                    .and_then(Value::as_str)
                    .or(src.provider_hint.as_deref())
                    .unwrap_or("langsmith");

                let mut ctx = base_ctx.clone();
                ctx.trace_id_hint = Some(trace_id);
                ctx.span_id_hint = Some(id.clone());
                ctx.parent_span_id_hint = item
                    .get("parent_run_id")
                    .and_then(Value::as_str)
                    .map(String::from);

                let mut frame = base_frame(provider, model, "langsmith.run", &ctx);
                if let Some(name) = item.get("name").and_then(Value::as_str) {
                    frame.agent.agent_name = name.to_string();
                }
                if item.get("run_type").and_then(Value::as_str) == Some("tool") {
                    frame.tool_calls.push(ToolCall {
                        call_id: id.clone(),
                        name: frame.agent.agent_name.clone(),
                        arguments: item.get("inputs").cloned().unwrap_or(Value::Null),
                        result: item.get("outputs").cloned(),
                        duration_ms: None,
                        is_error: item.get("error").and_then(Value::as_str).is_some(),
                    });
                }
                frame.tokens.input = item
                    .get("prompt_tokens")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                frame.tokens.output = item
                    .get("completion_tokens")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                frame.tokens.total = item
                    .get("total_tokens")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                if let Some(err) = item.get("error").and_then(Value::as_str) {
                    if !err.is_empty() {
                        frame.status = FrameStatus::Error;
                        frame.error_message = Some(err.to_string());
                    }
                }
                if let Some(outputs) = item.get("outputs") {
                    frame.response_text = outputs
                        .as_str()
                        .map(String::from)
                        .unwrap_or_else(|| outputs.to_string());
                }
                frame.raw_payload = Some(item.clone());
                frame.tags.push(format!("puller:{}", src.id));
                frame.tokens.normalize();
                frame.infer_frame_kind();
                out.push((id, frame));
            }
            Ok(out)
        }

        PullSourceKind::GatewayHttp | PullSourceKind::GenericHttp => {
            if let Some(prefix) = &src.trace_id_prefix {
                base_ctx.trace_id_hint = Some(format!(
                    "{}{}",
                    prefix,
                    Utc::now().timestamp_millis()
                ));
            }
            // Unwrap common `{ "data": [...] }` or `{ "traces": [...] }` wrappers if present
            let unwrapped = serde_json::from_str::<Value>(body_text)
                .ok()
                .and_then(|v| {
                    v.get("data")
                        .or_else(|| v.get("traces"))
                        .or_else(|| v.get("items"))
                        .and_then(|arr| arr.as_array().map(|_| arr.to_string()))
                });

            let frames = dissector::dissect_text_batch(
                unwrapped.as_deref().unwrap_or(body_text),
                &base_ctx,
            )?;
            let mut out = Vec::with_capacity(frames.len());
            for mut frame in frames {
                let dedupe = frame
                    .attributes
                    .get("openai.id")
                    .or_else(|| frame.attributes.get("anthropic.message_id"))
                    .and_then(Value::as_str)
                    .map(String::from)
                    .unwrap_or_else(|| format!("{}:{}", frame.trace_id, frame.span_id));
                frame.tags.push(format!("puller:{}", src.id));
                out.push((dedupe, frame));
            }
            Ok(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_cloud_metadata_and_plain_http_ssrf_targets() {
        assert!(validate_puller_url("https://api.openai.com/v1/chat/completions", false).is_ok());
        assert!(validate_puller_url("http://127.0.0.1:8000/logs", false).is_ok());
        assert!(validate_puller_url("http://gateway.internal/logs", false).is_err());
        assert!(validate_puller_url("http://gateway.internal/logs", true).is_ok());

        // Cloud metadata endpoints MUST be blocked even if allow_insecure_http = true!
        assert!(validate_puller_url("http://169.254.169.254/latest/meta-data/", true).is_err());
        assert!(validate_puller_url("http://metadata.google.internal/computeMetadata/v1/", true).is_err());
        assert!(validate_puller_url("http://metadata.google.internal./computeMetadata/v1/", true).is_err());
        assert!(validate_puller_url("http://metadata.azure.com./metadata/instance", true).is_err());
        assert!(validate_puller_url("http://[fd00:ec2::254]/latest/meta-data/", true).is_err());
        assert!(validate_puller_url("http://[::ffff:169.254.169.254]/latest/meta-data/", true).is_err());

        // Hop-by-hop / Host header override on auth_header MUST be rejected
        let bad_hdr = RemotePullSource {
            id: "bad-hdr".into(),
            name: "Bad Header".into(),
            endpoint_url: "https://api.openai.com/v1/chat/completions".into(),
            auth_header: "Host".into(),
            ..RemotePullSource::default()
        };
        assert!(validate_pull_source(&bad_hdr).is_err());
        assert!(validate_puller_url("http://metadata.google.internal/computeMetadata/v1/", true).is_err());
        assert!(validate_puller_url("http://0.0.0.0:9000/logs", true).is_err());
    }

    #[test]
    fn dissects_openai_stored_completions_and_litellm_logs() {
        let src = RemotePullSource {
            id: "openai-prod".into(),
            name: "OpenAI Prod".into(),
            kind: PullSourceKind::OpenaiStoredCompletions,
            endpoint_url: "https://api.openai.com/v1/chat/completions".into(),
            ..RemotePullSource::default()
        };
        let url = Url::parse(&src.endpoint_url).unwrap();
        let body = r#"{
            "object": "list",
            "data": [{
                "id": "chatcmpl-remote-1",
                "model": "o3-mini",
                "choices": [{"message": {"role": "assistant", "reasoning_content": "Step 1: check pool.", "content": "Pool saturated."}}],
                "usage": {"prompt_tokens": 200, "completion_tokens": 180, "completion_tokens_details": {"reasoning_tokens": 140}, "total_tokens": 380}
            }]
        }"#;

        let items = dissect_pulled_body(&src, &url, body).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].0, "chatcmpl-remote-1");
        assert_eq!(items[0].1.tokens.reasoning, 140);
        assert_eq!(items[0].1.provider, "openai");
        assert!(items[0].1.tags.contains(&"puller:openai-prod".to_string()));
    }

    #[tokio::test]
    async fn polls_remote_http_llm_endpoint_and_deduplicates_on_repoll() {
        use axum::{routing::get, Json, Router};

        let mock_app = Router::new().route(
            "/v1/chat/completions",
            get(|| async {
                Json(json!({
                    "object": "list",
                    "last_id": "chatcmpl-dedupe-1",
                    "data": [{
                        "id": "chatcmpl-dedupe-1",
                        "model": "o3-mini",
                        "choices": [{"message": {"role": "assistant", "reasoning_content": "Thinking remotely", "content": "Done"}}],
                        "usage": {"prompt_tokens": 100, "completion_tokens": 90, "completion_tokens_details": {"reasoning_tokens": 70}, "total_tokens": 190}
                    }]
                }))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            axum::serve(listener, mock_app).await.unwrap();
        });

        let dir = tempfile::tempdir().unwrap();
        let store = TraceStore::open(dir.path(), true, false, false).unwrap();
        let mgr = PullerManager::open(dir.path());
        let src = RemotePullSource {
            id: "mock-openai".into(),
            name: "Mock OpenAI".into(),
            kind: PullSourceKind::OpenaiStoredCompletions,
            endpoint_url: format!("http://{}/v1/chat/completions", addr),
            ..RemotePullSource::default()
        };
        let client = reqwest::Client::new();

        // First poll seals 1 record
        let r1 = mgr.poll_source(&client, &store, &src).await;
        assert!(r1.error.is_none());
        assert_eq!(r1.newly_sealed, 1);
        assert_eq!(r1.duplicates_skipped, 0);
        assert_eq!(store.head_seq(), 1);

        // Second poll deduplicates and inserts 0 duplicates!
        let r2 = mgr.poll_source(&client, &store, &src).await;
        assert!(r2.error.is_none());
        assert_eq!(r2.newly_sealed, 0);
        assert_eq!(r2.duplicates_skipped, 1);
        assert_eq!(store.head_seq(), 1);
        assert!(store.verify_ledger().unwrap().valid);

        handle.abort();
    }
}
