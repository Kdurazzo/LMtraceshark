// Copyright 2026 Ken@Durazzo.us
// SPDX-License-Identifier: Apache-2.0

use crate::api::{AppState, AuthHeaderSource};
use crate::dissector::{self, CaptureContext};
use crate::model::IngestionSource;
use crate::storage::remote::check_ssrf_host;
use axum::body::Bytes;
use axum::extract::{Extension, Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use serde_json::{json, Value};
use std::time::Instant;
use url::Url;

/// Transparent reverse-proxy capture tap (`/proxy/{provider}/{*rest}`).
///
/// Forwards requests to an explicitly allowlisted upstream LLM host, handles both standard JSON
/// and streaming SSE (`text/event-stream`) responses with real TTFT capture, returns the upstream
/// response verbatim to the caller, and dissects/redacts/seals the reasoning trace into the
/// immutable ledger without ever persisting upstream API credentials.
pub async fn proxy_handler(
    State(state): State<AppState>,
    method: Method,
    Path((provider, rest)): Path<(String, String)>,
    auth_src: Option<Extension<AuthHeaderSource>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if state.store.is_read_only() {
        return (
            StatusCode::FORBIDDEN,
            "TraceShark is running in read-only local analyzer mode; proxy capture is disabled",
        )
            .into_response();
    }

    let provider_key = provider.to_ascii_lowercase();
    let (base_upstream, allowed_proxy_hosts, cap) = {
        let cfg = state.config.read().await;
        (
            cfg.proxy_upstreams.get(&provider_key).cloned(),
            cfg.allowed_proxy_hosts.clone(),
            cfg.max_body_bytes,
        )
    };
    let Some(base_upstream) = base_upstream else {
        return (
            StatusCode::BAD_REQUEST,
            format!("unknown proxy provider '{}'", provider),
        )
            .into_response();
    };

    let target_str = format!(
        "{}/{}",
        base_upstream.trim_end_matches('/'),
        rest.trim_start_matches('/')
    );
    let Ok(parsed_url) = Url::parse(&target_str) else {
        return (StatusCode::BAD_REQUEST, "invalid target URL").into_response();
    };
    if !matches!(parsed_url.scheme(), "http" | "https") {
        return (StatusCode::FORBIDDEN, "unsupported proxy upstream URL scheme").into_response();
    }

    // Strict SSRF allowlist & cloud-metadata validation
    let host = parsed_url.host_str().unwrap_or("").to_ascii_lowercase();
    if let Err(err) = check_ssrf_host(&host) {
        return (StatusCode::FORBIDDEN, err).into_response();
    }
    let allowed = allowed_proxy_hosts.iter().any(|h| h == &host);
    if !allowed {
        return (
            StatusCode::FORBIDDEN,
            format!("upstream host '{}' is not in allowed_proxy_hosts", host),
        )
            .into_response();
    }

    let strip_authorization = auth_src
        .map(|e| e.0.used_authorization_header)
        .unwrap_or(false);

    let request_json: Option<Value> = serde_json::from_slice(&body).ok();
    let trace_id_hint = header_str(&headers, "x-traceshark-trace-id");
    let span_id_hint = header_str(&headers, "x-traceshark-span-id");
    let parent_span_id_hint = header_str(&headers, "x-traceshark-parent-span-id");
    let agent_name_hint = header_str(&headers, "x-traceshark-agent");
    let source_host = header_str(&headers, "x-traceshark-source-host")
        .or_else(|| header_str(&headers, "x-forwarded-for"))
        .unwrap_or_else(|| "proxy-client".to_string());

    let reqwest_method = reqwest::Method::from_bytes(method.as_str().as_bytes())
        .unwrap_or(reqwest::Method::POST);
    let mut outbound = state.http_client.request(reqwest_method, parsed_url.clone());

    // Forward safe headers + provider auth headers directly to upstream (never persisted,
    // and never forward Authorization if it carried TraceShark's own RBAC token / OIDC JWT).
    for (name, val) in &headers {
        let lower = name.as_str().to_ascii_lowercase();
        if (strip_authorization && lower == "authorization")
            || matches!(
                lower.as_str(),
                "host"
                    | "content-length"
                    | "connection"
                    | "transfer-encoding"
                    | "x-traceshark-token"
                    | "x-traceshark-trace-id"
                    | "x-traceshark-span-id"
                    | "x-traceshark-parent-span-id"
                    | "x-traceshark-agent"
                    | "x-traceshark-source-host"
            )
        {
            continue;
        }
        if let Ok(v) = val.to_str() {
            outbound = outbound.header(name.as_str(), v);
        }
    }

    let started = Instant::now();
    let upstream_resp = match outbound.body(body.clone()).send().await {
        Ok(resp) => resp,
        Err(err) => {
            return (
                StatusCode::BAD_GATEWAY,
                format!("upstream request failed: {}", err),
            )
                .into_response();
        }
    };

    let status_u16 = upstream_resp.status().as_u16();
    let resp_content_type = upstream_resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json")
        .to_string();

    // Stream chunks to capture accurate TTFT while bounding buffered bytes to max_body_bytes
    let mut buf = Vec::new();
    let mut ttft_ms: Option<u64> = None;
    let mut stream = upstream_resp.bytes_stream();
    while let Some(chunk_res) = stream.next().await {
        match chunk_res {
            Ok(chunk) => {
                if ttft_ms.is_none() && !chunk.is_empty() {
                    ttft_ms = Some(started.elapsed().as_millis() as u64);
                }
                if buf.len() + chunk.len() <= cap {
                    buf.extend_from_slice(&chunk);
                }
            }
            Err(err) => {
                return (
                    StatusCode::BAD_GATEWAY,
                    format!("failed reading upstream stream: {}", err),
                )
                    .into_response();
            }
        }
    }
    let latency_ms = started.elapsed().as_millis() as u64;
    let resp_bytes = Bytes::from(buf);

    // Reassemble JSON or SSE payload and seal into the immutable ledger
    let dissected_payload = if resp_content_type.contains("text/event-stream") {
        std::str::from_utf8(&resp_bytes)
            .ok()
            .and_then(|txt| reassemble_sse(&provider_key, txt, request_json.as_ref()))
    } else {
        serde_json::from_slice::<Value>(&resp_bytes).ok()
    };

    if let Some(resp_json) = dissected_payload {
        let ctx = CaptureContext {
            ingestion_source: IngestionSource::Proxy,
            source_host,
            dest_host: host,
            endpoint: format!("/{}", rest.trim_start_matches('/')),
            provider_hint: Some(provider_key),
            trace_id_hint,
            span_id_hint,
            parent_span_id_hint,
            agent_name_hint,
            latency_ms: Some(latency_ms),
            http_status: Some(status_u16),
            request_body: request_json,
        };
        if let Ok(frames) = dissector::dissect_json(&resp_json, &ctx) {
            for mut frame in frames {
                frame.time_to_first_token_ms = ttft_ms;
                if let Err(e) = state.store.append_frame(frame) {
                    tracing::error!(error = %e, "failed to seal proxied trace frame");
                }
            }
        }
    }

    let mut response = Response::new(axum::body::Body::from(resp_bytes));
    *response.status_mut() =
        StatusCode::from_u16(status_u16).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    if let Ok(ct) = HeaderValue::from_str(&resp_content_type) {
        response.headers_mut().insert("content-type", ct);
    }
    response
}

/// Reassemble Server-Sent Events (`text/event-stream`) from streaming Anthropic, OpenAI
/// (Chat & Responses), Gemini, or DeepSeek API calls into a unified wire JSON payload
/// consumable by TraceShark's existing protocol dissectors.
pub fn reassemble_sse(provider: &str, sse_text: &str, req: Option<&Value>) -> Option<Value> {
    let mut events = Vec::new();
    for line in sse_text.lines() {
        let trimmed = line.trim();
        if let Some(data) = trimmed.strip_prefix("data:") {
            let payload = data.trim();
            if payload.is_empty() || payload == "[DONE]" {
                continue;
            }
            if let Ok(val) = serde_json::from_str::<Value>(payload) {
                events.push(val);
            }
        }
    }
    if events.is_empty() {
        return None;
    }

    let req_model = req
        .and_then(|r| r.get("model"))
        .and_then(Value::as_str)
        .unwrap_or("unknown");

    // 1. OpenAI Responses API streaming emits a complete `response.completed` event!
    for ev in events.iter().rev() {
        if ev.get("type").and_then(Value::as_str) == Some("response.completed") {
            if let Some(resp) = ev.get("response") {
                return Some(resp.clone());
            }
        }
    }

    // 2. Anthropic Messages API SSE (`message_start`, `content_block_delta`, `message_delta`)
    if provider == "anthropic"
        || events
            .iter()
            .any(|e| e.get("type").and_then(Value::as_str) == Some("message_start"))
    {
        let mut model = req_model.to_string();
        let mut msg_id = String::new();
        let mut thinking = String::new();
        let mut thinking_sig: Option<String> = None;
        let mut text = String::new();
        let mut input_tokens = 0u64;
        let mut output_tokens = 0u64;
        let mut stop_reason = String::new();

        for ev in &events {
            match ev.get("type").and_then(Value::as_str).unwrap_or("") {
                "message_start" => {
                    if let Some(m) = ev.pointer("/message/model").and_then(Value::as_str) {
                        model = m.to_string();
                    }
                    if let Some(id) = ev.pointer("/message/id").and_then(Value::as_str) {
                        msg_id = id.to_string();
                    }
                    if let Some(i) = ev
                        .pointer("/message/usage/input_tokens")
                        .and_then(Value::as_u64)
                    {
                        input_tokens = i;
                    }
                }
                "content_block_delta" => {
                    if let Some(delta) = ev.get("delta") {
                        match delta.get("type").and_then(Value::as_str).unwrap_or("") {
                            "thinking_delta" => {
                                if let Some(t) = delta.get("thinking").and_then(Value::as_str) {
                                    thinking.push_str(t);
                                }
                            }
                            "signature_delta" => {
                                if let Some(s) = delta.get("signature").and_then(Value::as_str) {
                                    thinking_sig
                                        .get_or_insert_with(String::new)
                                        .push_str(s);
                                }
                            }
                            "text_delta" => {
                                if let Some(t) = delta.get("text").and_then(Value::as_str) {
                                    text.push_str(t);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                "message_delta" => {
                    if let Some(sr) = ev.pointer("/delta/stop_reason").and_then(Value::as_str) {
                        stop_reason = sr.to_string();
                    }
                    if let Some(o) = ev.pointer("/usage/output_tokens").and_then(Value::as_u64) {
                        output_tokens = o;
                    }
                }
                _ => {}
            }
        }

        let mut content = Vec::new();
        if !thinking.is_empty() {
            content.push(json!({
                "type": "thinking",
                "thinking": thinking,
                "signature": thinking_sig
            }));
        }
        if !text.is_empty() {
            content.push(json!({ "type": "text", "text": text }));
        }
        return Some(json!({
            "id": msg_id,
            "type": "message",
            "model": model,
            "stop_reason": stop_reason,
            "content": content,
            "usage": {
                "input_tokens": input_tokens,
                "output_tokens": output_tokens
            }
        }));
    }

    // 3. Gemini SSE (`candidates[].content.parts[]`)
    if provider == "gemini" || events.iter().any(|e| e.get("candidates").is_some()) {
        let mut model = req_model.to_string();
        let mut thoughts = String::new();
        let mut text = String::new();
        let mut usage = Value::Null;

        for ev in &events {
            if let Some(mv) = ev.get("modelVersion").and_then(Value::as_str) {
                model = mv.to_string();
            }
            if let Some(u) = ev.get("usageMetadata") {
                usage = u.clone();
            }
            if let Some(parts) = ev
                .pointer("/candidates/0/content/parts")
                .and_then(Value::as_array)
            {
                for p in parts {
                    let is_thought = p.get("thought").and_then(Value::as_bool).unwrap_or(false);
                    if let Some(t) = p.get("text").and_then(Value::as_str) {
                        if is_thought {
                            thoughts.push_str(t);
                        } else {
                            text.push_str(t);
                        }
                    }
                }
            }
        }
        let mut parts = Vec::new();
        if !thoughts.is_empty() {
            parts.push(json!({ "thought": true, "text": thoughts }));
        }
        if !text.is_empty() {
            parts.push(json!({ "text": text }));
        }
        return Some(json!({
            "modelVersion": model,
            "candidates": [{ "content": { "parts": parts } }],
            "usageMetadata": usage
        }));
    }

    // 4. OpenAI / DeepSeek Chat Completions SSE (`choices[0].delta`)
    let mut model = req_model.to_string();
    let mut reasoning_content = String::new();
    let mut content = String::new();
    let mut usage = Value::Null;
    let mut id = String::new();

    for ev in &events {
        if let Some(m) = ev.get("model").and_then(Value::as_str) {
            model = m.to_string();
        }
        if let Some(i) = ev.get("id").and_then(Value::as_str) {
            id = i.to_string();
        }
        if let Some(u) = ev.get("usage").filter(|v| !v.is_null()) {
            usage = u.clone();
        }
        if let Some(delta) = ev.pointer("/choices/0/delta") {
            if let Some(rc) = delta.get("reasoning_content").and_then(Value::as_str) {
                reasoning_content.push_str(rc);
            }
            if let Some(c) = delta.get("content").and_then(Value::as_str) {
                content.push_str(c);
            }
        }
    }

    Some(json!({
        "id": id,
        "object": "chat.completion",
        "model": model,
        "choices": [{
            "message": {
                "role": "assistant",
                "reasoning_content": reasoning_content,
                "content": content
            }
        }],
        "usage": usage
    }))
}

fn header_str(headers: &HeaderMap, key: &str) -> Option<String> {
    headers
        .get(key)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reassembles_anthropic_sse_thinking_and_text_deltas() {
        let sse = r#"
event: message_start
data: {"type":"message_start","message":{"id":"msg_sse_1","model":"claude-sonnet-4-20250514","usage":{"input_tokens":320}}}

event: content_block_delta
data: {"type":"content_block_delta","delta":{"type":"thinking_delta","thinking":"Step 1: check logs. "}}

event: content_block_delta
data: {"type":"content_block_delta","delta":{"type":"thinking_delta","thinking":"Step 2: verify fix."}}

event: content_block_delta
data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"All checks passed."}}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":95}}
"#;

        let reassembled = reassemble_sse("anthropic", sse, None).unwrap();
        let frame = dissector::anthropic::dissect(&reassembled, &CaptureContext::default());
        assert_eq!(frame.model, "claude-sonnet-4-20250514");
        assert_eq!(frame.reasoning_blocks.len(), 1);
        assert!(frame.reasoning_blocks[0].content.contains("Step 1: check logs. Step 2: verify fix."));
        assert_eq!(frame.response_text, "All checks passed.");
        assert_eq!(frame.tokens.input, 320);
    }

    #[test]
    fn reassembles_deepseek_openai_sse_reasoning_deltas() {
        let sse = r#"
data: {"id":"chatcmpl-1","model":"deepseek-reasoner","choices":[{"delta":{"reasoning_content":"Inspecting mutex "}}]}
data: {"id":"chatcmpl-1","model":"deepseek-reasoner","choices":[{"delta":{"reasoning_content":"ordering."}}]}
data: {"id":"chatcmpl-1","model":"deepseek-reasoner","choices":[{"delta":{"content":"No deadlock found."}}]}
data: {"id":"chatcmpl-1","model":"deepseek-reasoner","choices":[],"usage":{"prompt_tokens":100,"completion_tokens":40,"total_tokens":140}}
data: [DONE]
"#;

        let reassembled = reassemble_sse("deepseek", sse, None).unwrap();
        let frame = dissector::deepseek::dissect(&reassembled, &CaptureContext::default());
        assert_eq!(frame.reasoning_blocks.len(), 1);
        assert_eq!(frame.reasoning_blocks[0].content, "Inspecting mutex ordering.");
        assert_eq!(frame.response_text, "No deadlock found.");
    }
}
