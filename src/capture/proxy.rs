// Copyright 2026 TraceShark Contributors
// SPDX-License-Identifier: Apache-2.0

use crate::api::AppState;
use crate::dissector::{self, CaptureContext};
use crate::model::IngestionSource;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::Value;
use std::time::Instant;
use url::Url;

/// Transparent reverse-proxy capture tap (`/proxy/{provider}/{*rest}`).
///
/// Forwards requests to an explicitly allowlisted upstream LLM host, returns the upstream
/// response verbatim to the caller, and dissects/redacts/seals the reasoning trace into
/// the immutable ledger without ever persisting upstream API credentials.
pub async fn proxy_handler(
    State(state): State<AppState>,
    method: Method,
    Path((provider, rest)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let provider_key = provider.to_ascii_lowercase();
    let Some(base_upstream) = state.config.proxy_upstreams.get(&provider_key) else {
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

    // Strict SSRF allowlist validation
    let host = parsed_url
        .host_str()
        .unwrap_or("")
        .to_ascii_lowercase();
    let allowed = state
        .config
        .allowed_proxy_hosts
        .iter()
        .any(|h| h == &host);
    if !allowed {
        return (
            StatusCode::FORBIDDEN,
            format!("upstream host '{}' is not in allowed_proxy_hosts", host),
        )
            .into_response();
    }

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

    // Forward safe headers + provider auth headers directly to upstream (never persisted!)
    for (name, val) in &headers {
        let lower = name.as_str().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host"
                | "content-length"
                | "connection"
                | "transfer-encoding"
                | "x-traceshark-trace-id"
                | "x-traceshark-span-id"
                | "x-traceshark-parent-span-id"
                | "x-traceshark-agent"
                | "x-traceshark-source-host"
        ) {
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
    let resp_bytes = match upstream_resp.bytes().await {
        Ok(b) => b,
        Err(err) => {
            return (
                StatusCode::BAD_GATEWAY,
                format!("failed reading upstream body: {}", err),
            )
                .into_response();
        }
    };
    let latency_ms = started.elapsed().as_millis() as u64;

    // Dissect & seal asynchronously into the immutable ledger
    if let Ok(resp_json) = serde_json::from_slice::<Value>(&resp_bytes) {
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
            for frame in frames {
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

fn header_str(headers: &HeaderMap, key: &str) -> Option<String> {
    headers
        .get(key)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}
