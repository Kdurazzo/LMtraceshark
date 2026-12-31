// Copyright 2026 Ken@Durazzo.us
// SPDX-License-Identifier: Apache-2.0

//! Native OpenTelemetry OTLP/gRPC (`opentelemetry.proto.collector.trace.v1.TraceService`)
//! receiver on configurable port `4317`.
//!
//! Accepts binary protobuf `ExportTraceServiceRequest` from any standard OpenTelemetry SDK
//! or Collector, enforces OIDC/RBAC (`Permission::WriteTraces`), dissects `gen_ai.*`,
//! `openinference.*`, `traceshark.skill.*`, and `traceshark.agent.*` attributes/events,
//! scrubs secrets/PII, and cryptographically seals every frame into the immutable ledger.

use crate::dissector::{
    base_frame, count_reasoning_steps, estimate_tokens, infer_skills_from_tools, CaptureContext,
};
use crate::model::{
    FrameStatus, IngestionSource, ReasoningBlock, SkillCall, ToolCall, TraceFrame,
};
use crate::security::auth::{AuthEngine, Permission};
use crate::storage::TraceStore;
use chrono::{TimeZone, Utc};
use opentelemetry_proto::tonic::collector::trace::v1::trace_service_server::{
    TraceService, TraceServiceServer,
};
use opentelemetry_proto::tonic::collector::trace::v1::{
    ExportTraceServiceRequest, ExportTraceServiceResponse,
};
use opentelemetry_proto::tonic::common::v1::{any_value, KeyValue};
use opentelemetry_proto::tonic::trace::v1::Span;
use serde_json::Value;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use tonic::{Request, Response, Status};

#[derive(Clone)]
pub struct OtlpGrpcService {
    store: TraceStore,
    auth: AuthEngine,
}

impl OtlpGrpcService {
    pub fn new(store: TraceStore, auth: AuthEngine) -> Self {
        Self { store, auth }
    }

    pub fn into_server(self, max_msg_bytes: usize) -> TraceServiceServer<Self> {
        TraceServiceServer::new(self)
            .max_decoding_message_size(max_msg_bytes)
            .max_encoding_message_size(max_msg_bytes)
    }
}

/// Start the OTLP/gRPC server on `addr` inside a background Tokio task.
pub async fn serve_otlp_grpc(
    addr: SocketAddr,
    store: TraceStore,
    auth: AuthEngine,
    max_msg_bytes: usize,
) -> Result<(), tonic::transport::Error> {
    let svc = OtlpGrpcService::new(store, auth).into_server(max_msg_bytes);
    tracing::info!(bind = %addr, "TraceShark OTLP/gRPC TraceService listening");
    tonic::transport::Server::builder()
        .add_service(svc)
        .serve(addr)
        .await
}

#[tonic::async_trait]
impl TraceService for OtlpGrpcService {
    async fn export(
        &self,
        request: Request<ExportTraceServiceRequest>,
    ) -> Result<Response<ExportTraceServiceResponse>, Status> {
        if self.store.is_read_only() {
            return Err(Status::failed_precondition(
                "TraceShark is running in read-only local mirror mode",
            ));
        }

        // Enforce OIDC / RBAC authentication via gRPC metadata
        let token = extract_grpc_token(request.metadata());
        let principal = self
            .auth
            .authenticate(token.as_deref())
            .await
            .map_err(Status::unauthenticated)?;

        if !principal.can(Permission::WriteTraces) {
            return Err(Status::permission_denied(format!(
                "role '{}' lacks write_traces permission for OTLP/gRPC export",
                principal.role.as_str()
            )));
        }

        let payload = request.into_inner();
        const MAX_SPANS_PER_REQUEST: usize = 5_000;
        let span_count: usize = payload
            .resource_spans
            .iter()
            .flat_map(|rs| rs.scope_spans.iter())
            .map(|ss| ss.spans.len())
            .sum();
        if span_count > MAX_SPANS_PER_REQUEST {
            return Err(Status::resource_exhausted(format!(
                "OTLP/gRPC batch contains {} spans, exceeding limit of {}",
                span_count, MAX_SPANS_PER_REQUEST
            )));
        }

        let frames = dissect_otlp_proto(&payload);

        for frame in frames {
            self.store
                .append_frame(frame)
                .map_err(|e| Status::internal(format!("failed sealing OTLP span: {}", e)))?;
        }

        Ok(Response::new(ExportTraceServiceResponse {
            partial_success: None,
        }))
    }
}

fn extract_grpc_token(md: &tonic::metadata::MetadataMap) -> Option<String> {
    if let Some(v) = md.get("x-traceshark-token").and_then(|v| v.to_str().ok()) {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    if let Some(v) = md.get("authorization").and_then(|v| v.to_str().ok()) {
        if let Some(tok) = v
            .strip_prefix("Bearer ")
            .or_else(|| v.strip_prefix("bearer "))
        {
            let trimmed = tok.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Dissect a protobuf `ExportTraceServiceRequest` into canonical TraceShark [`TraceFrame`]s.
pub fn dissect_otlp_proto(req: &ExportTraceServiceRequest) -> Vec<TraceFrame> {
    let mut frames = Vec::new();

    for rs in &req.resource_spans {
        let resource_attrs = rs
            .resource
            .as_ref()
            .map(|r| kv_to_map(&r.attributes))
            .unwrap_or_default();
        let service_name = resource_attrs
            .get("service.name")
            .and_then(Value::as_str)
            .unwrap_or("otel-grpc-service")
            .to_string();

        for ss in &rs.scope_spans {
            for span in &ss.spans {
                frames.push(dissect_proto_span(span, &service_name, &resource_attrs));
            }
        }
    }

    frames
}

fn dissect_proto_span(
    span: &Span,
    service_name: &str,
    resource_attrs: &BTreeMap<String, Value>,
) -> TraceFrame {
    let attrs = kv_to_map(&span.attributes);

    let provider = attrs
        .get("gen_ai.system")
        .or_else(|| attrs.get("llm.system"))
        .and_then(Value::as_str)
        .unwrap_or("otel");
    let model = attrs
        .get("gen_ai.response.model")
        .or_else(|| attrs.get("gen_ai.request.model"))
        .or_else(|| attrs.get("llm.model_name"))
        .and_then(Value::as_str)
        .unwrap_or("otel-grpc-span");

    let mut ctx = CaptureContext {
        ingestion_source: IngestionSource::Otlp,
        ..CaptureContext::default()
    };
    if !span.trace_id.is_empty() {
        ctx.trace_id_hint = Some(hex::encode(&span.trace_id));
    }
    if !span.span_id.is_empty() {
        ctx.span_id_hint = Some(hex::encode(&span.span_id));
    }
    if !span.parent_span_id.is_empty() {
        ctx.parent_span_id_hint = Some(hex::encode(&span.parent_span_id));
    }

    let mut frame = base_frame(provider, model, "otel.genai.grpc", &ctx);
    frame.source_host = resource_attrs
        .get("host.name")
        .and_then(Value::as_str)
        .unwrap_or(service_name)
        .to_string();
    frame.dest_host = attrs
        .get("server.address")
        .or_else(|| attrs.get("net.peer.name"))
        .and_then(Value::as_str)
        .unwrap_or("otel-grpc-collector")
        .to_string();
    frame.endpoint = if span.name.is_empty() {
        "otlp.grpc.span".to_string()
    } else {
        span.name.clone()
    };

    if span.start_time_unix_nano > 0 {
        let secs = (span.start_time_unix_nano / 1_000_000_000) as i64;
        let nanos = (span.start_time_unix_nano % 1_000_000_000) as u32;
        if let Some(dt) = Utc.timestamp_opt(secs, nanos).single() {
            frame.timestamp = dt;
        }
    }
    if span.end_time_unix_nano > span.start_time_unix_nano {
        frame.latency_ms = (span.end_time_unix_nano - span.start_time_unix_nano) / 1_000_000;
    }

    frame.tokens.input = attr_u64(&attrs, &["gen_ai.usage.input_tokens", "llm.token_count.prompt"]);
    frame.tokens.output = attr_u64(
        &attrs,
        &["gen_ai.usage.output_tokens", "llm.token_count.completion"],
    );
    frame.tokens.reasoning = attr_u64(
        &attrs,
        &[
            "gen_ai.usage.reasoning_tokens",
            "llm.token_count.reasoning",
            "traceshark.tokens.reasoning",
        ],
    );
    frame.tokens.cached = attr_u64(&attrs, &["gen_ai.usage.cached_tokens"]);
    frame.tokens.total = attr_u64(
        &attrs,
        &["gen_ai.usage.total_tokens", "llm.token_count.total"],
    );

    if let Some(agent_name) = attrs
        .get("gen_ai.agent.name")
        .or_else(|| attrs.get("traceshark.agent.name"))
        .and_then(Value::as_str)
    {
        frame.agent.agent_name = agent_name.to_string();
    }
    if let Some(role) = attrs
        .get("gen_ai.agent.role")
        .or_else(|| attrs.get("traceshark.agent.role"))
        .and_then(Value::as_str)
    {
        frame.agent.role = role.to_string();
    }
    if let Some(skill) = attrs
        .get("traceshark.skill.name")
        .or_else(|| attrs.get("gen_ai.skill.name"))
        .and_then(Value::as_str)
    {
        frame.skills.push(SkillCall {
            name: skill.to_string(),
            source: "otel_grpc_attribute".to_string(),
            trigger: frame.endpoint.clone(),
            duration_ms: Some(frame.latency_ms),
            status: "ok".to_string(),
            summary: attrs
                .get("traceshark.skill.summary")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        });
    }

    if let Some(reason) = attrs
        .get("gen_ai.reasoning")
        .or_else(|| attrs.get("traceshark.reasoning"))
        .and_then(Value::as_str)
    {
        frame.reasoning_blocks.push(ReasoningBlock {
            index: 0,
            title: "OTel gRPC GenAI Reasoning".to_string(),
            step_count: count_reasoning_steps(reason),
            token_estimate: estimate_tokens(reason),
            content: reason.to_string(),
            redacted: false,
            signature: None,
        });
    }
    if let Some(resp) = attrs
        .get("gen_ai.completion")
        .or_else(|| attrs.get("output.value"))
        .and_then(Value::as_str)
    {
        frame.response_text = resp.to_string();
    }
    if let Some(tool_name) = attrs
        .get("gen_ai.tool.name")
        .or_else(|| attrs.get("tool.name"))
        .and_then(Value::as_str)
    {
        frame.tool_calls.push(ToolCall {
            call_id: attrs
                .get("gen_ai.tool.call.id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            name: tool_name.to_string(),
            arguments: attrs
                .get("gen_ai.tool.arguments")
                .cloned()
                .unwrap_or(Value::Null),
            result: attrs.get("gen_ai.tool.result").cloned(),
            duration_ms: Some(frame.latency_ms),
            is_error: false,
        });
    }

    for ev in &span.events {
        let ev_attrs = kv_to_map(&ev.attributes);
        if ev.name.contains("reasoning") || ev.name.contains("thinking") {
            if let Some(text) = ev_attrs
                .get("gen_ai.reasoning")
                .or_else(|| ev_attrs.get("content"))
                .and_then(Value::as_str)
            {
                let idx = frame.reasoning_blocks.len() as u32;
                frame.reasoning_blocks.push(ReasoningBlock {
                    index: idx,
                    title: format!("OTel gRPC Event: {}", ev.name),
                    step_count: count_reasoning_steps(text),
                    token_estimate: estimate_tokens(text),
                    content: text.to_string(),
                    redacted: false,
                    signature: None,
                });
            }
        }
    }

    if let Some(st) = &span.status {
        // OTel StatusCode: 0 = Unset, 1 = Ok, 2 = Error
        if st.code == 2 {
            frame.status = FrameStatus::Error;
            frame.error_message = if st.message.is_empty() {
                Some("OTel gRPC span status ERROR".to_string())
            } else {
                Some(st.message.clone())
            };
        }
    }

    frame.skills.extend(infer_skills_from_tools(&frame.tool_calls));
    frame.attributes = attrs.clone();
    frame.raw_payload = Some(serde_json::json!({
        "transport": "otlp/grpc",
        "trace_id": frame.trace_id,
        "span_id": frame.span_id,
        "name": span.name,
        "attributes": attrs
    }));
    frame.tokens.normalize();
    frame.infer_frame_kind();
    frame
}

fn kv_to_map(kvs: &[KeyValue]) -> BTreeMap<String, Value> {
    let mut map = BTreeMap::new();
    for kv in kvs {
        if let Some(ref val) = kv.value {
            if let Some(v) = any_value_to_json(val.value.as_ref()) {
                map.insert(kv.key.clone(), v);
            }
        }
    }
    map
}

fn any_value_to_json(v: Option<&any_value::Value>) -> Option<Value> {
    match v? {
        any_value::Value::StringValue(s) => Some(Value::String(s.clone())),
        any_value::Value::BoolValue(b) => Some(Value::Bool(*b)),
        any_value::Value::IntValue(i) => Some(Value::Number((*i).into())),
        any_value::Value::DoubleValue(d) => serde_json::Number::from_f64(*d).map(Value::Number),
        any_value::Value::ArrayValue(arr) => {
            let items: Vec<Value> = arr
                .values
                .iter()
                .filter_map(|av| any_value_to_json(av.value.as_ref()))
                .collect();
            Some(Value::Array(items))
        }
        any_value::Value::KvlistValue(list) => {
            let mut obj = serde_json::Map::new();
            for kv in &list.values {
                if let Some(ref val) = kv.value {
                    if let Some(jv) = any_value_to_json(val.value.as_ref()) {
                        obj.insert(kv.key.clone(), jv);
                    }
                }
            }
            Some(Value::Object(obj))
        }
        any_value::Value::BytesValue(b) => Some(Value::String(hex::encode(b))),
    }
}

fn attr_u64(attrs: &BTreeMap<String, Value>, keys: &[&str]) -> u64 {
    for k in keys {
        if let Some(v) = attrs.get(*k) {
            if let Some(n) = v.as_u64() {
                if n > 0 {
                    return n;
                }
            } else if let Some(s) = v.as_str() {
                if let Ok(n) = s.parse::<u64>() {
                    if n > 0 {
                        return n;
                    }
                }
            }
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AuthConfig;
    use opentelemetry_proto::tonic::common::v1::AnyValue;
    use opentelemetry_proto::tonic::resource::v1::Resource;
    use opentelemetry_proto::tonic::trace::v1::{ResourceSpans, ScopeSpans};

    fn kv_str(k: &str, v: &str) -> KeyValue {
        KeyValue {
            key: k.to_string(),
            value: Some(AnyValue {
                value: Some(any_value::Value::StringValue(v.to_string())),
            }),
        }
    }

    fn kv_int(k: &str, v: i64) -> KeyValue {
        KeyValue {
            key: k.to_string(),
            value: Some(AnyValue {
                value: Some(any_value::Value::IntValue(v)),
            }),
        }
    }

    #[tokio::test]
    async fn otlp_grpc_enforces_rbac_and_seals_genai_spans() {
        let dir = tempfile::tempdir().unwrap();
        let store = TraceStore::open(dir.path(), true, false, false).unwrap();
        let auth_cfg = AuthConfig {
            enabled: true,
            collector_token: Some("col-secret".into()),
            analyst_token: Some("ana-secret".into()),
            ..AuthConfig::default()
        };
        let svc = OtlpGrpcService::new(store.clone(), AuthEngine::new(auth_cfg, reqwest::Client::new()));

        let export_req = ExportTraceServiceRequest {
            resource_spans: vec![ResourceSpans {
                resource: Some(Resource {
                    attributes: vec![kv_str("service.name", "k8s-agent-worker")],
                    ..Default::default()
                }),
                scope_spans: vec![ScopeSpans {
                    spans: vec![Span {
                        trace_id: vec![0xaa; 16],
                        span_id: vec![0xbb; 8],
                        name: "gen_ai.chat".to_string(),
                        start_time_unix_nano: 1_767_000_000_000_000_000,
                        end_time_unix_nano: 1_767_000_001_250_000_000,
                        attributes: vec![
                            kv_str("gen_ai.system", "anthropic"),
                            kv_str("gen_ai.request.model", "claude-sonnet-4-20250514"),
                            kv_int("gen_ai.usage.input_tokens", 600),
                            kv_int("gen_ai.usage.output_tokens", 120),
                            kv_int("gen_ai.usage.reasoning_tokens", 880),
                            kv_str("gen_ai.reasoning", "Step 1: Inspect OTLP gRPC span."),
                            kv_str("traceshark.skill.name", "grpc-trace-audit"),
                        ],
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            }],
        };

        // 1. Unauthenticated -> UNAUTHENTICATED
        let err = svc
            .export(Request::new(export_req.clone()))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);

        // 2. Analyst token -> PERMISSION_DENIED (analysts cannot ingest)
        let mut req_ana = Request::new(export_req.clone());
        req_ana
            .metadata_mut()
            .insert("authorization", "Bearer ana-secret".parse().unwrap());
        let err = svc.export(req_ana).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);

        // 3. Collector token -> OK & cryptographically sealed in immutable ledger
        let mut req_col = Request::new(export_req);
        req_col
            .metadata_mut()
            .insert("authorization", "Bearer col-secret".parse().unwrap());
        assert!(svc.export(req_col).await.is_ok());

        assert_eq!(store.head_seq(), 1);
        let rec = store.get_by_seq(1).unwrap().unwrap();
        assert_eq!(rec.frame.protocol, "otel.genai.grpc");
        assert_eq!(rec.frame.provider, "anthropic");
        assert_eq!(rec.frame.tokens.reasoning, 880);
        assert_eq!(rec.frame.latency_ms, 1250);
        assert_eq!(rec.frame.skills[0].name, "grpc-trace-audit");
        assert!(store.verify_ledger().unwrap().valid);
    }
}
