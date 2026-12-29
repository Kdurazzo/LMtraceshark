// Copyright 2026 TraceShark Contributors
// SPDX-License-Identifier: Apache-2.0

use crate::dissector::{
    base_frame, count_reasoning_steps, estimate_tokens, infer_skills_from_tools, CaptureContext,
};
use crate::model::{FrameStatus, IngestionSource, ReasoningBlock, SkillCall, ToolCall, TraceFrame};
use chrono::{TimeZone, Utc};
use serde_json::Value;
use std::collections::BTreeMap;

/// Dissect OpenTelemetry OTLP/HTTP JSON (`ExportTraceServiceRequest`) spans following
/// OpenTelemetry GenAI Semantic Conventions (`gen_ai.*`), OpenInference, and TraceShark attributes.
pub fn dissect_otlp(payload: &Value, ctx: &CaptureContext) -> Result<Vec<TraceFrame>, String> {
    let mut frames = Vec::new();
    let res_spans = payload
        .get("resourceSpans")
        .or_else(|| payload.get("resource_spans"))
        .and_then(Value::as_array)
        .ok_or_else(|| "missing resourceSpans array".to_string())?;

    for rs in res_spans {
        let resource_attrs = parse_otel_attrs(rs.pointer("/resource/attributes"));
        let service_name = resource_attrs
            .get("service.name")
            .and_then(Value::as_str)
            .unwrap_or("otel-service")
            .to_string();

        let scope_spans = rs
            .get("scopeSpans")
            .or_else(|| rs.get("scope_spans"))
            .and_then(Value::as_array);
        let Some(scope_spans) = scope_spans else {
            continue;
        };

        for ss in scope_spans {
            let Some(spans) = ss.get("spans").and_then(Value::as_array) else {
                continue;
            };
            for span in spans {
                frames.push(dissect_span(span, &service_name, &resource_attrs, ctx));
            }
        }
    }

    Ok(frames)
}

fn dissect_span(
    span: &Value,
    service_name: &str,
    resource_attrs: &BTreeMap<String, Value>,
    ctx: &CaptureContext,
) -> TraceFrame {
    let attrs = parse_otel_attrs(span.get("attributes"));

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
        .unwrap_or("otel-span");

    let mut local_ctx = ctx.clone();
    local_ctx.ingestion_source = IngestionSource::Otlp;
    if let Some(tid) = span.get("traceId").or_else(|| span.get("trace_id")).and_then(Value::as_str) {
        if !tid.is_empty() {
            local_ctx.trace_id_hint = Some(tid.to_string());
        }
    }
    if let Some(sid) = span.get("spanId").or_else(|| span.get("span_id")).and_then(Value::as_str) {
        if !sid.is_empty() {
            local_ctx.span_id_hint = Some(sid.to_string());
        }
    }
    if let Some(pid) = span
        .get("parentSpanId")
        .or_else(|| span.get("parent_span_id"))
        .and_then(Value::as_str)
    {
        if !pid.is_empty() {
            local_ctx.parent_span_id_hint = Some(pid.to_string());
        }
    }

    let mut frame = base_frame(provider, model, "otel.genai", &local_ctx);
    frame.source_host = resource_attrs
        .get("host.name")
        .and_then(Value::as_str)
        .unwrap_or(service_name)
        .to_string();
    frame.dest_host = attrs
        .get("server.address")
        .or_else(|| attrs.get("net.peer.name"))
        .and_then(Value::as_str)
        .unwrap_or("otel-collector")
        .to_string();
    frame.endpoint = span
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("/otlp/v1/traces")
        .to_string();

    // Timestamps (nanoseconds since epoch, often encoded as strings in OTLP JSON)
    let start_ns = parse_u64_field(span.get("startTimeUnixNano").or_else(|| span.get("start_time_unix_nano")));
    let end_ns = parse_u64_field(span.get("endTimeUnixNano").or_else(|| span.get("end_time_unix_nano")));
    if start_ns > 0 {
        let secs = (start_ns / 1_000_000_000) as i64;
        let nanos = (start_ns % 1_000_000_000) as u32;
        if let Some(dt) = Utc.timestamp_opt(secs, nanos).single() {
            frame.timestamp = dt;
        }
    }
    if end_ns > start_ns {
        frame.latency_ms = (end_ns - start_ns) / 1_000_000;
    }

    // Tokens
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
    frame.tokens.total = attr_u64(&attrs, &["gen_ai.usage.total_tokens", "llm.token_count.total"]);

    // Agent & Skill attributes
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
            source: "otel_attribute".to_string(),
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

    // Reasoning & completion attributes / events
    if let Some(reason) = attrs
        .get("gen_ai.reasoning")
        .or_else(|| attrs.get("traceshark.reasoning"))
        .and_then(Value::as_str)
    {
        frame.reasoning_blocks.push(ReasoningBlock {
            index: 0,
            title: "OTel GenAI Reasoning".to_string(),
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

    // Span events (e.g. gen_ai.content.reasoning, gen_ai.content.completion)
    if let Some(events) = span.get("events").and_then(Value::as_array) {
        for ev in events {
            let ev_name = ev.get("name").and_then(Value::as_str).unwrap_or("");
            let ev_attrs = parse_otel_attrs(ev.get("attributes"));
            if ev_name.contains("reasoning") || ev_name.contains("thinking") {
                if let Some(text) = ev_attrs
                    .get("gen_ai.reasoning")
                    .or_else(|| ev_attrs.get("content"))
                    .and_then(Value::as_str)
                {
                    let idx = frame.reasoning_blocks.len() as u32;
                    frame.reasoning_blocks.push(ReasoningBlock {
                        index: idx,
                        title: format!("OTel Event: {}", ev_name),
                        step_count: count_reasoning_steps(text),
                        token_estimate: estimate_tokens(text),
                        content: text.to_string(),
                        redacted: false,
                        signature: None,
                    });
                }
            }
        }
    }

    // Span status
    if let Some(status) = span.get("status") {
        let code = status.get("code").and_then(Value::as_i64).unwrap_or(0);
        if code == 2 {
            frame.status = FrameStatus::Error;
            frame.error_message = status
                .get("message")
                .and_then(Value::as_str)
                .map(|s| s.to_string())
                .or_else(|| Some("OTel span status ERROR".to_string()));
        }
    }

    frame.skills.extend(infer_skills_from_tools(&frame.tool_calls));
    frame.attributes = attrs;
    frame.raw_payload = Some(span.clone());
    frame.tokens.normalize();
    frame.infer_frame_kind();
    frame
}

fn parse_otel_attrs(val: Option<&Value>) -> BTreeMap<String, Value> {
    let mut map = BTreeMap::new();
    let Some(arr) = val.and_then(Value::as_array) else {
        return map;
    };
    for item in arr {
        let Some(key) = item.get("key").and_then(Value::as_str) else {
            continue;
        };
        if let Some(vobj) = item.get("value").and_then(Value::as_object) {
            let extracted = if let Some(s) = vobj.get("stringValue") {
                s.clone()
            } else if let Some(i) = vobj.get("intValue") {
                if let Some(s) = i.as_str() {
                    s.parse::<i64>()
                        .map(|n| Value::Number(n.into()))
                        .unwrap_or_else(|_| i.clone())
                } else {
                    i.clone()
                }
            } else if let Some(d) = vobj.get("doubleValue") {
                d.clone()
            } else if let Some(b) = vobj.get("boolValue") {
                b.clone()
            } else {
                Value::Object(vobj.clone())
            };
            map.insert(key.to_string(), extracted);
        }
    }
    map
}

fn parse_u64_field(v: Option<&Value>) -> u64 {
    match v {
        Some(Value::Number(n)) => n.as_u64().unwrap_or(0),
        Some(Value::String(s)) => s.parse::<u64>().unwrap_or(0),
        _ => 0,
    }
}

fn attr_u64(attrs: &BTreeMap<String, Value>, keys: &[&str]) -> u64 {
    for k in keys {
        if let Some(v) = attrs.get(*k) {
            let parsed = parse_u64_field(Some(v));
            if parsed > 0 {
                return parsed;
            }
        }
    }
    0
}
