// Copyright 2026 TraceShark Contributors
// SPDX-License-Identifier: Apache-2.0

//! Multi-LLM Protocol Dissector Engine (TraceShark's equivalent of Wireshark's `epan`).
//!
//! Dissects raw LLM wire payloads, reverse-proxy captures, OTLP GenAI spans, and trace imports
//! from Anthropic, OpenAI (Chat & Responses), Google Gemini, DeepSeek / Ollama / vLLM,
//! OpenTelemetry GenAI, and TraceShark's canonical native format into unified [`TraceFrame`]s.

pub mod anthropic;
pub mod deepseek;
pub mod gemini;
pub mod openai;
pub mod otel;

use crate::model::{
    AgentContext, FrameKind, FrameStatus, IngestionSource, MessageItem, ReasoningBlock, SkillCall,
    TokenUsage, ToolCall, TraceFrame,
};
use chrono::Utc;
use serde_json::Value;
use std::collections::BTreeMap;
use uuid::Uuid;

/// Metadata supplied by the capture layer (reverse proxy, webhook, OTLP receiver, or file importer).
#[derive(Debug, Clone, Default)]
pub struct CaptureContext {
    pub ingestion_source: IngestionSource,
    pub source_host: String,
    pub dest_host: String,
    pub endpoint: String,
    pub provider_hint: Option<String>,
    pub trace_id_hint: Option<String>,
    pub span_id_hint: Option<String>,
    pub parent_span_id_hint: Option<String>,
    pub agent_name_hint: Option<String>,
    pub latency_ms: Option<u64>,
    pub http_status: Option<u16>,
    pub request_body: Option<Value>,
}

/// Dissect a JSON payload (single object or array of objects) into one or more canonical [`TraceFrame`]s.
pub fn dissect_json(payload: &Value, ctx: &CaptureContext) -> Result<Vec<TraceFrame>, String> {
    if let Some(arr) = payload.as_array() {
        let mut out = Vec::new();
        for item in arr {
            out.extend(dissect_json(item, ctx)?);
        }
        return Ok(out);
    }

    // 1. OpenTelemetry OTLP/HTTP JSON (`resourceSpans`)
    if payload.get("resourceSpans").is_some() || payload.get("resource_spans").is_some() {
        return otel::dissect_otlp(payload, ctx);
    }

    // 2. Native TraceShark canonical frame
    if payload.get("frame_id").is_some()
        && payload.get("trace_id").is_some()
        && payload.get("provider").is_some()
        && payload.get("model").is_some()
    {
        let mut frame: TraceFrame = serde_json::from_value(payload.clone())
            .map_err(|e| format!("invalid native TraceFrame: {}", e))?;
        if frame.ingestion_source == IngestionSource::Webhook
            && ctx.ingestion_source != IngestionSource::Webhook
        {
            frame.ingestion_source = ctx.ingestion_source.clone();
        }
        frame.tokens.normalize();
        frame.infer_frame_kind();
        return Ok(vec![frame]);
    }

    // 3. Explicit provider hint or structural auto-detection
    let hint = ctx
        .provider_hint
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();

    if hint == "anthropic" || is_anthropic_payload(payload) {
        return Ok(vec![anthropic::dissect(payload, ctx)]);
    }
    if hint == "gemini" || hint == "google" || is_gemini_payload(payload) {
        return Ok(vec![gemini::dissect(payload, ctx)]);
    }
    if hint == "deepseek" || hint == "ollama" || is_deepseek_or_ollama_payload(payload) {
        return Ok(vec![deepseek::dissect(payload, ctx)]);
    }
    if hint == "openai" || is_openai_payload(payload) {
        return Ok(vec![openai::dissect(payload, ctx)]);
    }

    // 4. Generic fallback dissector so no valid JSON trace is ever dropped
    Ok(vec![dissect_generic(payload, ctx)])
}

/// Dissect NDJSON / JSONL text or a JSON array/object string.
pub fn dissect_text_batch(input: &str, ctx: &CaptureContext) -> Result<Vec<TraceFrame>, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(vec![]);
    }
    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        return dissect_json(&val, ctx);
    }
    // Fallback to NDJSON line-by-line
    let mut frames = Vec::new();
    for (idx, line) in trimmed.lines().enumerate() {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(l)
            .map_err(|e| format!("NDJSON parse error on line {}: {}", idx + 1, e))?;
        frames.extend(dissect_json(&val, ctx)?);
    }
    Ok(frames)
}

fn is_anthropic_payload(v: &Value) -> bool {
    v.get("type").and_then(Value::as_str) == Some("message")
        && v.get("content").and_then(Value::as_array).is_some()
        || v.get("model")
            .and_then(Value::as_str)
            .map(|m| m.to_ascii_lowercase().contains("claude"))
            .unwrap_or(false)
}

fn is_gemini_payload(v: &Value) -> bool {
    v.get("candidates").and_then(Value::as_array).is_some()
        || v.get("usageMetadata").is_some()
        || v.get("modelVersion")
            .and_then(Value::as_str)
            .map(|m| m.to_ascii_lowercase().contains("gemini"))
            .unwrap_or(false)
}

fn is_deepseek_or_ollama_payload(v: &Value) -> bool {
    let model_match = v
        .get("model")
        .and_then(Value::as_str)
        .map(|m| {
            let l = m.to_ascii_lowercase();
            l.contains("deepseek") || l.contains("qwen") || l.contains("qwq") || l.contains("llama")
        })
        .unwrap_or(false);

    let has_reasoning_content = v
        .pointer("/choices/0/message/reasoning_content")
        .and_then(Value::as_str)
        .map(|s| !s.is_empty())
        .unwrap_or(false);

    let is_ollama_native = v.get("eval_count").is_some() && v.get("message").is_some();

    model_match || has_reasoning_content || is_ollama_native
}

fn is_openai_payload(v: &Value) -> bool {
    v.get("choices").and_then(Value::as_array).is_some()
        || v.get("object")
            .and_then(Value::as_str)
            .map(|o| o == "response" || o.starts_with("chat.completion"))
            .unwrap_or(false)
        || v.get("output").and_then(Value::as_array).is_some()
}

/// Extract skills automatically from tool calls whose names match skill invocation conventions.
pub fn infer_skills_from_tools(tool_calls: &[ToolCall]) -> Vec<SkillCall> {
    let mut skills = Vec::new();
    for tc in tool_calls {
        let lower = tc.name.to_ascii_lowercase();
        if lower.contains("skill") || lower.starts_with("skill:") || lower.starts_with("skill.") {
            let skill_name = tc
                .arguments
                .get("skill_name")
                .or_else(|| tc.arguments.get("name"))
                .or_else(|| tc.arguments.get("skill"))
                .and_then(Value::as_str)
                .map(|s| s.to_string())
                .unwrap_or_else(|| tc.name.clone());
            skills.push(SkillCall {
                name: skill_name,
                source: "tool_invocation".to_string(),
                trigger: tc.name.clone(),
                duration_ms: tc.duration_ms,
                status: if tc.is_error { "error" } else { "ok" }.to_string(),
                summary: format!("Invoked via tool {}", tc.name),
            });
        }
    }
    skills
}

/// Count approximate reasoning steps in a chain-of-thought block (numbered lists / paragraphs).
pub fn count_reasoning_steps(text: &str) -> u32 {
    let non_empty_paras = text
        .split("\n\n")
        .filter(|p| !p.trim().is_empty())
        .count();
    non_empty_paras.max(1) as u32
}

/// Estimate tokens from character length when provider doesn't split reasoning token count.
pub fn estimate_tokens(text: &str) -> u64 {
    ((text.len() as f64) / 4.0).ceil() as u64
}

/// Extract standard `messages` array from an optional captured request body.
pub fn extract_request_messages(req: Option<&Value>) -> Vec<MessageItem> {
    let mut out = Vec::new();
    let Some(req) = req else { return out };

    if let Some(sys) = req.get("system").and_then(Value::as_str) {
        out.push(MessageItem {
            role: "system".to_string(),
            content: sys.to_string(),
        });
    }
    if let Some(msgs) = req.get("messages").and_then(Value::as_array) {
        for m in msgs {
            let role = m
                .get("role")
                .and_then(Value::as_str)
                .unwrap_or("user")
                .to_string();
            let content = match m.get("content") {
                Some(Value::String(s)) => s.clone(),
                Some(Value::Array(parts)) => parts
                    .iter()
                    .filter_map(|p| {
                        p.get("text")
                            .and_then(Value::as_str)
                            .or_else(|| p.get("content").and_then(Value::as_str))
                    })
                    .collect::<Vec<_>>()
                    .join("\n"),
                Some(other) => other.to_string(),
                None => String::new(),
            };
            if !content.is_empty() {
                out.push(MessageItem { role, content });
            }
        }
    } else if let Some(input) = req.get("input") {
        match input {
            Value::String(s) => out.push(MessageItem {
                role: "user".to_string(),
                content: s.clone(),
            }),
            Value::Array(items) => {
                for item in items {
                    let role = item
                        .get("role")
                        .and_then(Value::as_str)
                        .unwrap_or("user")
                        .to_string();
                    let content = item
                        .get("content")
                        .and_then(Value::as_str)
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| item.to_string());
                    out.push(MessageItem { role, content });
                }
            }
            _ => {}
        }
    }
    out
}

pub fn base_frame(provider: &str, model: &str, protocol: &str, ctx: &CaptureContext) -> TraceFrame {
    TraceFrame {
        frame_id: Uuid::new_v4().to_string(),
        trace_id: ctx
            .trace_id_hint
            .clone()
            .unwrap_or_else(|| format!("trace-{}", &Uuid::new_v4().to_string()[..12])),
        span_id: ctx
            .span_id_hint
            .clone()
            .unwrap_or_else(|| format!("span-{}", &Uuid::new_v4().to_string()[..8])),
        parent_span_id: ctx.parent_span_id_hint.clone(),
        timestamp: Utc::now(),
        ingestion_source: ctx.ingestion_source.clone(),
        source_host: if ctx.source_host.is_empty() {
            "local-agent".to_string()
        } else {
            ctx.source_host.clone()
        },
        dest_host: ctx.dest_host.clone(),
        endpoint: ctx.endpoint.clone(),
        provider: provider.to_string(),
        model: model.to_string(),
        protocol: protocol.to_string(),
        frame_kind: FrameKind::Completion,
        status: match ctx.http_status {
            Some(429) => FrameStatus::RateLimited,
            Some(code) if code >= 400 => FrameStatus::Error,
            _ => FrameStatus::Ok,
        },
        http_status: ctx.http_status,
        latency_ms: ctx.latency_ms.unwrap_or(0),
        time_to_first_token_ms: None,
        tokens: TokenUsage::default(),
        cost_usd: 0.0,
        agent: AgentContext {
            agent_name: ctx
                .agent_name_hint
                .clone()
                .unwrap_or_else(|| "default-agent".to_string()),
            ..AgentContext::default()
        },
        reasoning_blocks: Vec::new(),
        tool_calls: Vec::new(),
        skills: Vec::new(),
        messages: extract_request_messages(ctx.request_body.as_ref()),
        response_text: String::new(),
        error_message: None,
        tags: Vec::new(),
        attributes: BTreeMap::new(),
        redaction_count: 0,
        raw_payload: None,
    }
}

fn dissect_generic(payload: &Value, ctx: &CaptureContext) -> TraceFrame {
    let provider = payload
        .get("provider")
        .and_then(Value::as_str)
        .or(ctx.provider_hint.as_deref())
        .unwrap_or("custom");
    let model = payload
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("unknown-model");
    let mut frame = base_frame(provider, model, "traceshark.generic", ctx);
    if frame.dest_host.is_empty() {
        frame.dest_host = payload
            .get("host")
            .and_then(Value::as_str)
            .unwrap_or("custom.llm.local")
            .to_string();
    }
    if let Some(tid) = payload.get("trace_id").and_then(Value::as_str) {
        frame.trace_id = tid.to_string();
    }
    if let Some(reason) = payload
        .get("reasoning")
        .or_else(|| payload.get("thinking"))
        .and_then(Value::as_str)
    {
        frame.reasoning_blocks.push(ReasoningBlock {
            index: 0,
            title: "Reasoning Trace".to_string(),
            content: reason.to_string(),
            redacted: false,
            signature: None,
            token_estimate: estimate_tokens(reason),
            step_count: count_reasoning_steps(reason),
        });
    }
    if let Some(resp) = payload
        .get("response")
        .or_else(|| payload.get("output"))
        .or_else(|| payload.get("text"))
        .and_then(Value::as_str)
    {
        frame.response_text = resp.to_string();
    }
    if let Some(err) = payload.get("error").and_then(Value::as_str) {
        frame.error_message = Some(err.to_string());
        frame.status = FrameStatus::Error;
    }
    frame.raw_payload = Some(payload.clone());
    frame.tokens.normalize();
    frame.infer_frame_kind();
    frame
}
