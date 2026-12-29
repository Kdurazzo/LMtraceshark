// Copyright 2026 TraceShark Contributors
// SPDX-License-Identifier: Apache-2.0

use crate::dissector::{
    base_frame, count_reasoning_steps, estimate_tokens, infer_skills_from_tools, CaptureContext,
};
use crate::model::{FrameStatus, ReasoningBlock, ToolCall, TraceFrame};
use serde_json::Value;

/// Dissect Google Gemini `generateContent` responses (thought parts, `thoughtsTokenCount`, `functionCall`).
pub fn dissect(payload: &Value, ctx: &CaptureContext) -> TraceFrame {
    let model = payload
        .get("modelVersion")
        .or_else(|| payload.get("model"))
        .and_then(Value::as_str)
        .unwrap_or("gemini-2.5-pro");

    let mut frame = base_frame("gemini", model, "gemini.generate", ctx);
    if frame.dest_host.is_empty() {
        frame.dest_host = "generativelanguage.googleapis.com".to_string();
    }
    if frame.endpoint.is_empty() {
        frame.endpoint = format!("/v1beta/models/{}:generateContent", model);
    }

    if let Some(err) = payload.get("error") {
        let msg = err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("Gemini API error");
        frame.error_message = Some(msg.to_string());
        frame.status = FrameStatus::Error;
    }

    let mut text_parts = Vec::new();
    let mut r_idx = 0u32;

    if let Some(cand) = payload.pointer("/candidates/0") {
        if let Some(finish) = cand.get("finishReason").and_then(Value::as_str) {
            frame.attributes.insert(
                "gemini.finish_reason".to_string(),
                Value::String(finish.to_string()),
            );
        }
        if let Some(parts) = cand.pointer("/content/parts").and_then(Value::as_array) {
            for part in parts {
                let is_thought = part
                    .get("thought")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if is_thought {
                    if let Some(text) = part.get("text").and_then(Value::as_str) {
                        frame.reasoning_blocks.push(ReasoningBlock {
                            index: r_idx,
                            title: format!("Gemini Thought Summary #{}", r_idx + 1),
                            step_count: count_reasoning_steps(text),
                            token_estimate: estimate_tokens(text),
                            content: text.to_string(),
                            redacted: false,
                            signature: part
                                .get("thoughtSignature")
                                .and_then(Value::as_str)
                                .map(|s| s.to_string()),
                        });
                        r_idx += 1;
                    }
                } else if let Some(fc) = part.get("functionCall") {
                    let name = fc
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("function_call")
                        .to_string();
                    let args = fc.get("args").cloned().unwrap_or(Value::Null);
                    frame.tool_calls.push(ToolCall {
                        call_id: fc
                            .get("id")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                        name,
                        arguments: args,
                        result: None,
                        duration_ms: None,
                        is_error: false,
                    });
                } else if let Some(text) = part.get("text").and_then(Value::as_str) {
                    text_parts.push(text.to_string());
                }
            }
        }
    }

    frame.response_text = text_parts.join("\n");
    frame.skills.extend(infer_skills_from_tools(&frame.tool_calls));

    if let Some(usage) = payload.get("usageMetadata") {
        let input = usage
            .get("promptTokenCount")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let output = usage
            .get("candidatesTokenCount")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let reasoning = usage
            .get("thoughtsTokenCount")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let cached = usage
            .get("cachedContentTokenCount")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let total = usage
            .get("totalTokenCount")
            .and_then(Value::as_u64)
            .unwrap_or(input + output + reasoning);

        frame.tokens.input = input;
        frame.tokens.output = output;
        frame.tokens.reasoning = reasoning;
        frame.tokens.cached = cached;
        frame.tokens.total = total;
    }

    frame.raw_payload = Some(payload.clone());
    frame.tokens.normalize();
    frame.infer_frame_kind();
    frame
}
