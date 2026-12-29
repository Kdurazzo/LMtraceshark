// Copyright 2026 TraceShark Contributors
// SPDX-License-Identifier: Apache-2.0

use crate::dissector::{
    base_frame, count_reasoning_steps, estimate_tokens, infer_skills_from_tools, CaptureContext,
};
use crate::model::{FrameStatus, ReasoningBlock, ToolCall, TraceFrame};
use serde_json::Value;

/// Dissect an Anthropic Messages API response (`thinking`, `redacted_thinking`, `tool_use`, `text`).
pub fn dissect(payload: &Value, ctx: &CaptureContext) -> TraceFrame {
    let model = payload
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("claude-unknown");
    let mut frame = base_frame("anthropic", model, "anthropic.messages", ctx);

    if frame.dest_host.is_empty() {
        frame.dest_host = "api.anthropic.com".to_string();
    }
    if frame.endpoint.is_empty() {
        frame.endpoint = "/v1/messages".to_string();
    }
    if let Some(id) = payload.get("id").and_then(Value::as_str) {
        frame
            .attributes
            .insert("anthropic.message_id".to_string(), Value::String(id.to_string()));
    }
    if let Some(stop_reason) = payload.get("stop_reason").and_then(Value::as_str) {
        frame.attributes.insert(
            "anthropic.stop_reason".to_string(),
            Value::String(stop_reason.to_string()),
        );
    }

    // Error response handling
    if let Some(err) = payload.get("error") {
        let msg = err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("Anthropic API error");
        frame.error_message = Some(msg.to_string());
        frame.status = FrameStatus::Error;
    }

    // Content blocks dissection
    let mut text_parts = Vec::new();
    let mut reasoning_idx = 0u32;
    let mut estimated_reasoning_tokens = 0u64;

    if let Some(blocks) = payload.get("content").and_then(Value::as_array) {
        for block in blocks {
            let btype = block.get("type").and_then(Value::as_str).unwrap_or("");
            match btype {
                "thinking" => {
                    let text = block
                        .get("thinking")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let sig = block
                        .get("signature")
                        .and_then(Value::as_str)
                        .map(|s| s.to_string());
                    let est = estimate_tokens(&text);
                    estimated_reasoning_tokens += est;
                    frame.reasoning_blocks.push(ReasoningBlock {
                        index: reasoning_idx,
                        title: format!("Anthropic Extended Thinking #{}", reasoning_idx + 1),
                        step_count: count_reasoning_steps(&text),
                        token_estimate: est,
                        content: text,
                        redacted: false,
                        signature: sig,
                    });
                    reasoning_idx += 1;
                }
                "redacted_thinking" => {
                    let data = block
                        .get("data")
                        .and_then(Value::as_str)
                        .unwrap_or("[cryptographically redacted by provider]");
                    frame.reasoning_blocks.push(ReasoningBlock {
                        index: reasoning_idx,
                        title: format!("Anthropic Redacted Thinking #{}", reasoning_idx + 1),
                        content: format!("[Redacted thinking payload: {} bytes]", data.len()),
                        redacted: true,
                        signature: None,
                        token_estimate: 0,
                        step_count: 1,
                    });
                    reasoning_idx += 1;
                }
                "tool_use" => {
                    let name = block
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown_tool")
                        .to_string();
                    let call_id = block
                        .get("id")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let args = block.get("input").cloned().unwrap_or(Value::Null);
                    frame.tool_calls.push(ToolCall {
                        call_id,
                        name,
                        arguments: args,
                        result: None,
                        duration_ms: None,
                        is_error: false,
                    });
                }
                "text" => {
                    if let Some(t) = block.get("text").and_then(Value::as_str) {
                        text_parts.push(t.to_string());
                    }
                }
                _ => {}
            }
        }
    }

    frame.response_text = text_parts.join("\n");
    frame.skills.extend(infer_skills_from_tools(&frame.tool_calls));

    if let Some(usage) = payload.get("usage") {
        let input = usage.get("input_tokens").and_then(Value::as_u64).unwrap_or(0);
        let output = usage.get("output_tokens").and_then(Value::as_u64).unwrap_or(0);
        let cached = usage
            .get("cache_read_input_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let reasoning = usage
            .get("thinking_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(estimated_reasoning_tokens.min(output));

        frame.tokens.input = input;
        frame.tokens.cached = cached;
        frame.tokens.reasoning = reasoning;
        frame.tokens.output = output.saturating_sub(reasoning);
        frame.tokens.total = input + output;
    }

    frame.raw_payload = Some(payload.clone());
    frame.tokens.normalize();
    frame.infer_frame_kind();
    frame
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dissects_anthropic_thinking_and_tool_use() {
        let payload = serde_json::json!({
            "id": "msg_01ABC",
            "type": "message",
            "model": "claude-sonnet-4-20250514",
            "stop_reason": "tool_use",
            "content": [
                {
                    "type": "thinking",
                    "thinking": "Step 1: Verify cluster health.\n\nStep 2: Call kubectl tool.",
                    "signature": "sig_xyz123"
                },
                {
                    "type": "tool_use",
                    "id": "toolu_01",
                    "name": "lookup_skill",
                    "input": { "skill_name": "k8s-triage" }
                },
                {
                    "type": "text",
                    "text": "Loading the Kubernetes triage skill."
                }
            ],
            "usage": {
                "input_tokens": 512,
                "output_tokens": 180,
                "cache_read_input_tokens": 128
            }
        });

        let frame = dissect(&payload, &CaptureContext::default());
        assert_eq!(frame.provider, "anthropic");
        assert_eq!(frame.reasoning_blocks.len(), 1);
        assert_eq!(frame.reasoning_blocks[0].step_count, 2);
        assert_eq!(frame.tool_calls.len(), 1);
        assert_eq!(frame.skills.len(), 1);
        assert_eq!(frame.skills[0].name, "k8s-triage");
        assert_eq!(frame.tokens.cached, 128);
    }
}
