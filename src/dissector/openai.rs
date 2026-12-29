// Copyright 2026 TraceShark Contributors
// SPDX-License-Identifier: Apache-2.0

use crate::dissector::{
    base_frame, count_reasoning_steps, estimate_tokens, infer_skills_from_tools, CaptureContext,
};
use crate::model::{FrameStatus, ReasoningBlock, ToolCall, TraceFrame};
use serde_json::Value;

/// Dissect OpenAI Chat Completions and OpenAI Responses API payloads (including o1/o3/o4 reasoning).
pub fn dissect(payload: &Value, ctx: &CaptureContext) -> TraceFrame {
    let model = payload
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("openai-unknown");

    let is_responses_api = payload.get("object").and_then(Value::as_str) == Some("response")
        || payload.get("output").and_then(Value::as_array).is_some();

    let protocol = if is_responses_api {
        "openai.responses"
    } else {
        "openai.chat"
    };

    let mut frame = base_frame("openai", model, protocol, ctx);
    if frame.dest_host.is_empty() {
        frame.dest_host = "api.openai.com".to_string();
    }
    if frame.endpoint.is_empty() {
        frame.endpoint = if is_responses_api {
            "/v1/responses".to_string()
        } else {
            "/v1/chat/completions".to_string()
        };
    }

    if let Some(id) = payload.get("id").and_then(Value::as_str) {
        frame
            .attributes
            .insert("openai.id".to_string(), Value::String(id.to_string()));
    }

    if let Some(err) = payload.get("error").filter(|v| !v.is_null()) {
        let msg = err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("OpenAI API error");
        frame.error_message = Some(msg.to_string());
        frame.status = FrameStatus::Error;
    }

    if is_responses_api {
        dissect_responses_api(payload, &mut frame);
    } else {
        dissect_chat_completions(payload, &mut frame);
    }

    frame.skills.extend(infer_skills_from_tools(&frame.tool_calls));
    frame.raw_payload = Some(payload.clone());
    frame.tokens.normalize();
    frame.infer_frame_kind();
    frame
}

fn dissect_responses_api(payload: &Value, frame: &mut TraceFrame) {
    let mut text_parts = Vec::new();
    let mut r_idx = 0u32;

    if let Some(outputs) = payload.get("output").and_then(Value::as_array) {
        for item in outputs {
            let item_type = item.get("type").and_then(Value::as_str).unwrap_or("");
            match item_type {
                "reasoning" => {
                    let mut summaries = Vec::new();
                    if let Some(sum_arr) = item.get("summary").and_then(Value::as_array) {
                        for s in sum_arr {
                            if let Some(t) = s.get("text").and_then(Value::as_str) {
                                summaries.push(t.to_string());
                            }
                        }
                    }
                    let text = if summaries.is_empty() {
                        "[Encrypted / summary-omitted reasoning item]".to_string()
                    } else {
                        summaries.join("\n\n")
                    };
                    frame.reasoning_blocks.push(ReasoningBlock {
                        index: r_idx,
                        title: format!("OpenAI Reasoning Summary #{}", r_idx + 1),
                        step_count: count_reasoning_steps(&text),
                        token_estimate: estimate_tokens(&text),
                        content: text,
                        redacted: summaries.is_empty(),
                        signature: item
                            .get("encrypted_content")
                            .and_then(Value::as_str)
                            .map(|s| format!("enc:{}B", s.len())),
                    });
                    r_idx += 1;
                }
                "function_call" => {
                    let name = item
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("function")
                        .to_string();
                    let call_id = item
                        .get("call_id")
                        .or_else(|| item.get("id"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let args = match item.get("arguments") {
                        Some(Value::String(s)) => {
                            serde_json::from_str(s).unwrap_or_else(|_| Value::String(s.clone()))
                        }
                        Some(v) => v.clone(),
                        None => Value::Null,
                    };
                    frame.tool_calls.push(ToolCall {
                        call_id,
                        name,
                        arguments: args,
                        result: None,
                        duration_ms: None,
                        is_error: false,
                    });
                }
                "message" => {
                    if let Some(contents) = item.get("content").and_then(Value::as_array) {
                        for c in contents {
                            if let Some(t) = c.get("text").and_then(Value::as_str) {
                                text_parts.push(t.to_string());
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    frame.response_text = text_parts.join("\n");

    if let Some(usage) = payload.get("usage") {
        let input = usage.get("input_tokens").and_then(Value::as_u64).unwrap_or(0);
        let output = usage
            .get("output_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let reasoning = usage
            .pointer("/output_tokens_details/reasoning_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let cached = usage
            .pointer("/input_tokens_details/cached_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let total = usage
            .get("total_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(input + output);

        frame.tokens.input = input;
        frame.tokens.cached = cached;
        frame.tokens.reasoning = reasoning;
        frame.tokens.output = output.saturating_sub(reasoning);
        frame.tokens.total = total;
    }
}

fn dissect_chat_completions(payload: &Value, frame: &mut TraceFrame) {
    if let Some(choice) = payload.pointer("/choices/0") {
        if let Some(finish) = choice.get("finish_reason").and_then(Value::as_str) {
            frame.attributes.insert(
                "openai.finish_reason".to_string(),
                Value::String(finish.to_string()),
            );
        }
        if let Some(msg) = choice.get("message") {
            if let Some(rc) = msg.get("reasoning_content").and_then(Value::as_str) {
                if !rc.is_empty() {
                    frame.reasoning_blocks.push(ReasoningBlock {
                        index: 0,
                        title: "Reasoning Content".to_string(),
                        step_count: count_reasoning_steps(rc),
                        token_estimate: estimate_tokens(rc),
                        content: rc.to_string(),
                        redacted: false,
                        signature: None,
                    });
                }
            }
            if let Some(content) = msg.get("content").and_then(Value::as_str) {
                frame.response_text = content.to_string();
            }
            if let Some(tcs) = msg.get("tool_calls").and_then(Value::as_array) {
                for tc in tcs {
                    let call_id = tc
                        .get("id")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let name = tc
                        .pointer("/function/name")
                        .and_then(Value::as_str)
                        .unwrap_or("tool")
                        .to_string();
                    let args = match tc.pointer("/function/arguments") {
                        Some(Value::String(s)) => {
                            serde_json::from_str(s).unwrap_or_else(|_| Value::String(s.clone()))
                        }
                        Some(v) => v.clone(),
                        None => Value::Null,
                    };
                    frame.tool_calls.push(ToolCall {
                        call_id,
                        name,
                        arguments: args,
                        result: None,
                        duration_ms: None,
                        is_error: false,
                    });
                }
            }
        }
    }

    if let Some(usage) = payload.get("usage") {
        let input = usage
            .get("prompt_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let output = usage
            .get("completion_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let reasoning = usage
            .pointer("/completion_tokens_details/reasoning_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let cached = usage
            .pointer("/prompt_tokens_details/cached_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let total = usage
            .get("total_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(input + output);

        frame.tokens.input = input;
        frame.tokens.cached = cached;
        frame.tokens.reasoning = reasoning;
        frame.tokens.output = output.saturating_sub(reasoning);
        frame.tokens.total = total;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dissects_openai_responses_reasoning() {
        let payload = serde_json::json!({
            "id": "resp_123",
            "object": "response",
            "model": "o3-mini",
            "output": [
                {
                    "type": "reasoning",
                    "summary": [
                        { "type": "summary_text", "text": "Checking SQL index selectivity before generating migration." }
                    ]
                },
                {
                    "type": "function_call",
                    "call_id": "call_1",
                    "name": "run_sql_explain",
                    "arguments": "{\"query\":\"EXPLAIN SELECT * FROM traces\"}"
                }
            ],
            "usage": {
                "input_tokens": 420,
                "output_tokens": 950,
                "output_tokens_details": { "reasoning_tokens": 820 },
                "total_tokens": 1370
            }
        });

        let frame = dissect(&payload, &CaptureContext::default());
        assert_eq!(frame.protocol, "openai.responses");
        assert_eq!(frame.tokens.reasoning, 820);
        assert_eq!(frame.tokens.output, 130);
        assert_eq!(frame.reasoning_blocks.len(), 1);
        assert_eq!(frame.tool_calls.len(), 1);
        assert_eq!(frame.tool_calls[0].name, "run_sql_explain");
    }
}
