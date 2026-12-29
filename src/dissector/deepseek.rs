// Copyright 2026 TraceShark Contributors
// SPDX-License-Identifier: Apache-2.0

use crate::dissector::{
    base_frame, count_reasoning_steps, estimate_tokens, infer_skills_from_tools, CaptureContext,
};
use crate::model::{ReasoningBlock, ToolCall, TraceFrame};
use regex::Regex;
use serde_json::Value;
use std::sync::OnceLock;

fn think_tag_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?s)<(?:think|reasoning)>(.*?)</(?:think|reasoning)>").unwrap())
}

/// Dissect DeepSeek R1, Ollama, vLLM, and OpenAI-compatible reasoning models
/// supporting both `reasoning_content` fields and inline `<think>...</think>` blocks.
pub fn dissect(payload: &Value, ctx: &CaptureContext) -> TraceFrame {
    let model = payload
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("deepseek-reasoner");

    let is_ollama = payload.get("eval_count").is_some()
        || ctx.provider_hint.as_deref() == Some("ollama");
    let provider = if is_ollama { "ollama" } else { "deepseek" };
    let protocol = if is_ollama {
        "ollama.chat"
    } else {
        "deepseek.reasoner"
    };

    let mut frame = base_frame(provider, model, protocol, ctx);
    if frame.dest_host.is_empty() {
        frame.dest_host = if is_ollama {
            "ollama.local:11434".to_string()
        } else {
            "api.deepseek.com".to_string()
        };
    }
    if frame.endpoint.is_empty() {
        frame.endpoint = if is_ollama {
            "/api/chat".to_string()
        } else {
            "/v1/chat/completions".to_string()
        };
    }

    // Extract raw text + optional explicit `reasoning_content`
    let (explicit_reasoning, raw_content, raw_tool_calls) = if is_ollama {
        let msg = payload.get("message");
        let rc = msg
            .and_then(|m| m.get("thinking").or_else(|| m.get("reasoning_content")))
            .and_then(Value::as_str);
        let content = msg
            .and_then(|m| m.get("content"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let tcs = msg.and_then(|m| m.get("tool_calls")).and_then(Value::as_array);
        (rc, content, tcs)
    } else {
        let msg = payload.pointer("/choices/0/message");
        let rc = msg
            .and_then(|m| m.get("reasoning_content"))
            .and_then(Value::as_str);
        let content = msg
            .and_then(|m| m.get("content"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let tcs = msg.and_then(|m| m.get("tool_calls")).and_then(Value::as_array);
        (rc, content, tcs)
    };

    let mut r_idx = 0u32;
    let mut est_reasoning_tokens = 0u64;

    if let Some(rc) = explicit_reasoning {
        if !rc.trim().is_empty() {
            let est = estimate_tokens(rc);
            est_reasoning_tokens += est;
            frame.reasoning_blocks.push(ReasoningBlock {
                index: r_idx,
                title: format!("{} Reasoning Stream", provider.to_ascii_uppercase()),
                step_count: count_reasoning_steps(rc),
                token_estimate: est,
                content: rc.trim().to_string(),
                redacted: false,
                signature: None,
            });
            r_idx += 1;
        }
    }

    // Parse inline <think>...</think> blocks if present in model output
    let re = think_tag_regex();
    for cap in re.captures_iter(raw_content) {
        if let Some(m) = cap.get(1) {
            let text = m.as_str().trim();
            if !text.is_empty() {
                let est = estimate_tokens(text);
                est_reasoning_tokens += est;
                frame.reasoning_blocks.push(ReasoningBlock {
                    index: r_idx,
                    title: format!("Inline <think> Block #{}", r_idx + 1),
                    step_count: count_reasoning_steps(text),
                    token_estimate: est,
                    content: text.to_string(),
                    redacted: false,
                    signature: None,
                });
                r_idx += 1;
            }
        }
    }

    frame.response_text = re.replace_all(raw_content, "").trim().to_string();

    if let Some(tcs) = raw_tool_calls {
        for tc in tcs {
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
                call_id: tc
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
        }
    }
    frame.skills.extend(infer_skills_from_tools(&frame.tool_calls));

    if is_ollama {
        let input = payload
            .get("prompt_eval_count")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let output = payload
            .get("eval_count")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        frame.tokens.input = input;
        frame.tokens.reasoning = est_reasoning_tokens.min(output);
        frame.tokens.output = output.saturating_sub(frame.tokens.reasoning);
        frame.tokens.total = input + output;
        if frame.latency_ms == 0 {
            if let Some(ns) = payload.get("total_duration").and_then(Value::as_u64) {
                frame.latency_ms = ns / 1_000_000;
            }
        }
    } else if let Some(usage) = payload.get("usage") {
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
            .unwrap_or(est_reasoning_tokens.min(output));
        let cached = usage
            .get("prompt_cache_hit_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        frame.tokens.input = input;
        frame.tokens.cached = cached;
        frame.tokens.reasoning = reasoning;
        frame.tokens.output = output.saturating_sub(reasoning);
        frame.tokens.total = usage
            .get("total_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(input + output);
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
    fn dissects_inline_think_tags_from_local_model() {
        let payload = serde_json::json!({
            "model": "qwen3:32b",
            "message": {
                "role": "assistant",
                "content": "<think>First analyze the packet loss.\n\nSecond verify MTU.</think>\nMTU mismatch detected on eth0."
            },
            "prompt_eval_count": 210,
            "eval_count": 64,
            "total_duration": 1450000000u64
        });

        let frame = dissect(&payload, &CaptureContext::default());
        assert_eq!(frame.provider, "ollama");
        assert_eq!(frame.reasoning_blocks.len(), 1);
        assert_eq!(frame.reasoning_blocks[0].step_count, 2);
        assert_eq!(frame.response_text, "MTU mismatch detected on eth0.");
        assert_eq!(frame.latency_ms, 1450);
    }
}
