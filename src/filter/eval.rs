// Copyright 2026 TraceShark Contributors
// SPDX-License-Identifier: Apache-2.0

use crate::filter::parser::{CompareOp, Expr, Literal};
use crate::model::{FrameStatus, SealedRecord};

#[derive(Debug, Clone)]
enum FieldVal {
    Str(String),
    Num(f64),
    Bool(bool),
}

pub fn eval_expr(expr: &Expr, record: &SealedRecord) -> bool {
    match expr {
        Expr::And(a, b) => eval_expr(a, record) && eval_expr(b, record),
        Expr::Or(a, b) => eval_expr(a, record) || eval_expr(b, record),
        Expr::Not(inner) => !eval_expr(inner, record),
        Expr::Exists(field) => eval_exists(field, record),
        Expr::Compare { field, op, value } => {
            let vals = extract_field(field, record);
            if vals.is_empty() {
                return false;
            }
            match op {
                // For != on multi-valued fields (e.g. tool.name != "bash"), require ALL values to not equal.
                CompareOp::Ne => vals.iter().all(|v| compare_val(v, *op, value)),
                _ => vals.iter().any(|v| compare_val(v, *op, value)),
            }
        }
        Expr::Matches { regex, field, .. } => {
            let vals = extract_field(field, record);
            vals.iter().any(|v| match v {
                FieldVal::Str(s) => regex.is_match(s),
                FieldVal::Num(n) => regex.is_match(&n.to_string()),
                FieldVal::Bool(b) => regex.is_match(&b.to_string()),
            })
        }
        Expr::InSet { field, values } => {
            let vals = extract_field(field, record);
            vals.iter()
                .any(|v| values.iter().any(|lit| compare_val(v, CompareOp::Eq, lit)))
        }
    }
}

fn eval_exists(field: &str, record: &SealedRecord) -> bool {
    let vals = extract_field(field, record);
    if vals.is_empty() {
        return false;
    }
    vals.iter().any(|v| match v {
        FieldVal::Bool(b) => *b,
        FieldVal::Num(n) => *n != 0.0,
        FieldVal::Str(s) => !s.is_empty(),
    })
}

fn compare_val(val: &FieldVal, op: CompareOp, lit: &Literal) -> bool {
    match (val, lit) {
        (FieldVal::Num(a), Literal::Number(b)) => match op {
            CompareOp::Eq => (*a - *b).abs() < 1e-9,
            CompareOp::Ne => (*a - *b).abs() >= 1e-9,
            CompareOp::Gt => *a > *b,
            CompareOp::Ge => *a >= *b,
            CompareOp::Lt => *a < *b,
            CompareOp::Le => *a <= *b,
            CompareOp::Contains => a.to_string().contains(&b.to_string()),
            CompareOp::IContains => a
                .to_string()
                .to_ascii_lowercase()
                .contains(&b.to_string().to_ascii_lowercase()),
        },
        (FieldVal::Bool(a), Literal::Bool(b)) => match op {
            CompareOp::Eq => a == b,
            CompareOp::Ne => a != b,
            _ => false,
        },
        (FieldVal::Str(a), Literal::Str(b)) => match op {
            CompareOp::Eq => a == b,
            CompareOp::Ne => a != b,
            CompareOp::Gt => a > b,
            CompareOp::Ge => a >= b,
            CompareOp::Lt => a < b,
            CompareOp::Le => a <= b,
            CompareOp::Contains => a.contains(b.as_str()),
            CompareOp::IContains => a.to_ascii_lowercase().contains(&b.to_ascii_lowercase()),
        },
        // Cross-type convenience (e.g. comparing stringified number)
        (FieldVal::Str(a), Literal::Number(b)) => {
            if let Ok(an) = a.parse::<f64>() {
                compare_val(&FieldVal::Num(an), op, lit)
            } else {
                compare_val(val, op, &Literal::Str(b.to_string()))
            }
        }
        (FieldVal::Num(a), Literal::Str(b)) => {
            if let Ok(bn) = b.parse::<f64>() {
                compare_val(val, op, &Literal::Number(bn))
            } else {
                compare_val(&FieldVal::Str(a.to_string()), op, lit)
            }
        }
        (FieldVal::Bool(a), Literal::Str(b)) => {
            compare_val(&FieldVal::Str(a.to_string()), op, &Literal::Str(b.to_ascii_lowercase()))
        }
        _ => false,
    }
}

fn extract_field(field: &str, rec: &SealedRecord) -> Vec<FieldVal> {
    let f = &rec.frame;
    match field.to_ascii_lowercase().as_str() {
        "frame.number" | "seq" => vec![FieldVal::Num(rec.seq as f64)],
        "frame.id" => vec![FieldVal::Str(f.frame_id.clone())],
        "frame.kind" | "kind" => vec![FieldVal::Str(f.frame_kind.as_str().to_string())],
        "frame.source" | "source" => vec![FieldVal::Str(
            serde_json::to_value(&f.ingestion_source)
                .ok()
                .and_then(|v| v.as_str().map(|s| s.to_string()))
                .unwrap_or_default(),
        )],
        "trace.id" | "flow.id" => vec![FieldVal::Str(f.trace_id.clone())],
        "span.id" => vec![FieldVal::Str(f.span_id.clone())],
        "parent.id" | "parent_span.id" => f
            .parent_span_id
            .iter()
            .map(|s| FieldVal::Str(s.clone()))
            .collect(),
        "host" => vec![
            FieldVal::Str(f.source_host.clone()),
            FieldVal::Str(f.dest_host.clone()),
        ],
        "host.src" | "src.host" => vec![FieldVal::Str(f.source_host.clone())],
        "host.dst" | "dst.host" => vec![FieldVal::Str(f.dest_host.clone())],
        "endpoint" => vec![FieldVal::Str(f.endpoint.clone())],
        "llm.provider" | "provider" => vec![FieldVal::Str(f.provider.clone())],
        "llm.model" | "model" => vec![FieldVal::Str(f.model.clone())],
        "llm.protocol" | "protocol" => vec![FieldVal::Str(f.protocol.clone())],
        "status" => vec![FieldVal::Str(f.status.as_str().to_string())],
        "http.status" => f
            .http_status
            .into_iter()
            .map(|c| FieldVal::Num(c as f64))
            .collect(),
        "latency_ms" | "latency" => vec![FieldVal::Num(f.latency_ms as f64)],
        "ttft_ms" => f
            .time_to_first_token_ms
            .into_iter()
            .map(|v| FieldVal::Num(v as f64))
            .collect(),
        "cost.usd" | "cost" => vec![FieldVal::Num(f.cost_usd)],
        "tokens.input" => vec![FieldVal::Num(f.tokens.input as f64)],
        "tokens.output" => vec![FieldVal::Num(f.tokens.output as f64)],
        "tokens.reasoning" => vec![FieldVal::Num(f.tokens.reasoning as f64)],
        "tokens.cached" => vec![FieldVal::Num(f.tokens.cached as f64)],
        "tokens.total" => vec![FieldVal::Num(f.tokens.total as f64)],
        "reasoning.present" | "reasoning" => vec![FieldVal::Bool(
            !f.reasoning_blocks.is_empty() || f.tokens.reasoning > 0,
        )],
        "reasoning.steps" => vec![FieldVal::Num(f.total_reasoning_steps() as f64)],
        "reasoning.ratio" => vec![FieldVal::Num(f.reasoning_ratio())],
        "reasoning.redacted" => vec![FieldVal::Bool(
            f.reasoning_blocks.iter().any(|b| b.redacted),
        )],
        "reasoning.text" => f
            .reasoning_blocks
            .iter()
            .map(|b| FieldVal::Str(b.content.clone()))
            .collect(),
        "tool.count" => vec![FieldVal::Num(f.tool_calls.len() as f64)],
        "tool.name" | "tool" => f
            .tool_calls
            .iter()
            .map(|t| FieldVal::Str(t.name.clone()))
            .collect(),
        "tool.error" => vec![FieldVal::Bool(f.tool_calls.iter().any(|t| t.is_error))],
        "tool.args" => f
            .tool_calls
            .iter()
            .map(|t| FieldVal::Str(t.arguments.to_string()))
            .collect(),
        "skill.count" => vec![FieldVal::Num(f.skills.len() as f64)],
        "skill.name" | "skill" => f
            .skills
            .iter()
            .map(|s| FieldVal::Str(s.name.clone()))
            .collect(),
        "agent.name" | "agent" => vec![FieldVal::Str(f.agent.agent_name.clone())],
        "agent.id" => vec![FieldVal::Str(f.agent.agent_id.clone())],
        "agent.role" => vec![FieldVal::Str(f.agent.role.clone())],
        "agent.handoff" => vec![FieldVal::Bool(
            f.agent.handoff_to.is_some() || f.agent.handoff_from.is_some(),
        )],
        "agent.handoff_to" => f
            .agent
            .handoff_to
            .iter()
            .map(|s| FieldVal::Str(s.clone()))
            .collect(),
        "agent.handoff_from" => f
            .agent
            .handoff_from
            .iter()
            .map(|s| FieldVal::Str(s.clone()))
            .collect(),
        "agent.depth" => vec![FieldVal::Num(f.agent.depth as f64)],
        "prompt.text" => f
            .messages
            .iter()
            .map(|m| FieldVal::Str(m.content.clone()))
            .collect(),
        "response.text" => vec![FieldVal::Str(f.response_text.clone())],
        "error" => vec![FieldVal::Bool(
            f.status == FrameStatus::Error
                || f.status == FrameStatus::RateLimited
                || f.error_message.is_some(),
        )],
        "error.message" => f
            .error_message
            .iter()
            .map(|e| FieldVal::Str(e.clone()))
            .collect(),
        "tag" | "tags" => f.tags.iter().map(|t| FieldVal::Str(t.clone())).collect(),
        "security.redactions" => vec![FieldVal::Num(f.redaction_count as f64)],
        "integrity.hash" => vec![FieldVal::Str(rec.record_hash.clone())],
        other => {
            // Dynamic lookup inside custom attributes map (`attr.<key>` or direct key)
            let key = other.strip_prefix("attr.").unwrap_or(other);
            if let Some(val) = f.attributes.get(key) {
                match val {
                    serde_json::Value::String(s) => vec![FieldVal::Str(s.clone())],
                    serde_json::Value::Number(n) => {
                        n.as_f64().map(FieldVal::Num).into_iter().collect()
                    }
                    serde_json::Value::Bool(b) => vec![FieldVal::Bool(*b)],
                    other_v => vec![FieldVal::Str(other_v.to_string())],
                }
            } else {
                vec![]
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::filter::CompiledFilter;
    use crate::model::*;
    use crate::security::crypto::GENESIS_HASH;
    use chrono::Utc;
    use std::collections::BTreeMap;

    fn sample_record() -> SealedRecord {
        SealedRecord {
            seq: 7,
            sealed_at: Utc::now(),
            prev_hash: GENESIS_HASH.to_string(),
            payload_hash: "abc".into(),
            record_hash: "def987".into(),
            signature: "sig".into(),
            signer_key_id: "key1".into(),
            frame: TraceFrame {
                frame_id: "f-7".into(),
                trace_id: "trace-k8s-01".into(),
                span_id: "span-7".into(),
                parent_span_id: Some("span-1".into()),
                timestamp: Utc::now(),
                ingestion_source: IngestionSource::Proxy,
                source_host: "sre-agent-01".into(),
                dest_host: "api.anthropic.com".into(),
                endpoint: "/v1/messages".into(),
                provider: "anthropic".into(),
                model: "claude-sonnet-4-20250514".into(),
                protocol: "anthropic.messages".into(),
                frame_kind: FrameKind::ToolCall,
                status: FrameStatus::Ok,
                http_status: Some(200),
                latency_ms: 1820,
                time_to_first_token_ms: Some(240),
                tokens: TokenUsage {
                    input: 1200,
                    output: 300,
                    reasoning: 1500,
                    cached: 400,
                    total: 3000,
                },
                cost_usd: 0.025,
                agent: AgentContext {
                    agent_id: "ag-1".into(),
                    agent_name: "sre-orchestrator".into(),
                    role: "orchestrator".into(),
                    handoff_from: None,
                    handoff_to: Some("db-inspector".into()),
                    depth: 1,
                },
                reasoning_blocks: vec![ReasoningBlock {
                    index: 0,
                    title: "Thinking".into(),
                    content: "Detecting connection pool exhaustion and lock contention.".into(),
                    redacted: false,
                    signature: None,
                    token_estimate: 1500,
                    step_count: 4,
                }],
                tool_calls: vec![ToolCall {
                    call_id: "tc-1".into(),
                    name: "kubectl_logs".into(),
                    arguments: serde_json::json!({"namespace": "prod-payments"}),
                    result: None,
                    duration_ms: Some(110),
                    is_error: false,
                }],
                skills: vec![SkillCall {
                    name: "k8s-incident-triage".into(),
                    source: "skill".into(),
                    trigger: "lookup_skill".into(),
                    duration_ms: Some(25),
                    status: "ok".into(),
                    summary: "Loaded triage playbook".into(),
                }],
                messages: vec![MessageItem {
                    role: "user".into(),
                    content: "Investigate high latency in prod-payments".into(),
                }],
                response_text: "Delegating DB lock check to db-inspector.".into(),
                error_message: None,
                tags: vec!["production".into(), "p1".into()],
                attributes: BTreeMap::new(),
                redaction_count: 1,
                raw_payload: None,
            },
        }
    }

    #[test]
    fn evaluates_complex_wireshark_display_filters() {
        let rec = sample_record();

        let f1 = CompiledFilter::compile(
            r#"llm.provider in {"anthropic", "openai"} && tokens.reasoning > 1000 && tool.name == "kubectl_logs""#,
        )
        .unwrap();
        assert!(f1.matches(&rec));

        let f2 = CompiledFilter::compile(
            r#"(reasoning.text icontains "LOCK CONTENTION" and skill.name matches "k8s-.*") && !error"#,
        )
        .unwrap();
        assert!(f2.matches(&rec));

        let f3 = CompiledFilter::compile(r#"tokens.reasoning > 5000 || status == "error""#).unwrap();
        assert!(!f3.matches(&rec));

        let f4 = CompiledFilter::compile(r#"agent.handoff && security.redactions > 0"#).unwrap();
        assert!(f4.matches(&rec));
    }

    #[test]
    fn rejects_invalid_filter_syntax_with_column() {
        let err = CompiledFilter::compile(r#"llm.provider = "anthropic""#).unwrap_err();
        assert!(err.message.contains("=="));
        assert!(err.column > 10);
    }
}
