// Copyright 2026 TraceShark Contributors
// SPDX-License-Identifier: Apache-2.0

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// How a trace frame entered TraceShark.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IngestionSource {
    Proxy,
    Otlp,
    #[default]
    Webhook,
    Import,
    Demo,
}

/// High-level Wireshark-like protocol classification for a frame.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FrameKind {
    Reasoning,
    ToolCall,
    SkillInvocation,
    AgentHandoff,
    #[default]
    Completion,
    Error,
}

impl FrameKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Reasoning => "reasoning",
            Self::ToolCall => "tool_call",
            Self::SkillInvocation => "skill_invocation",
            Self::AgentHandoff => "agent_handoff",
            Self::Completion => "completion",
            Self::Error => "error",
        }
    }
}

/// Execution status of the captured LLM interaction.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FrameStatus {
    #[default]
    Ok,
    Error,
    Partial,
    RateLimited,
}

impl FrameStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Error => "error",
            Self::Partial => "partial",
            Self::RateLimited => "rate_limited",
        }
    }
}

/// Token accounting across prompt, reasoning/CoT, cached, and completion tokens.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenUsage {
    pub input: u64,
    pub output: u64,
    pub reasoning: u64,
    pub cached: u64,
    pub total: u64,
}

impl TokenUsage {
    pub fn normalize(&mut self) {
        if self.total == 0 {
            self.total = self.input + self.output + self.reasoning;
        }
    }
}

/// Agentic orchestration context for multi-agent and subagent flows.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentContext {
    #[serde(default)]
    pub agent_id: String,
    #[serde(default)]
    pub agent_name: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub handoff_from: Option<String>,
    #[serde(default)]
    pub handoff_to: Option<String>,
    #[serde(default)]
    pub depth: u32,
}

/// A dissected reasoning / chain-of-thought block (e.g., Anthropic thinking, Gemini thought,
/// OpenAI reasoning summary, DeepSeek `<think>`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReasoningBlock {
    pub index: u32,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub redacted: bool,
    #[serde(default)]
    pub signature: Option<String>,
    #[serde(default)]
    pub token_estimate: u64,
    #[serde(default)]
    pub step_count: u32,
}

/// A dissected tool/function invocation and optional result.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ToolCall {
    #[serde(default)]
    pub call_id: String,
    pub name: String,
    #[serde(default)]
    pub arguments: serde_json::Value,
    #[serde(default)]
    pub result: Option<serde_json::Value>,
    #[serde(default)]
    pub duration_ms: Option<u64>,
    #[serde(default)]
    pub is_error: bool,
}

/// A dissected agent skill invocation (e.g., skill lookup/execution).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SkillCall {
    pub name: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub trigger: String,
    #[serde(default)]
    pub duration_ms: Option<u64>,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub summary: String,
}

/// Prompt or conversation message attached to a frame.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MessageItem {
    pub role: String,
    pub content: String,
}

/// Canonical dissected LLM reasoning trace frame — TraceShark's equivalent of a Wireshark packet.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TraceFrame {
    pub frame_id: String,
    pub trace_id: String,
    pub span_id: String,
    #[serde(default)]
    pub parent_span_id: Option<String>,
    pub timestamp: DateTime<Utc>,
    #[serde(default)]
    pub ingestion_source: IngestionSource,
    #[serde(default)]
    pub source_host: String,
    #[serde(default)]
    pub dest_host: String,
    #[serde(default)]
    pub endpoint: String,
    pub provider: String,
    pub model: String,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub frame_kind: FrameKind,
    #[serde(default)]
    pub status: FrameStatus,
    #[serde(default)]
    pub http_status: Option<u16>,
    #[serde(default)]
    pub latency_ms: u64,
    #[serde(default)]
    pub time_to_first_token_ms: Option<u64>,
    #[serde(default)]
    pub tokens: TokenUsage,
    #[serde(default)]
    pub cost_usd: f64,
    #[serde(default)]
    pub agent: AgentContext,
    #[serde(default)]
    pub reasoning_blocks: Vec<ReasoningBlock>,
    #[serde(default)]
    pub tool_calls: Vec<ToolCall>,
    #[serde(default)]
    pub skills: Vec<SkillCall>,
    #[serde(default)]
    pub messages: Vec<MessageItem>,
    #[serde(default)]
    pub response_text: String,
    #[serde(default)]
    pub error_message: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub attributes: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub redaction_count: u32,
    #[serde(default)]
    pub raw_payload: Option<serde_json::Value>,
}

impl TraceFrame {
    /// Ratio of reasoning tokens to total output + reasoning tokens (0.0 ..= 1.0).
    pub fn reasoning_ratio(&self) -> f64 {
        let denom = self.tokens.output + self.tokens.reasoning;
        if denom == 0 {
            0.0
        } else {
            self.tokens.reasoning as f64 / denom as f64
        }
    }

    /// Total reasoning step count across all reasoning blocks.
    pub fn total_reasoning_steps(&self) -> u32 {
        self.reasoning_blocks.iter().map(|b| b.step_count.max(1)).sum()
    }

    /// Concise Wireshark-style "Info" column summary.
    pub fn info_summary(&self) -> String {
        if let Some(err) = &self.error_message {
            return format!("ERROR: {}", truncate_str(err, 90));
        }
        let mut parts = Vec::new();
        if let Some(to) = &self.agent.handoff_to {
            parts.push(format!("Handoff -> {}", to));
        }
        if !self.skills.is_empty() {
            let names: Vec<&str> = self.skills.iter().map(|s| s.name.as_str()).collect();
            parts.push(format!("Skills[{}]", names.join(", ")));
        }
        if !self.tool_calls.is_empty() {
            let names: Vec<&str> = self.tool_calls.iter().map(|t| t.name.as_str()).collect();
            parts.push(format!("Tools[{}]", names.join(", ")));
        }
        if !self.reasoning_blocks.is_empty() {
            let first = self
                .reasoning_blocks
                .first()
                .map(|b| {
                    if !b.title.is_empty() {
                        b.title.as_str()
                    } else {
                        b.content.as_str()
                    }
                })
                .unwrap_or("");
            parts.push(format!("Think: {}", truncate_str(first, 64)));
        } else if !self.response_text.is_empty() {
            parts.push(truncate_str(&self.response_text, 80));
        }
        if parts.is_empty() {
            format!("{} {}", self.protocol, self.endpoint)
        } else {
            parts.join(" | ")
        }
    }

    /// Infer FrameKind automatically if caller didn't explicitly specialize it.
    pub fn infer_frame_kind(&mut self) {
        if self.status == FrameStatus::Error
            || self.status == FrameStatus::RateLimited
            || self.error_message.is_some()
        {
            self.frame_kind = FrameKind::Error;
        } else if self.agent.handoff_to.is_some() {
            self.frame_kind = FrameKind::AgentHandoff;
        } else if !self.skills.is_empty() {
            self.frame_kind = FrameKind::SkillInvocation;
        } else if !self.tool_calls.is_empty() {
            self.frame_kind = FrameKind::ToolCall;
        } else if !self.reasoning_blocks.is_empty() || self.tokens.reasoning > 0 {
            self.frame_kind = FrameKind::Reasoning;
        } else {
            self.frame_kind = FrameKind::Completion;
        }
    }
}

/// Cryptographically sealed, immutable ledger record envelope.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SealedRecord {
    pub seq: u64,
    pub sealed_at: DateTime<Utc>,
    pub prev_hash: String,
    pub payload_hash: String,
    pub record_hash: String,
    pub signature: String,
    pub signer_key_id: String,
    pub frame: TraceFrame,
}

/// Result of verifying the immutable hash chain and Ed25519 signatures.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerVerificationReport {
    pub valid: bool,
    pub total_records: u64,
    pub verified_records: u64,
    pub head_seq: u64,
    pub head_hash: String,
    pub signer_key_id: String,
    pub public_key_hex: String,
    pub checked_at: DateTime<Utc>,
    pub duration_ms: u64,
    pub failures: Vec<VerificationFailure>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationFailure {
    pub seq: u64,
    pub segment: String,
    pub line: usize,
    pub reason: String,
}

/// Summary row returned to the UI Frame List (lightweight for fast rendering).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceSummary {
    pub seq: u64,
    pub frame_id: String,
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub timestamp: DateTime<Utc>,
    pub source_host: String,
    pub dest_host: String,
    pub provider: String,
    pub model: String,
    pub protocol: String,
    pub frame_kind: FrameKind,
    pub status: FrameStatus,
    pub http_status: Option<u16>,
    pub latency_ms: u64,
    pub tokens: TokenUsage,
    pub cost_usd: f64,
    pub agent_name: String,
    pub reasoning_steps: u32,
    pub reasoning_ratio: f64,
    pub tool_names: Vec<String>,
    pub skill_names: Vec<String>,
    pub info: String,
    pub record_hash: String,
    pub redaction_count: u32,
    pub tags: Vec<String>,
}

impl From<&SealedRecord> for TraceSummary {
    fn from(rec: &SealedRecord) -> Self {
        let f = &rec.frame;
        Self {
            seq: rec.seq,
            frame_id: f.frame_id.clone(),
            trace_id: f.trace_id.clone(),
            span_id: f.span_id.clone(),
            parent_span_id: f.parent_span_id.clone(),
            timestamp: f.timestamp,
            source_host: f.source_host.clone(),
            dest_host: f.dest_host.clone(),
            provider: f.provider.clone(),
            model: f.model.clone(),
            protocol: f.protocol.clone(),
            frame_kind: f.frame_kind.clone(),
            status: f.status.clone(),
            http_status: f.http_status,
            latency_ms: f.latency_ms,
            tokens: f.tokens.clone(),
            cost_usd: f.cost_usd,
            agent_name: f.agent.agent_name.clone(),
            reasoning_steps: f.total_reasoning_steps(),
            reasoning_ratio: f.reasoning_ratio(),
            tool_names: f.tool_calls.iter().map(|t| t.name.clone()).collect(),
            skill_names: f.skills.iter().map(|s| s.name.clone()).collect(),
            info: f.info_summary(),
            record_hash: rec.record_hash.clone(),
            redaction_count: f.redaction_count,
            tags: f.tags.clone(),
        }
    }
}

pub fn truncate_str(s: &str, max_chars: usize) -> String {
    let cleaned = s.replace(['\n', '\r', '\t'], " ");
    let mut chars = cleaned.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{}...", collected.trim_end())
    } else {
        collected
    }
}

/// Estimate USD cost per 1M tokens for common reasoning models when provider doesn't report it.
pub fn estimate_cost_usd(model: &str, tokens: &TokenUsage) -> f64 {
    let m = model.to_ascii_lowercase();
    let (in_per_m, out_per_m) = if m.contains("claude-opus") || m.contains("opus") {
        (15.0, 75.0)
    } else if m.contains("claude-sonnet") || m.contains("sonnet") {
        (3.0, 15.0)
    } else if m.contains("claude-haiku") || m.contains("haiku") {
        (0.8, 4.0)
    } else if m.contains("o3-mini") || m.contains("o4-mini") {
        (1.1, 4.4)
    } else if m.contains("o3") || m.contains("o1") {
        (10.0, 40.0)
    } else if m.contains("gpt-4o-mini") {
        (0.15, 0.6)
    } else if m.contains("gpt-4") || m.contains("gpt-5") {
        (2.5, 10.0)
    } else if m.contains("gemini-2.5-pro") || m.contains("gemini-2.0-pro") {
        (1.25, 10.0)
    } else if m.contains("gemini") {
        (0.15, 0.6)
    } else if m.contains("deepseek-reasoner") || m.contains("deepseek-r1") {
        (0.55, 2.19)
    } else if m.contains("ollama") || m.contains("llama") || m.contains("qwen") || m.contains("local") {
        (0.0, 0.0)
    } else {
        (1.0, 4.0)
    };

    let cached_discount = (tokens.cached as f64 / 1_000_000.0) * (in_per_m * 0.25);
    let uncached_in = tokens.input.saturating_sub(tokens.cached);
    let in_cost = (uncached_in as f64 / 1_000_000.0) * in_per_m;
    let out_cost = ((tokens.output + tokens.reasoning) as f64 / 1_000_000.0) * out_per_m;
    ((in_cost + cached_discount + out_cost) * 1_000_000.0).round() / 1_000_000.0
}
