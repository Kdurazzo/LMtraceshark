// Copyright 2026 TraceShark Contributors
// SPDX-License-Identifier: Apache-2.0

use crate::model::TraceFrame;
use regex::Regex;
use std::sync::OnceLock;

struct RedactionRule {
    label: &'static str,
    regex: Regex,
}

fn rules() -> &'static [RedactionRule] {
    static RULES: OnceLock<Vec<RedactionRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            RedactionRule {
                label: "ANTHROPIC_KEY",
                regex: Regex::new(r"sk-ant-[A-Za-z0-9\-_]{16,}").unwrap(),
            },
            RedactionRule {
                label: "OPENAI_KEY",
                regex: Regex::new(r"sk-(?:proj-|live-|test-)?[A-Za-z0-9\-_]{20,}").unwrap(),
            },
            RedactionRule {
                label: "GOOGLE_API_KEY",
                regex: Regex::new(r"AIza[0-9A-Za-z\-_]{30,}").unwrap(),
            },
            RedactionRule {
                label: "GITHUB_TOKEN",
                regex: Regex::new(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}").unwrap(),
            },
            RedactionRule {
                label: "AWS_ACCESS_KEY",
                regex: Regex::new(r"AKIA[0-9A-Z]{16}").unwrap(),
            },
            RedactionRule {
                label: "BEARER_TOKEN",
                regex: Regex::new(r"(?i)Bearer\s+[A-Za-z0-9\-._~+/]+=*").unwrap(),
            },
            RedactionRule {
                label: "JWT_TOKEN",
                regex: Regex::new(r"eyJ[A-Za-z0-9\-_]{10,}\.eyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}").unwrap(),
            },
            RedactionRule {
                label: "PRIVATE_KEY_BLOCK",
                regex: Regex::new(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----").unwrap(),
            },
        ]
    })
}

/// Sensitive header / JSON key names whose values must always be scrubbed before sealing.
const SENSITIVE_KEYS: &[&str] = &[
    "authorization",
    "x-api-key",
    "api-key",
    "api_key",
    "apikey",
    "x-goog-api-key",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "access_token",
    "refresh_token",
    "client_secret",
    "password",
    "secret",
];

/// Scrub secrets from a string and return `(redacted_string, count)`.
pub fn redact_str(input: &str) -> (String, u32) {
    let mut current = input.to_string();
    let mut count = 0u32;
    for rule in rules() {
        let mut local_hits = 0u32;
        let replaced = rule.regex.replace_all(&current, |_caps: &regex::Captures| {
            local_hits += 1;
            format!("[REDACTED:{}]", rule.label)
        });
        if local_hits > 0 {
            current = replaced.into_owned();
            count += local_hits;
        }
    }
    (current, count)
}

/// Recursively scrub secrets from arbitrary JSON values (headers, payloads, tool args/results).
pub fn redact_json(value: &mut serde_json::Value) -> u32 {
    let mut total = 0u32;
    match value {
        serde_json::Value::String(s) => {
            let (clean, hits) = redact_str(s);
            if hits > 0 {
                *s = clean;
                total += hits;
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                total += redact_json(item);
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                let lower = k.to_ascii_lowercase();
                if SENSITIVE_KEYS.iter().any(|sk| lower == *sk) {
                    if !matches!(v, serde_json::Value::Null) {
                        *v = serde_json::Value::String("[REDACTED:HEADER_OR_SECRET]".to_string());
                        total += 1;
                    }
                } else {
                    total += redact_json(v);
                }
            }
        }
        _ => {}
    }
    total
}

/// Scrub secrets across an entire TraceFrame BEFORE cryptographic hashing and immutable sealing.
pub fn redact_frame(frame: &mut TraceFrame) -> u32 {
    let mut total = 0u32;

    for msg in &mut frame.messages {
        let (clean, hits) = redact_str(&msg.content);
        if hits > 0 {
            msg.content = clean;
            total += hits;
        }
    }
    for block in &mut frame.reasoning_blocks {
        let (clean, hits) = redact_str(&block.content);
        if hits > 0 {
            block.content = clean;
            total += hits;
        }
    }
    {
        let (clean, hits) = redact_str(&frame.response_text);
        if hits > 0 {
            frame.response_text = clean;
            total += hits;
        }
    }
    if let Some(err) = &mut frame.error_message {
        let (clean, hits) = redact_str(err);
        if hits > 0 {
            *err = clean;
            total += hits;
        }
    }
    for tc in &mut frame.tool_calls {
        total += redact_json(&mut tc.arguments);
        if let Some(res) = &mut tc.result {
            total += redact_json(res);
        }
    }
    for val in frame.attributes.values_mut() {
        total += redact_json(val);
    }
    if let Some(raw) = &mut frame.raw_payload {
        total += redact_json(raw);
    }

    frame.redaction_count += total;
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_provider_keys_and_bearer_tokens() {
        let sample = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop and sk-ant-api03-1234567890abcdef123456";
        let (clean, hits) = redact_str(sample);
        assert!(hits >= 2);
        assert!(!clean.contains("sk-ant-api03"));
        assert!(!clean.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(clean.contains("[REDACTED:"));
    }

    #[test]
    fn redacts_sensitive_json_keys() {
        let mut val = serde_json::json!({
            "headers": {
                "x-api-key": "super-secret-value",
                "content-type": "application/json"
            },
            "note": "key sk-proj-abcdefghijklmnopqrstuvwxyz1234"
        });
        let hits = redact_json(&mut val);
        assert_eq!(hits, 2);
        assert_eq!(val["headers"]["x-api-key"], "[REDACTED:HEADER_OR_SECRET]");
        assert_eq!(val["headers"]["content-type"], "application/json");
        assert!(!val["note"].as_str().unwrap().contains("sk-proj-"));
    }
}
