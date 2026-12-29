// Copyright 2026 TraceShark Contributors
// SPDX-License-Identifier: Apache-2.0

use crate::model::TraceFrame;
use regex::Regex;
use std::sync::OnceLock;

struct RedactionRule {
    label: &'static str,
    regex: Regex,
}

fn secret_rules() -> &'static [RedactionRule] {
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
                regex: Regex::new(
                    r"eyJ[A-Za-z0-9\-_]{10,}\.eyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}",
                )
                .unwrap(),
            },
            RedactionRule {
                label: "PRIVATE_KEY_BLOCK",
                regex: Regex::new(
                    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----",
                )
                .unwrap(),
            },
        ]
    })
}

fn pii_rules() -> &'static [RedactionRule] {
    static RULES: OnceLock<Vec<RedactionRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            RedactionRule {
                label: "PII_EMAIL",
                regex: Regex::new(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b").unwrap(),
            },
            RedactionRule {
                label: "PII_SSN",
                regex: Regex::new(r"\b\d{3}-\d{2}-\d{4}\b").unwrap(),
            },
        ]
    })
}

fn card_candidate_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(?:\d[ -]?){13,19}\b").unwrap())
}

/// Luhn check to avoid false-positive redaction of trace IDs, hashes, or timestamps.
fn passes_luhn(digits: &str) -> bool {
    let nums: Vec<u32> = digits
        .chars()
        .filter(|c| c.is_ascii_digit())
        .filter_map(|c| c.to_digit(10))
        .collect();
    if !(13..=19).contains(&nums.len()) {
        return false;
    }
    let mut sum = 0u32;
    let mut dbl = false;
    for &d in nums.iter().rev() {
        let mut v = d;
        if dbl {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        dbl = !dbl;
    }
    sum % 10 == 0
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

/// Scrub secrets (and optionally PII) from a string and return `(redacted_string, count)`.
pub fn redact_str_with_options(input: &str, secrets: bool, pii: bool) -> (String, u32) {
    let mut current = input.to_string();
    let mut count = 0u32;

    if secrets {
        for rule in secret_rules() {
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
    }

    if pii {
        for rule in pii_rules() {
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

        // Luhn-validated payment card scrubbing
        let mut card_hits = 0u32;
        let replaced = card_candidate_regex().replace_all(&current, |caps: &regex::Captures| {
            let m = caps.get(0).map(|x| x.as_str()).unwrap_or("");
            if passes_luhn(m) {
                card_hits += 1;
                "[REDACTED:PII_CARD]".to_string()
            } else {
                m.to_string()
            }
        });
        if card_hits > 0 {
            current = replaced.into_owned();
            count += card_hits;
        }
    }

    (current, count)
}

#[allow(dead_code)]
pub fn redact_str(input: &str) -> (String, u32) {
    redact_str_with_options(input, true, false)
}

/// Recursively scrub secrets (and optionally PII) from arbitrary JSON values.
pub fn redact_json_with_options(
    value: &mut serde_json::Value,
    secrets: bool,
    pii: bool,
) -> u32 {
    let mut total = 0u32;
    match value {
        serde_json::Value::String(s) => {
            let (clean, hits) = redact_str_with_options(s, secrets, pii);
            if hits > 0 {
                *s = clean;
                total += hits;
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                total += redact_json_with_options(item, secrets, pii);
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                let lower = k.to_ascii_lowercase();
                if secrets && SENSITIVE_KEYS.iter().any(|sk| lower == *sk) {
                    if !matches!(v, serde_json::Value::Null) {
                        *v = serde_json::Value::String("[REDACTED:HEADER_OR_SECRET]".to_string());
                        total += 1;
                    }
                } else {
                    total += redact_json_with_options(v, secrets, pii);
                }
            }
        }
        _ => {}
    }
    total
}

/// Scrub secrets (and optionally PII) across an entire TraceFrame BEFORE hashing and sealing.
pub fn redact_frame_with_options(frame: &mut TraceFrame, secrets: bool, pii: bool) -> u32 {
    let mut total = 0u32;

    for msg in &mut frame.messages {
        let (clean, hits) = redact_str_with_options(&msg.content, secrets, pii);
        if hits > 0 {
            msg.content = clean;
            total += hits;
        }
    }
    for block in &mut frame.reasoning_blocks {
        let (clean, hits) = redact_str_with_options(&block.content, secrets, pii);
        if hits > 0 {
            block.content = clean;
            total += hits;
        }
    }
    {
        let (clean, hits) = redact_str_with_options(&frame.response_text, secrets, pii);
        if hits > 0 {
            frame.response_text = clean;
            total += hits;
        }
    }
    if let Some(err) = &mut frame.error_message {
        let (clean, hits) = redact_str_with_options(err, secrets, pii);
        if hits > 0 {
            *err = clean;
            total += hits;
        }
    }
    for tc in &mut frame.tool_calls {
        total += redact_json_with_options(&mut tc.arguments, secrets, pii);
        if let Some(res) = &mut tc.result {
            total += redact_json_with_options(res, secrets, pii);
        }
    }
    for val in frame.attributes.values_mut() {
        total += redact_json_with_options(val, secrets, pii);
    }
    if let Some(raw) = &mut frame.raw_payload {
        total += redact_json_with_options(raw, secrets, pii);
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
        let hits = redact_json_with_options(&mut val, true, false);
        assert_eq!(hits, 2);
        assert_eq!(val["headers"]["x-api-key"], "[REDACTED:HEADER_OR_SECRET]");
        assert_eq!(val["headers"]["content-type"], "application/json");
        assert!(!val["note"].as_str().unwrap().contains("sk-proj-"));
    }

    #[test]
    fn redacts_pii_emails_ssn_and_luhn_cards_when_enabled() {
        let sample = "Contact alice@example.com, SSN 123-45-6789, test card 4532-0151-1283-0366, non-card 123456789012345";
        let (clean, hits) = redact_str_with_options(sample, true, true);
        assert_eq!(hits, 3);
        assert!(clean.contains("[REDACTED:PII_EMAIL]"));
        assert!(clean.contains("[REDACTED:PII_SSN]"));
        assert!(clean.contains("[REDACTED:PII_CARD]"));
        // Non-Luhn sequence preserved
        assert!(clean.contains("123456789012345"));
    }
}
