// Copyright 2026 TraceShark Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;

/// Runtime configuration for the TraceShark server and capture engine.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct Config {
    pub bind_addr: SocketAddr,
    pub data_dir: PathBuf,
    pub api_token: Option<String>,
    pub max_body_bytes: usize,
    pub redact_secrets: bool,
    pub seed_demo: bool,
    pub proxy_upstreams: HashMap<String, String>,
    pub allowed_proxy_hosts: Vec<String>,
    pub cors_origin: Option<String>,
}

impl Config {
    pub fn default_proxy_upstreams() -> HashMap<String, String> {
        let mut map = HashMap::new();
        map.insert(
            "openai".to_string(),
            std::env::var("TRACESHARK_UPSTREAM_OPENAI")
                .unwrap_or_else(|_| "https://api.openai.com".to_string()),
        );
        map.insert(
            "anthropic".to_string(),
            std::env::var("TRACESHARK_UPSTREAM_ANTHROPIC")
                .unwrap_or_else(|_| "https://api.anthropic.com".to_string()),
        );
        map.insert(
            "gemini".to_string(),
            std::env::var("TRACESHARK_UPSTREAM_GEMINI")
                .unwrap_or_else(|_| "https://generativelanguage.googleapis.com".to_string()),
        );
        map.insert(
            "deepseek".to_string(),
            std::env::var("TRACESHARK_UPSTREAM_DEEPSEEK")
                .unwrap_or_else(|_| "https://api.deepseek.com".to_string()),
        );
        map.insert(
            "ollama".to_string(),
            std::env::var("TRACESHARK_UPSTREAM_OLLAMA")
                .unwrap_or_else(|_| "http://127.0.0.1:11434".to_string()),
        );
        map
    }

    pub fn default_allowed_proxy_hosts() -> Vec<String> {
        if let Ok(raw) = std::env::var("TRACESHARK_ALLOWED_PROXY_HOSTS") {
            return raw
                .split(',')
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
        }
        vec![
            "api.openai.com".to_string(),
            "api.anthropic.com".to_string(),
            "generativelanguage.googleapis.com".to_string(),
            "api.deepseek.com".to_string(),
            "127.0.0.1".to_string(),
            "localhost".to_string(),
        ]
    }
}
