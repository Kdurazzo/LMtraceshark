// Copyright 2026 TraceShark Contributors
// SPDX-License-Identifier: Apache-2.0

mod api;
mod capture;
mod config;
mod dissector;
mod filter;
mod model;
mod security;
mod storage;

use crate::api::AppState;
use crate::capture::demo;
use crate::config::Config;
use crate::dissector::CaptureContext;
use crate::filter::CompiledFilter;
use crate::model::IngestionSource;
use crate::storage::TraceStore;
use clap::{Parser, Subcommand};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "traceshark",
    version,
    about = "Wireshark-inspired LLM reasoning trace analyzer with tamper-proof immutable ledger storage"
)]
struct Cli {
    /// Directory for immutable ledger segments, Ed25519 keys, and derived SQLite index
    #[arg(long, env = "TRACESHARK_DATA_DIR", default_value = "./data")]
    data_dir: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Launch the TraceShark server, Web UI, OTLP collector, and reverse-proxy tap
    Serve {
        /// Bind address (host:port)
        #[arg(long, env = "TRACESHARK_BIND", default_value = "127.0.0.1:8080")]
        bind: SocketAddr,

        /// Optional Bearer token required for API/WebSocket/Ingest requests
        #[arg(long, env = "TRACESHARK_API_TOKEN")]
        api_token: Option<String>,

        /// Maximum HTTP request body size in bytes (default 16 MiB)
        #[arg(long, env = "TRACESHARK_MAX_BODY_BYTES", default_value_t = 16 * 1024 * 1024)]
        max_body_bytes: usize,

        /// Disable pre-sealing secret/credential redaction (NOT recommended)
        #[arg(long, env = "TRACESHARK_NO_REDACT", default_value_t = false)]
        no_redact: bool,

        /// Seed realistic multi-LLM demo flows on first boot if ledger is empty
        #[arg(long, env = "TRACESHARK_SEED_DEMO", default_value_t = false)]
        seed_demo: bool,

        /// Allowed CORS origin (defaults to permissive for local development)
        #[arg(long, env = "TRACESHARK_CORS_ORIGIN")]
        cors_origin: Option<String>,
    },

    /// Cryptographically verify the entire immutable SHA-256 hash chain and Ed25519 signatures
    Verify {
        /// Output full verification report as JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Dissect, redact, and seal a local JSON / NDJSON / OTLP trace file into the immutable ledger
    Ingest {
        /// Path to JSON, NDJSON, or OTLP trace file
        file: PathBuf,
        /// Optional provider hint (anthropic, openai, gemini, deepseek, ollama, otel)
        #[arg(long)]
        provider: Option<String>,
        /// Optional trace_id override
        #[arg(long)]
        trace_id: Option<String>,
    },

    /// TShark-style CLI display filter query against the immutable ledger
    Filter {
        /// Wireshark-style display filter expression (e.g. 'llm.provider == "anthropic" && tokens.reasoning > 1000')
        expr: String,
        /// Output matching frames as JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Rebuild the derived SQLite search index cleanly from the immutable ledger files
    Reindex,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("traceshark=info")),
        )
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Serve {
            bind,
            api_token,
            max_body_bytes,
            no_redact,
            seed_demo,
            cors_origin,
        } => {
            let redact_secrets = !no_redact;
            let store = TraceStore::open(&cli.data_dir, redact_secrets)?;

            if seed_demo && store.head_seq() == 0 {
                let frames = demo::generate_demo_frames();
                let count = frames.len();
                for f in frames {
                    store.append_frame(f)?;
                }
                tracing::info!(seeded_frames = count, "seeded multi-LLM demo reasoning flows");
            }

            let config = Config {
                bind_addr: bind,
                data_dir: cli.data_dir.clone(),
                api_token,
                max_body_bytes,
                redact_secrets,
                seed_demo,
                proxy_upstreams: Config::default_proxy_upstreams(),
                allowed_proxy_hosts: Config::default_allowed_proxy_hosts(),
                cors_origin,
            };

            let http_client = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(120))
                .build()?;

            let state = AppState {
                config: Arc::new(config),
                store: store.clone(),
                http_client,
            };

            let app = api::build_router(state);

            tracing::info!(
                bind = %bind,
                data_dir = %cli.data_dir.display(),
                head_seq = store.head_seq(),
                key_id = %store.signer_key_id(),
                "TraceShark listening"
            );

            let listener = tokio::net::TcpListener::bind(bind).await?;
            axum::serve(listener, app).await?;
        }

        Commands::Verify { json } => {
            let store = TraceStore::open(&cli.data_dir, true)?;
            let report = store.verify_ledger()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Ledger Status : {}",
                    if report.valid { "VALID (TAMPER-FREE)" } else { "TAMPER DETECTED" }
                );
                println!("Records       : {}/{}", report.verified_records, report.total_records);
                println!("Head Seq      : {}", report.head_seq);
                println!("Head Hash     : {}", report.head_hash);
                println!("Signer Key ID : {}", report.signer_key_id);
                println!("Duration      : {} ms", report.duration_ms);
                for f in &report.failures {
                    eprintln!(
                        "  [FAIL] seq={} segment={} line={}: {}",
                        f.seq, f.segment, f.line, f.reason
                    );
                }
            }
            if !report.valid {
                std::process::exit(2);
            }
        }

        Commands::Ingest {
            file,
            provider,
            trace_id,
        } => {
            let store = TraceStore::open(&cli.data_dir, true)?;
            let text = std::fs::read_to_string(&file)?;
            let ctx = CaptureContext {
                ingestion_source: IngestionSource::Import,
                source_host: "cli-import".to_string(),
                provider_hint: provider,
                trace_id_hint: trace_id,
                ..CaptureContext::default()
            };
            let frames = dissector::dissect_text_batch(&text, &ctx)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            let mut sealed = 0usize;
            for f in frames {
                store.append_frame(f)?;
                sealed += 1;
            }
            println!(
                "Sealed {} frame(s) into immutable ledger (head_seq={}, head_hash={})",
                sealed,
                store.head_seq(),
                store.head_hash()
            );
        }

        Commands::Filter { expr, json } => {
            let store = TraceStore::open(&cli.data_dir, true)?;
            let compiled = CompiledFilter::compile(&expr)?;
            let records = store.list_all(50_000, 0)?;
            let matched: Vec<_> = records
                .into_iter()
                .filter(|r| compiled.matches(r))
                .collect();
            if json {
                println!("{}", serde_json::to_string_pretty(&matched)?);
            } else {
                println!(
                    "{:<6} {:<22} {:<11} {:<24} {:<8} {:<9} INFO",
                    "SEQ", "TRACE_ID", "PROVIDER", "MODEL", "R_TOK", "LATENCY"
                );
                for r in &matched {
                    let f = &r.frame;
                    println!(
                        "{:<6} {:<22} {:<11} {:<24} {:<8} {:<9} {}",
                        r.seq,
                        f.trace_id,
                        f.provider,
                        f.model,
                        f.tokens.reasoning,
                        format!("{}ms", f.latency_ms),
                        f.info_summary()
                    );
                }
                println!("\nMatched {} frame(s).", matched.len());
            }
        }

        Commands::Reindex => {
            let store = TraceStore::open(&cli.data_dir, true)?;
            let count = store.reindex()?;
            println!("Rebuilt SQLite index from immutable ledger ({} records).", count);
        }
    }

    Ok(())
}
