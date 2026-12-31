// Copyright 2026 Ken@Durazzo.us
// SPDX-License-Identifier: Apache-2.0

mod api;
mod capture;
mod config;
mod dissector;
mod filter;
mod model;
mod security;
mod settings;
mod storage;

use crate::api::AppState;
use crate::capture::remote_puller::PullerManager;
use crate::capture::{demo, otlp_grpc};
use crate::config::{
    split_csv, AuthConfig, Config, RemoteConfig, RetentionConfig, DEFAULT_HOST,
    DEFAULT_OTLP_GRPC_PORT, DEFAULT_PORT,
};
use crate::dissector::CaptureContext;
use crate::filter::CompiledFilter;
use crate::model::IngestionSource;
use crate::security::auth::AuthEngine;
use crate::settings::PersistedSettings;
use crate::storage::{remote, retention, TraceStore};
use clap::{Args, Parser, Subcommand};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::sync::RwLock;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "traceshark",
    version,
    about = "Wireshark-inspired LLM reasoning trace analyzer with Settings UI, direct LLM remote log pullers, optional OIDC/RBAC, OTLP/gRPC, cold-tier retention, and tamper-proof immutable ledger storage"
)]
struct Cli {
    /// Directory for immutable ledger segments, Ed25519 keys, settings.json, and derived SQLite index
    #[arg(long, env = "TRACESHARK_DATA_DIR", default_value = "./data")]
    data_dir: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Args, Debug, Clone)]
struct AuthCliArgs {
    /// Enable RBAC & OIDC authentication (disabled by default; can also be toggled in the Settings menu)
    #[arg(long, env = "TRACESHARK_AUTH_ENABLED", default_value_t = false)]
    auth_enabled: bool,

    /// Static Admin Bearer token (full RBAC access)
    #[arg(long, env = "TRACESHARK_API_TOKEN")]
    api_token: Option<String>,

    /// Static Collector service token (write/ingest/OTLP/proxy/S3-push only)
    #[arg(long, env = "TRACESHARK_COLLECTOR_TOKEN")]
    collector_token: Option<String>,

    /// Static Analyst token (read/filter/flow/stats/export/verify/remote-pull)
    #[arg(long, env = "TRACESHARK_ANALYST_TOKEN")]
    analyst_token: Option<String>,

    /// Static Auditor token (ledger verify, pubkey, range export, retention status)
    #[arg(long, env = "TRACESHARK_AUDITOR_TOKEN")]
    auditor_token: Option<String>,

    /// OIDC Issuer URL (e.g. https://accounts.google.com or https://dex.internal)
    #[arg(long, env = "TRACESHARK_OIDC_ISSUER")]
    oidc_issuer: Option<String>,

    /// Expected OIDC JWT audience (`aud`) claim
    #[arg(long, env = "TRACESHARK_OIDC_AUDIENCE")]
    oidc_audience: Option<String>,

    /// Explicit OIDC JWKS URI override (auto-discovered via /.well-known/openid-configuration if omitted)
    #[arg(long, env = "TRACESHARK_OIDC_JWKS_URI")]
    oidc_jwks_uri: Option<String>,

    /// Dotted JWT claim path holding roles/groups (default: roles)
    #[arg(long, env = "TRACESHARK_OIDC_ROLE_CLAIM", default_value = "roles")]
    oidc_role_claim: String,

    /// Comma-separated OIDC group/role values mapped to Admin
    #[arg(long, env = "TRACESHARK_OIDC_ADMIN_GROUPS", default_value = "")]
    oidc_admin_groups: String,

    /// Comma-separated OIDC group/role values mapped to Collector
    #[arg(long, env = "TRACESHARK_OIDC_COLLECTOR_GROUPS", default_value = "")]
    oidc_collector_groups: String,

    /// Comma-separated OIDC group/role values mapped to Analyst
    #[arg(long, env = "TRACESHARK_OIDC_ANALYST_GROUPS", default_value = "")]
    oidc_analyst_groups: String,

    /// Comma-separated OIDC group/role values mapped to Auditor
    #[arg(long, env = "TRACESHARK_OIDC_AUDITOR_GROUPS", default_value = "")]
    oidc_auditor_groups: String,

    /// Optional fallback RBAC role when a valid OIDC JWT has no matching group (omit for fail-closed)
    #[arg(long, env = "TRACESHARK_OIDC_DEFAULT_ROLE")]
    oidc_default_role: Option<String>,

    /// Allow plain HTTP for non-loopback OIDC discovery/JWKS (dev only; HTTPS enforced by default)
    #[arg(long, env = "TRACESHARK_ALLOW_INSECURE_OIDC_HTTP", default_value_t = false)]
    allow_insecure_oidc_http: bool,
}

impl AuthCliArgs {
    fn into_config(self) -> AuthConfig {
        AuthConfig {
            enabled: self.auth_enabled,
            admin_token: self.api_token,
            collector_token: self.collector_token,
            analyst_token: self.analyst_token,
            auditor_token: self.auditor_token,
            oidc_issuer: self.oidc_issuer,
            oidc_audience: self.oidc_audience,
            oidc_jwks_uri: self.oidc_jwks_uri,
            oidc_role_claim: self.oidc_role_claim,
            oidc_admin_groups: split_csv(&self.oidc_admin_groups),
            oidc_collector_groups: split_csv(&self.oidc_collector_groups),
            oidc_analyst_groups: split_csv(&self.oidc_analyst_groups),
            oidc_auditor_groups: split_csv(&self.oidc_auditor_groups),
            oidc_default_role: self.oidc_default_role,
            allow_insecure_oidc_http: self.allow_insecure_oidc_http,
        }
    }
}

#[derive(Args, Debug, Clone)]
struct RetentionCliArgs {
    /// Days to retain rows in the hot SQLite index (0 = unlimited)
    #[arg(long, env = "TRACESHARK_RETENTION_HOT_DAYS", default_value_t = 30)]
    retention_hot_days: u64,

    /// Maximum rows retained in the hot SQLite index (0 = unlimited)
    #[arg(long, env = "TRACESHARK_RETENTION_MAX_HOT_RECORDS", default_value_t = 0)]
    retention_max_hot_records: u64,

    /// Background compaction interval in seconds (0 = manual/on-demand only)
    #[arg(long, env = "TRACESHARK_RETENTION_COMPACT_INTERVAL_SECS", default_value_t = 0)]
    retention_compact_interval_secs: u64,

    /// Archive immutable segments to configured S3/WORM bucket during compaction
    #[arg(long, env = "TRACESHARK_RETENTION_ARCHIVE_TO_S3", default_value_t = true)]
    retention_archive_to_s3: bool,

    /// Retire completed local cold .tslog segments after archival (writes Ed25519-signed Cold-Tier Anchor)
    #[arg(long, env = "TRACESHARK_RETENTION_PRUNE_ARCHIVED_SEGMENTS", default_value_t = false)]
    retention_prune_archived_segments: bool,

    /// Explicit override allowing local segment pruning without S3 archival (NOT recommended)
    #[arg(long, env = "TRACESHARK_RETENTION_ALLOW_LOCAL_PRUNE_WITHOUT_S3", default_value_t = false)]
    retention_allow_local_prune_without_s3: bool,
}

impl RetentionCliArgs {
    fn into_config(self) -> RetentionConfig {
        RetentionConfig {
            hot_days: self.retention_hot_days,
            max_hot_records: self.retention_max_hot_records,
            compact_interval_secs: self.retention_compact_interval_secs,
            archive_to_s3: self.retention_archive_to_s3,
            prune_archived_segments: self.retention_prune_archived_segments,
            allow_local_prune_without_s3: self.retention_allow_local_prune_without_s3,
        }
    }
}

#[derive(Args, Debug, Clone)]
struct RemoteCliArgs {
    /// S3-compatible endpoint URL (e.g. https://s3.us-east-1.amazonaws.com or https://minio.internal:9000)
    #[arg(long, env = "TRACESHARK_S3_ENDPOINT")]
    s3_endpoint: Option<String>,

    /// S3-compatible bucket name for remote immutable ledger storage
    #[arg(long, env = "TRACESHARK_S3_BUCKET")]
    s3_bucket: Option<String>,

    /// S3 region
    #[arg(long, env = "TRACESHARK_S3_REGION", default_value = "us-east-1")]
    s3_region: String,

    /// Object key prefix inside S3 bucket
    #[arg(long, env = "TRACESHARK_S3_PREFIX", default_value = "traceshark/")]
    s3_prefix: String,

    /// S3 access key ID (also reads AWS_ACCESS_KEY_ID)
    #[arg(long, env = "TRACESHARK_S3_ACCESS_KEY_ID")]
    s3_access_key_id: Option<String>,

    /// S3 secret access key (also reads AWS_SECRET_ACCESS_KEY)
    #[arg(long, env = "TRACESHARK_S3_SECRET_ACCESS_KEY")]
    s3_secret_access_key: Option<String>,

    /// Optional S3 session token (STS / IRSA)
    #[arg(long, env = "TRACESHARK_S3_SESSION_TOKEN")]
    s3_session_token: Option<String>,

    /// Auto-push immutable segments to S3 every N seconds (0 = manual only)
    #[arg(long, env = "TRACESHARK_S3_AUTO_PUSH_SECS", default_value_t = 0)]
    s3_auto_push_secs: u64,

    /// Remote TraceShark collector URL to pull sealed traces from for local analysis
    #[arg(long, env = "TRACESHARK_REMOTE_COLLECTOR_URL")]
    remote_collector_url: Option<String>,

    /// Bearer token for authenticating to the remote TraceShark collector
    #[arg(long, env = "TRACESHARK_REMOTE_COLLECTOR_TOKEN")]
    remote_collector_token: Option<String>,

    /// Background pull interval in seconds when mirroring a remote collector or S3 bucket (0 = manual)
    #[arg(long, env = "TRACESHARK_REMOTE_PULL_INTERVAL_SECS", default_value_t = 0)]
    remote_pull_interval_secs: u64,

    /// Permit plain HTTP for non-loopback remote endpoints (dev/internal only; HTTPS enforced by default)
    #[arg(long, env = "TRACESHARK_ALLOW_INSECURE_REMOTE_HTTP", default_value_t = false)]
    allow_insecure_remote_http: bool,
}

impl RemoteCliArgs {
    fn into_config(self) -> RemoteConfig {
        RemoteConfig {
            s3_endpoint: self.s3_endpoint,
            s3_bucket: self.s3_bucket,
            s3_region: self.s3_region,
            s3_prefix: self.s3_prefix,
            s3_access_key_id: self
                .s3_access_key_id
                .or_else(|| std::env::var("AWS_ACCESS_KEY_ID").ok()),
            s3_secret_access_key: self
                .s3_secret_access_key
                .or_else(|| std::env::var("AWS_SECRET_ACCESS_KEY").ok()),
            s3_session_token: self
                .s3_session_token
                .or_else(|| std::env::var("AWS_SESSION_TOKEN").ok()),
            s3_auto_push_secs: self.s3_auto_push_secs,
            remote_collector_url: self.remote_collector_url,
            remote_collector_token: self.remote_collector_token,
            remote_pull_interval_secs: self.remote_pull_interval_secs,
            allow_insecure_http: self.allow_insecure_remote_http,
        }
    }
}

#[derive(Subcommand, Debug)]
enum RemoteCommand {
    /// Push local immutable .tslog segments, public key, and checkpoint anchor to remote S3 storage
    Push {
        #[command(flatten)]
        remote: RemoteCliArgs,
    },
    /// Pull remote logs (from S3 or a remote TraceShark collector), verify signatures locally, and index
    Pull {
        /// Preferred remote source (`auto`, `s3`, or `collector`)
        #[arg(long, default_value = "auto")]
        source: String,
        #[command(flatten)]
        remote: RemoteCliArgs,
    },
}

#[derive(Subcommand, Debug)]
enum RetentionCommand {
    /// Inspect hot index footprint, local ledger size, and Cold-Tier Continuity Anchor
    Status {
        #[command(flatten)]
        retention: RetentionCliArgs,
        #[command(flatten)]
        remote: RemoteCliArgs,
    },
    /// Execute hot SQLite compaction and optional S3 cold-tier segment retirement
    Run {
        #[command(flatten)]
        retention: RetentionCliArgs,
        #[command(flatten)]
        remote: RemoteCliArgs,
    },
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Launch the TraceShark HTTP/UI server, OTLP/gRPC collector, and reverse-proxy tap
    Serve {
        /// Listen host IP (combined with --port unless --bind is explicitly set)
        #[arg(long, env = "TRACESHARK_HOST", default_value = DEFAULT_HOST)]
        host: String,

        /// Listen HTTP/UI TCP port (defaults to 9740 to avoid conflicts with 8080/3000/5000)
        #[arg(short, long, env = "TRACESHARK_PORT", default_value_t = DEFAULT_PORT)]
        port: u16,

        /// Explicit host:port HTTP bind address (overrides --host and --port when set)
        #[arg(long, env = "TRACESHARK_BIND")]
        bind: Option<SocketAddr>,

        /// OTLP/gRPC TraceService TCP port (defaults to 4317; set to 0 to disable)
        #[arg(long, env = "TRACESHARK_OTLP_GRPC_PORT", default_value_t = DEFAULT_OTLP_GRPC_PORT)]
        otlp_grpc_port: u16,

        /// Maximum HTTP/gRPC request body size in bytes (default 16 MiB)
        #[arg(long, env = "TRACESHARK_MAX_BODY_BYTES", default_value_t = 16 * 1024 * 1024)]
        max_body_bytes: usize,

        /// Disable pre-sealing secret/credential redaction (NOT recommended)
        #[arg(long, env = "TRACESHARK_NO_REDACT", default_value_t = false)]
        no_redact: bool,

        /// Enable optional PII redaction (emails, SSNs, Luhn-validated payment cards) before sealing
        #[arg(long, env = "TRACESHARK_REDACT_PII", default_value_t = false)]
        redact_pii: bool,

        /// Open local ledger in read-only analyzer/mirror mode (ideal when analyzing remote logs locally)
        #[arg(long, env = "TRACESHARK_READ_ONLY", default_value_t = false)]
        read_only: bool,

        /// Lock configuration to CLI/environment variables only (disables Settings UI mutations & ignores settings.json)
        #[arg(long, env = "TRACESHARK_LOCK_CONFIG", default_value_t = false)]
        lock_config: bool,

        /// Seed realistic multi-LLM demo flows on first boot if ledger is empty
        #[arg(long, env = "TRACESHARK_SEED_DEMO", default_value_t = false)]
        seed_demo: bool,

        /// Allowed CORS origin (defaults to permissive for local development)
        #[arg(long, env = "TRACESHARK_CORS_ORIGIN")]
        cors_origin: Option<String>,

        #[command(flatten)]
        auth: Box<AuthCliArgs>,

        #[command(flatten)]
        remote: Box<RemoteCliArgs>,

        #[command(flatten)]
        retention: RetentionCliArgs,
    },

    /// Pull reasoning traces directly over outbound HTTPS from configured LLM / gateway pull sources
    Pull {
        /// Poll only a specific pull source ID (from `<data_dir>/settings.json`)
        #[arg(long)]
        source: Option<String>,
        /// Poll all enabled pull sources (default when --source is omitted)
        #[arg(long, default_value_t = false)]
        all: bool,
    },

    /// Replicate immutable logs to/from remote S3-compatible storage or a remote TraceShark collector
    Remote {
        #[command(subcommand)]
        action: RemoteCommand,
    },

    /// Manage hot-index retention and cold-tier archival compaction
    Retention {
        #[command(subcommand)]
        action: RetentionCommand,
    },

    /// Cryptographically verify the entire immutable SHA-256 hash chain, Cold-Tier Anchor, and Ed25519 signatures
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
        /// Enable optional PII redaction in addition to secret redaction
        #[arg(long, env = "TRACESHARK_REDACT_PII", default_value_t = false)]
        redact_pii: bool,
    },

    /// TShark-style CLI display filter query against the immutable ledger
    Filter {
        /// Wireshark-style display filter expression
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
            host,
            port,
            bind,
            otlp_grpc_port,
            max_body_bytes,
            no_redact,
            redact_pii,
            read_only,
            lock_config,
            seed_demo,
            cors_origin,
            auth: auth_args,
            remote: remote_args,
            retention: retention_args,
        } => {
            let initial_bind_addr = Config::resolve_bind_addr(bind, &host, port)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;

            let cli_auth = auth_args.into_config();
            let cli_auth_enabled = cli_auth.enabled;
            let cli_read_only = read_only;
            let cli_cors_origin = cors_origin.clone();

            let mut config = Config {
                host: initial_bind_addr.ip().to_string(),
                port: initial_bind_addr.port(),
                bind_addr: initial_bind_addr,
                otlp_grpc_port,
                otlp_grpc_addr: None,
                data_dir: cli.data_dir.clone(),
                auth: cli_auth.clone(),
                max_body_bytes,
                redact_secrets: !no_redact,
                redact_pii,
                read_only,
                lock_config,
                seed_demo,
                proxy_upstreams: Config::default_proxy_upstreams(),
                allowed_proxy_hosts: Config::default_allowed_proxy_hosts(),
                cors_origin,
                remote: remote_args.into_config(),
                retention: retention_args.into_config(),
                pull_sources: Vec::new(),
            };

            // Load persisted Settings UI overrides unless --lock-config is active.
            // Security-critical CLI/env flags explicitly passed at startup always take precedence
            // so a prior settings.json cannot silently disable --auth-enabled or --read-only.
            if !lock_config {
                match PersistedSettings::load_if_exists(&cli.data_dir) {
                    Ok(Some(persisted)) => {
                        persisted.apply_into_config(&mut config);
                        if cli_auth_enabled {
                            config.auth.enabled = true;
                        }
                        if cli_read_only {
                            config.read_only = true;
                        }
                        if cli_cors_origin.is_some() {
                            config.cors_origin = cli_cors_origin;
                        }
                        if cli_auth.admin_token.is_some() {
                            config.auth.admin_token = cli_auth.admin_token;
                        }
                        if cli_auth.collector_token.is_some() {
                            config.auth.collector_token = cli_auth.collector_token;
                        }
                        if cli_auth.analyst_token.is_some() {
                            config.auth.analyst_token = cli_auth.analyst_token;
                        }
                        if cli_auth.auditor_token.is_some() {
                            config.auth.auditor_token = cli_auth.auditor_token;
                        }
                        if cli_auth.oidc_issuer.is_some() {
                            config.auth.oidc_issuer = cli_auth.oidc_issuer;
                        }
                        if cli_auth.oidc_jwks_uri.is_some() {
                            config.auth.oidc_jwks_uri = cli_auth.oidc_jwks_uri;
                        }
                        tracing::info!(
                            path = %PersistedSettings::path(&cli.data_dir).display(),
                            "loaded persisted settings.json overrides"
                        );
                    }
                    Ok(None) => {}
                    Err(e) => {
                        tracing::warn!(error = %e, "ignoring invalid settings.json; using CLI/env defaults");
                    }
                }
            }

            if config.auth.enabled && !config.auth.has_credentials_configured() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Refusing startup with --auth-enabled / RBAC enabled and zero configured Admin token or OIDC Issuer/JWKS URI (lockout prevention)",
                )
                .into());
            }

            let bind_addr = Config::resolve_bind_addr(bind, &config.host, config.port)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
            let grpc_host = bind_addr.ip().to_string();
            let otlp_grpc_addr = if config.read_only {
                None
            } else {
                Config::resolve_grpc_addr(&grpc_host, config.otlp_grpc_port)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?
            };
            config.bind_addr = bind_addr;
            config.otlp_grpc_addr = otlp_grpc_addr;

            let store = TraceStore::open(
                &cli.data_dir,
                config.redact_secrets,
                config.redact_pii,
                config.read_only,
            )?;

            if seed_demo && !store.is_read_only() && store.head_seq() == 0 {
                let frames = demo::generate_demo_frames();
                let count = frames.len();
                for f in frames {
                    store.append_frame(f)?;
                }
                tracing::info!(seeded_frames = count, "seeded multi-LLM demo reasoning flows");
            }

            // Explicitly disable automatic HTTP redirect following to prevent redirect-based
            // SSRF bypasses and cross-origin custom header (e.g. x-api-key) leakage.
            let http_client = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(120))
                .redirect(reqwest::redirect::Policy::none())
                .build()?;

            let auth_engine = AuthEngine::new(config.auth.clone(), http_client.clone());
            let puller = PullerManager::open(&cli.data_dir);
            let last_remote_sync = Arc::new(Mutex::new(None));
            let last_compaction = Arc::new(Mutex::new(None));
            let running = crate::settings::RunningSnapshot {
                bind_addr: bind_addr.to_string(),
                otlp_grpc_addr: otlp_grpc_addr.map(|a| a.to_string()),
                read_only: config.read_only,
                cors_origin: config.cors_origin.clone(),
                max_body_bytes: config.max_body_bytes,
            };
            let grpc_max_body = config.max_body_bytes;
            let shared_config = Arc::new(RwLock::new(config));

            // Spawn OTLP/gRPC TraceService server if enabled
            if let Some(grpc_addr) = otlp_grpc_addr {
                let grpc_store = store.clone();
                let grpc_auth = auth_engine.clone();
                tokio::spawn(async move {
                    if let Err(err) =
                        otlp_grpc::serve_otlp_grpc(grpc_addr, grpc_store, grpc_auth, grpc_max_body)
                            .await
                    {
                        tracing::error!(error = %err, bind = %grpc_addr, "OTLP/gRPC server error");
                    }
                });
            }

            // Dynamic background Direct LLM Remote Log Puller scheduler (hot-reloads from Settings)
            {
                let bg_client = http_client.clone();
                let bg_store = store.clone();
                let bg_cfg = shared_config.clone();
                let bg_puller = puller.clone();
                tokio::spawn(async move {
                    let mut interval =
                        tokio::time::interval(std::time::Duration::from_secs(5));
                    loop {
                        interval.tick().await;
                        if bg_store.is_read_only() {
                            continue;
                        }
                        let sources = bg_cfg.read().await.pull_sources.clone();
                        for src in sources {
                            if bg_puller.is_due(&src) {
                                let rep = bg_puller
                                    .poll_source(&bg_client, &bg_store, &src)
                                    .await;
                                if let Some(err) = rep.error {
                                    tracing::warn!(
                                        source = %rep.source_id,
                                        error = %err,
                                        "scheduled direct LLM log pull failed"
                                    );
                                } else if rep.newly_sealed > 0 {
                                    tracing::info!(
                                        source = %rep.source_id,
                                        newly_sealed = rep.newly_sealed,
                                        duplicates = rep.duplicates_skipped,
                                        "sealed traces from direct LLM remote log puller"
                                    );
                                }
                            }
                        }
                    }
                });
            }

            // Dynamic background S3 auto-push scheduler (reads live Settings config)
            {
                let bg_client = http_client.clone();
                let bg_store = store.clone();
                let bg_cfg = shared_config.clone();
                let bg_last = last_remote_sync.clone();
                tokio::spawn(async move {
                    let mut last_pushed_seq = 0u64;
                    let mut last_run = std::time::Instant::now()
                        .checked_sub(std::time::Duration::from_secs(3600))
                        .unwrap_or_else(std::time::Instant::now);
                    let mut interval =
                        tokio::time::interval(std::time::Duration::from_secs(5));
                    loop {
                        interval.tick().await;
                        let remote_cfg = bg_cfg.read().await.remote.clone();
                        if remote_cfg.s3_auto_push_secs == 0 || !remote_cfg.s3_configured() {
                            continue;
                        }
                        let cadence = std::time::Duration::from_secs(
                            remote_cfg.s3_auto_push_secs.max(5),
                        );
                        if last_run.elapsed() < cadence {
                            continue;
                        }
                        last_run = std::time::Instant::now();
                        let head = bg_store.head_seq();
                        if head > last_pushed_seq {
                            match remote::push_to_s3(&bg_client, &bg_store, &remote_cfg).await {
                                Ok(res) => {
                                    last_pushed_seq = res.head_seq;
                                    tracing::info!(
                                        head_seq = res.head_seq,
                                        backend = %res.backend,
                                        "replicated immutable ledger to remote S3 storage"
                                    );
                                    if let Ok(mut g) = bg_last.lock() {
                                        *g = Some(res);
                                    }
                                }
                                Err(e) => {
                                    tracing::warn!(error = %e, "background S3 push failed");
                                }
                            }
                        }
                    }
                });
            }

            // Dynamic background remote collector / S3 mirror puller (reads live Settings config)
            {
                let bg_client = http_client.clone();
                let bg_store = store.clone();
                let bg_cfg = shared_config.clone();
                let bg_last = last_remote_sync.clone();
                tokio::spawn(async move {
                    let mut last_run = std::time::Instant::now()
                        .checked_sub(std::time::Duration::from_secs(3600))
                        .unwrap_or_else(std::time::Instant::now);
                    let mut interval =
                        tokio::time::interval(std::time::Duration::from_secs(5));
                    loop {
                        interval.tick().await;
                        let remote_cfg = bg_cfg.read().await.remote.clone();
                        if remote_cfg.remote_pull_interval_secs == 0
                            || (!remote_cfg.collector_configured() && !remote_cfg.s3_configured())
                        {
                            continue;
                        }
                        let cadence = std::time::Duration::from_secs(
                            remote_cfg.remote_pull_interval_secs.max(5),
                        );
                        if last_run.elapsed() < cadence {
                            continue;
                        }
                        last_run = std::time::Instant::now();
                        let res = if remote_cfg.collector_configured() {
                            remote::pull_from_collector(&bg_client, &bg_store, &remote_cfg).await
                        } else {
                            remote::pull_from_s3(&bg_client, &bg_store, &remote_cfg).await
                        };
                        match res {
                            Ok(sync) => {
                                if sync.records_synced > 0 {
                                    tracing::info!(
                                        synced = sync.records_synced,
                                        head_seq = sync.head_seq,
                                        backend = %sync.backend,
                                        "mirrored & verified remote traces locally"
                                    );
                                }
                                if let Ok(mut g) = bg_last.lock() {
                                    *g = Some(sync);
                                }
                            }
                            Err(e) => {
                                tracing::warn!(error = %e, "background remote pull failed");
                            }
                        }
                    }
                });
            }

            // Dynamic background retention & cold-tier compaction task (reads live Settings config)
            {
                let bg_client = http_client.clone();
                let bg_store = store.clone();
                let bg_cfg = shared_config.clone();
                let bg_last = last_compaction.clone();
                tokio::spawn(async move {
                    let mut last_run = std::time::Instant::now();
                    let mut interval =
                        tokio::time::interval(std::time::Duration::from_secs(15));
                    loop {
                        interval.tick().await;
                        if bg_store.is_read_only() {
                            continue;
                        }
                        let (ret_cfg, rem_cfg) = {
                            let c = bg_cfg.read().await;
                            (c.retention.clone(), c.remote.clone())
                        };
                        if ret_cfg.compact_interval_secs == 0 {
                            continue;
                        }
                        let cadence =
                            std::time::Duration::from_secs(ret_cfg.compact_interval_secs.max(60));
                        if last_run.elapsed() < cadence {
                            continue;
                        }
                        last_run = std::time::Instant::now();
                        match retention::run_compaction(&bg_client, &bg_store, &ret_cfg, &rem_cfg)
                            .await
                        {
                            Ok(rep) => {
                                tracing::info!(
                                    pruned = rep.hot_rows_pruned,
                                    retired = rep.cold_segments_retired.len(),
                                    "completed scheduled retention & cold-tier compaction"
                                );
                                if let Ok(mut g) = bg_last.lock() {
                                    *g = Some(rep);
                                }
                            }
                            Err(e) => {
                                tracing::warn!(error = %e, "scheduled retention compaction failed");
                            }
                        }
                    }
                });
            }

            let state = AppState {
                config: shared_config,
                running,
                store: store.clone(),
                auth: auth_engine.clone(),
                puller,
                http_client,
                last_remote_sync,
                last_compaction,
            };

            let app = api::build_router(state);

            tracing::info!(
                bind = %bind_addr,
                otlp_grpc = ?otlp_grpc_addr,
                data_dir = %cli.data_dir.display(),
                head_seq = store.head_seq(),
                read_only = store.is_read_only(),
                lock_config = lock_config,
                auth_enabled = auth_engine.is_enabled().await,
                oidc_enabled = auth_engine.oidc_enabled().await,
                key_id = %store.signer_key_id(),
                "TraceShark listening"
            );

            let listener = tokio::net::TcpListener::bind(bind_addr).await?;
            axum::serve(listener, app).await?;
        }

        Commands::Pull { source, all } => {
            let persisted = PersistedSettings::load_if_exists(&cli.data_dir)
                .map_err(std::io::Error::other)?
                .unwrap_or_default();
            let store = TraceStore::open(
                &cli.data_dir,
                persisted.redact_secrets,
                persisted.redact_pii,
                false,
            )?;
            let puller = PullerManager::open(&cli.data_dir);
            let client = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(120))
                .redirect(reqwest::redirect::Policy::none())
                .build()?;

            let targets: Vec<_> = if let Some(ref id) = source {
                persisted
                    .pull_sources
                    .into_iter()
                    .filter(|s| &s.id == id)
                    .collect()
            } else if all {
                persisted.pull_sources
            } else {
                persisted
                    .pull_sources
                    .into_iter()
                    .filter(|s| s.enabled)
                    .collect()
            };

            if targets.is_empty() {
                eprintln!(
                    "No matching pull sources configured in {}. Add one via the Settings UI.",
                    PersistedSettings::path(&cli.data_dir).display()
                );
                std::process::exit(1);
            }

            let mut reports = Vec::with_capacity(targets.len());
            for src in &targets {
                reports.push(puller.poll_source(&client, &store, src).await);
            }
            println!("{}", serde_json::to_string_pretty(&reports)?);
        }

        Commands::Remote { action } => {
            let client = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(120))
                .redirect(reqwest::redirect::Policy::none())
                .build()?;
            match action {
                RemoteCommand::Push { remote: r_args } => {
                    let cfg = r_args.into_config();
                    let store = TraceStore::open(&cli.data_dir, true, false, false)?;
                    let res = remote::push_to_s3(&client, &store, &cfg)
                        .await
                        .map_err(std::io::Error::other)?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                RemoteCommand::Pull {
                    source,
                    remote: r_args,
                } => {
                    let cfg = r_args.into_config();
                    let store = TraceStore::open(&cli.data_dir, true, false, true)?;
                    let pref = source.to_ascii_lowercase();
                    let res = if pref == "s3"
                        || (pref == "auto" && cfg.s3_configured() && !cfg.collector_configured())
                    {
                        remote::pull_from_s3(&client, &store, &cfg).await
                    } else if cfg.collector_configured() {
                        remote::pull_from_collector(&client, &store, &cfg).await
                    } else {
                        Err("Configure --remote-collector-url or --s3-endpoint/--s3-bucket".into())
                    }
                    .map_err(std::io::Error::other)?;

                    println!("{}", serde_json::to_string_pretty(&res)?);
                    if let Some(ref v) = res.verified {
                        if !v.valid {
                            std::process::exit(2);
                        }
                    }
                }
            }
        }

        Commands::Retention { action } => {
            let client = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(120))
                .redirect(reqwest::redirect::Policy::none())
                .build()?;
            match action {
                RetentionCommand::Status {
                    retention: ret_args,
                    remote: rem_args,
                } => {
                    let store = TraceStore::open(&cli.data_dir, true, false, true)?;
                    let status = retention::get_retention_status(
                        &store,
                        &ret_args.into_config(),
                        &rem_args.into_config(),
                    )
                    .map_err(std::io::Error::other)?;
                    println!("{}", serde_json::to_string_pretty(&status)?);
                }
                RetentionCommand::Run {
                    retention: ret_args,
                    remote: rem_args,
                } => {
                    let store = TraceStore::open(&cli.data_dir, true, false, false)?;
                    let report = retention::run_compaction(
                        &client,
                        &store,
                        &ret_args.into_config(),
                        &rem_args.into_config(),
                    )
                    .await
                    .map_err(std::io::Error::other)?;
                    println!("{}", serde_json::to_string_pretty(&report)?);
                }
            }
        }

        Commands::Verify { json } => {
            let store = TraceStore::open(&cli.data_dir, true, false, true)?;
            let report = store.verify_ledger()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Ledger Status : {}",
                    if report.valid {
                        "VALID (TAMPER-FREE)"
                    } else {
                        "TAMPER DETECTED"
                    }
                );
                println!(
                    "Records       : {}/{}",
                    report.verified_records, report.total_records
                );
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
            redact_pii,
        } => {
            let store = TraceStore::open(&cli.data_dir, true, redact_pii, false)?;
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
            let store = TraceStore::open(&cli.data_dir, true, false, true)?;
            let compiled = CompiledFilter::compile(&expr)?;
            let records = store.list_all(50_000, 0)?;
            let matched: Vec<_> = records.into_iter().filter(|r| compiled.matches(r)).collect();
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
            let store = TraceStore::open(&cli.data_dir, true, false, true)?;
            let count = store.reindex()?;
            println!(
                "Rebuilt SQLite index from immutable ledger ({} records).",
                count
            );
        }
    }

    Ok(())
}
