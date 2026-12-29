// Copyright 2026 TraceShark Contributors
// SPDX-License-Identifier: Apache-2.0

pub mod assets;
pub mod routes;
pub mod ws;

use crate::capture::proxy;
use crate::config::Config;
use crate::security::crypto::constant_time_eq;
use crate::storage::remote::RemoteSyncResult;
use crate::storage::TraceStore;
use axum::extract::{Request, State};
use axum::http::{HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::Router;
use std::sync::{Arc, Mutex};
use tower_http::cors::{Any, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::set_header::SetResponseHeaderLayer;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub store: TraceStore,
    pub http_client: reqwest::Client,
    pub last_remote_sync: Arc<Mutex<Option<RemoteSyncResult>>>,
}

pub fn build_router(state: AppState) -> Router {
    let protected_api = Router::new()
        .route("/api/v1/info", get(routes::get_info))
        .route("/api/v1/traces", get(routes::list_traces))
        .route("/api/v1/traces/{seq}", get(routes::get_trace))
        .route("/api/v1/flows", get(routes::list_flows))
        .route("/api/v1/flows/{trace_id}", get(routes::get_flow))
        .route("/api/v1/filter/validate", post(routes::validate_filter))
        .route("/api/v1/fields", get(routes::get_fields))
        .route("/api/v1/stats", get(routes::get_stats))
        .route("/api/v1/export", get(routes::export_filtered))
        .route("/api/v1/ledger/verify", get(routes::verify_ledger))
        .route("/api/v1/ledger/pubkey", get(routes::get_ledger_pubkey))
        .route("/api/v1/ledger/export", get(routes::export_ledger_range))
        .route("/api/v1/remote/status", get(routes::get_remote_status))
        .route("/api/v1/remote/push", post(routes::trigger_remote_push))
        .route("/api/v1/remote/pull", post(routes::trigger_remote_pull))
        .route("/api/v1/ingest", post(routes::ingest_traces))
        .route("/api/v1/demo/seed", post(routes::seed_demo))
        .route("/otlp/v1/traces", post(routes::ingest_otlp))
        .route("/api/v1/ws", get(ws::ws_handler))
        .route("/proxy/{provider}/{*rest}", any(proxy::proxy_handler))
        .layer(middleware::from_fn_with_state(state.clone(), auth_middleware));

    let cors = if let Some(origin) = &state.config.cors_origin {
        if let Ok(hv) = HeaderValue::from_str(origin) {
            CorsLayer::new()
                .allow_origin(hv)
                .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
                .allow_headers(Any)
        } else {
            CorsLayer::new()
        }
    } else {
        CorsLayer::new()
            .allow_origin(Any)
            .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
            .allow_headers(Any)
    };

    let mut router = Router::new()
        .route("/healthz", get(routes::healthz))
        .route("/readyz", get(routes::readyz))
        .merge(protected_api)
        .fallback(assets::serve_embedded_asset)
        .with_state(state.clone())
        .layer(RequestBodyLimitLayer::new(state.config.max_body_bytes))
        .layer(cors);

    // Harden every HTTP response with defense-in-depth security headers
    router = router
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("x-content-type-options"),
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("x-frame-options"),
            HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("referrer-policy"),
            HeaderValue::from_static("no-referrer"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("permissions-policy"),
            HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("content-security-policy"),
            HeaderValue::from_static(
                "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'self'",
            ),
        ));

    router
}

/// Optional constant-time Bearer token middleware (active whenever `TRACESHARK_API_TOKEN` is set).
async fn auth_middleware(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let Some(expected) = &state.config.api_token else {
        return next.run(req).await;
    };

    // Allow proxy routes to carry upstream provider API keys in `Authorization` while checking
    // `X-TraceShark-Token` first.
    let provided = req
        .headers()
        .get("x-traceshark-token")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .or_else(|| {
            req.headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| {
                    v.strip_prefix("Bearer ")
                        .or_else(|| v.strip_prefix("bearer "))
                })
                .map(|s| s.trim().to_string())
        })
        .or_else(|| {
            // Restrict query-string token auth strictly to WebSocket upgrades (browsers cannot
            // attach custom Authorization headers to WebSocket handshakes). REST routes must
            // always use Authorization: Bearer or X-TraceShark-Token headers.
            if req.uri().path() == "/api/v1/ws" {
                req.uri().query().and_then(|q| {
                    q.split('&')
                        .find_map(|kv| kv.strip_prefix("token="))
                        .map(|s| s.to_string())
                })
            } else {
                None
            }
        });

    match provided {
        Some(token) if constant_time_eq(&token, expected) => next.run(req).await,
        _ => (
            StatusCode::UNAUTHORIZED,
            axum::Json(serde_json::json!({
                "error": "unauthorized",
                "message": "Provide a valid Bearer token or X-TraceShark-Token header"
            })),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RemoteConfig;
    use axum::body::Body;
    use tower::ServiceExt;

    fn test_state(api_token: Option<String>, read_only: bool) -> (AppState, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = TraceStore::open(dir.path(), true, false, read_only).unwrap();
        let config = Config {
            bind_addr: "127.0.0.1:9740".parse().unwrap(),
            data_dir: dir.path().to_path_buf(),
            api_token,
            max_body_bytes: 4 * 1024 * 1024,
            redact_secrets: true,
            redact_pii: false,
            read_only,
            seed_demo: false,
            proxy_upstreams: Config::default_proxy_upstreams(),
            allowed_proxy_hosts: Config::default_allowed_proxy_hosts(),
            cors_origin: None,
            remote: RemoteConfig::default(),
        };
        let state = AppState {
            config: Arc::new(config),
            store,
            http_client: reqwest::Client::new(),
            last_remote_sync: Arc::new(Mutex::new(None)),
        };
        (state, dir)
    }

    #[tokio::test]
    async fn enforces_constant_time_bearer_auth_and_security_headers() {
        let (state, _dir) = test_state(Some("secret-token-xyz".into()), false);
        let app = build_router(state);

        // /healthz stays open for Kubernetes probes
        let resp = app
            .clone()
            .oneshot(Request::builder().uri("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("x-frame-options").unwrap(),
            "DENY"
        );
        assert_eq!(
            resp.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );

        // Protected endpoint without token -> 401
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/info")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // Protected endpoint with wrong token -> 401
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/info")
                    .header("authorization", "Bearer wrong-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // Protected endpoint with valid token -> 200
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/info")
                    .header("authorization", "Bearer secret-token-xyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn read_only_mode_blocks_local_ingest_and_demo_seed() {
        let (state, _dir) = test_state(None, true);
        let app = build_router(state);

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/demo/seed")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/ingest")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn exports_filtered_traces_in_ndjson_and_csv() {
        let (state, _dir) = test_state(None, false);
        let app = build_router(state);

        // Seed demo flows
        let seed_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/demo/seed")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(seed_resp.status(), StatusCode::CREATED);

        // Export filtered NDJSON
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/export?filter=llm.provider%20%3D%3D%20%22anthropic%22&format=ndjson")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let lines: Vec<&str> = std::str::from_utf8(&body)
            .unwrap()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .collect();
        assert_eq!(lines.len(), 4);

        // Export CSV
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/export?filter=error&format=csv")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let csv_bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let csv_str = std::str::from_utf8(&csv_bytes).unwrap();
        assert!(csv_str.starts_with("seq,timestamp,trace_id,provider,model"));
        assert!(csv_str.contains("claude-opus-4-20250514"));
    }

    #[tokio::test]
    async fn rejects_query_string_token_on_rest_endpoints() {
        let (state, _dir) = test_state(Some("topsecret".into()), false);
        let app = build_router(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/info?token=topsecret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn end_to_end_remote_collector_sync_to_local_readonly_analyzer() {
        // 1. Start a real remote collector on an ephemeral port with Bearer auth
        let (remote_state, _remote_dir) = test_state(Some("remote-sync-secret".into()), false);
        for f in crate::capture::demo::generate_demo_frames() {
            remote_state.store.append_frame(f).unwrap();
        }
        let expected_head_hash = remote_state.store.head_hash();
        let expected_pubkey = remote_state.store.public_key_hex();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = build_router(remote_state);
        let server_handle = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        // 2. Open a fresh local read-only analyzer (must NOT create a private key on disk!)
        let local_dir = tempfile::tempdir().unwrap();
        let local_store = TraceStore::open(local_dir.path(), true, false, true).unwrap();
        assert!(local_store.is_read_only());
        assert!(!local_dir.path().join("keys/ledger.key").exists());

        // 3. Pull and cryptographically verify remote records locally
        let remote_cfg = RemoteConfig {
            remote_collector_url: Some(format!("http://{}", addr)),
            remote_collector_token: Some("remote-sync-secret".into()),
            ..RemoteConfig::default()
        };
        let client = reqwest::Client::new();
        let sync = crate::storage::remote::pull_from_collector(&client, &local_store, &remote_cfg)
            .await
            .unwrap();

        assert_eq!(sync.records_synced, 11);
        assert_eq!(sync.head_seq, 11);
        assert_eq!(sync.head_hash, expected_head_hash);
        assert_eq!(local_store.public_key_hex(), expected_pubkey);
        assert!(!local_dir.path().join("keys/ledger.key").exists());
        assert!(local_dir.path().join("keys/ledger.key.pub").exists());

        let report = sync.verified.unwrap();
        assert!(report.valid);
        assert_eq!(report.verified_records, 11);

        server_handle.abort();
    }
}
