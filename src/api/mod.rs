// Copyright 2026 Ken@Durazzo.us
// SPDX-License-Identifier: Apache-2.0

pub mod assets;
pub mod routes;
pub mod ws;

use crate::capture::proxy;
use crate::config::Config;
use crate::security::auth::{AuthEngine, Permission, Principal};
use crate::storage::remote::RemoteSyncResult;
use crate::storage::retention::CompactionReport;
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
    pub auth: AuthEngine,
    pub http_client: reqwest::Client,
    pub last_remote_sync: Arc<Mutex<Option<RemoteSyncResult>>>,
    pub last_compaction: Arc<Mutex<Option<CompactionReport>>>,
}

pub fn build_router(state: AppState) -> Router {
    let require = |perm: Permission| {
        middleware::from_fn(move |req: Request, next: Next| async move {
            let principal = req.extensions().get::<Principal>().cloned();
            match principal {
                Some(p) if p.can(perm) => next.run(req).await,
                Some(p) => (
                    StatusCode::FORBIDDEN,
                    axum::Json(serde_json::json!({
                        "error": "forbidden",
                        "message": format!("role '{}' lacks required permission for this action", p.role.as_str()),
                        "role": p.role.as_str()
                    })),
                )
                    .into_response(),
                None => (
                    StatusCode::UNAUTHORIZED,
                    axum::Json(serde_json::json!({ "error": "unauthorized" })),
                )
                    .into_response(),
            }
        })
    };

    let status_routes = Router::new()
        .route("/api/v1/auth/me", get(routes::get_auth_me))
        .route("/api/v1/info", get(routes::get_info))
        .route("/api/v1/fields", get(routes::get_fields))
        .route("/api/v1/remote/status", get(routes::get_remote_status))
        .route("/api/v1/retention/status", get(routes::get_retention_status))
        .layer(require(Permission::ReadStatus));

    let read_routes = Router::new()
        .route("/api/v1/traces", get(routes::list_traces))
        .route("/api/v1/traces/{seq}", get(routes::get_trace))
        .route("/api/v1/flows", get(routes::list_flows))
        .route("/api/v1/flows/{trace_id}", get(routes::get_flow))
        .route("/api/v1/filter/validate", post(routes::validate_filter))
        .route("/api/v1/stats", get(routes::get_stats))
        .route("/api/v1/ws", get(ws::ws_handler))
        .layer(require(Permission::ReadTraces));

    let export_routes = Router::new()
        .route("/api/v1/export", get(routes::export_filtered))
        .layer(require(Permission::ExportTraces));

    let verify_routes = Router::new()
        .route("/api/v1/ledger/verify", get(routes::verify_ledger))
        .layer(require(Permission::VerifyLedger));

    let ledger_export_routes = Router::new()
        .route("/api/v1/ledger/pubkey", get(routes::get_ledger_pubkey))
        .route("/api/v1/ledger/export", get(routes::export_ledger_range))
        .layer(require(Permission::ExportLedger));

    let write_routes = Router::new()
        .route("/api/v1/ingest", post(routes::ingest_traces))
        .route("/otlp/v1/traces", post(routes::ingest_otlp))
        .route("/proxy/{provider}/{*rest}", any(proxy::proxy_handler))
        .layer(require(Permission::WriteTraces));

    let remote_push_routes = Router::new()
        .route("/api/v1/remote/push", post(routes::trigger_remote_push))
        .layer(require(Permission::RemotePush));

    let remote_pull_routes = Router::new()
        .route("/api/v1/remote/pull", post(routes::trigger_remote_pull))
        .layer(require(Permission::RemotePull));

    let retention_manage_routes = Router::new()
        .route("/api/v1/retention/compact", post(routes::trigger_retention_compact))
        .layer(require(Permission::ManageRetention));

    let admin_routes = Router::new()
        .route("/api/v1/demo/seed", post(routes::seed_demo))
        .layer(require(Permission::AdminAction));

    let protected_api = Router::new()
        .merge(status_routes)
        .merge(read_routes)
        .merge(export_routes)
        .merge(verify_routes)
        .merge(ledger_export_routes)
        .merge(write_routes)
        .merge(remote_push_routes)
        .merge(remote_pull_routes)
        .merge(retention_manage_routes)
        .merge(admin_routes)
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

/// Multi-user OIDC JWT + role-scoped static token authentication middleware.
async fn auth_middleware(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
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
            // Query-string token auth strictly limited to WebSocket upgrades.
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

    match state.auth.authenticate(provided.as_deref()).await {
        Ok(principal) => {
            req.extensions_mut().insert(principal);
            next.run(req).await
        }
        Err(reason) => (
            StatusCode::UNAUTHORIZED,
            axum::Json(serde_json::json!({
                "error": "unauthorized",
                "message": reason,
                "oidc_enabled": state.auth.oidc_enabled(),
                "oidc_issuer": state.auth.oidc_issuer()
            })),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AuthConfig, RemoteConfig, RetentionConfig};
    use axum::body::Body;
    use tower::ServiceExt;

    fn test_state(auth_cfg: AuthConfig, read_only: bool) -> (AppState, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = TraceStore::open(dir.path(), true, false, read_only).unwrap();
        let http_client = reqwest::Client::new();
        let auth = AuthEngine::new(auth_cfg.clone(), http_client.clone());
        let config = Config {
            bind_addr: "127.0.0.1:9740".parse().unwrap(),
            otlp_grpc_addr: None,
            data_dir: dir.path().to_path_buf(),
            auth: auth_cfg,
            max_body_bytes: 4 * 1024 * 1024,
            redact_secrets: true,
            redact_pii: false,
            read_only,
            seed_demo: false,
            proxy_upstreams: Config::default_proxy_upstreams(),
            allowed_proxy_hosts: Config::default_allowed_proxy_hosts(),
            cors_origin: None,
            remote: RemoteConfig::default(),
            retention: RetentionConfig::default(),
        };
        let state = AppState {
            config: Arc::new(config),
            store,
            auth,
            http_client,
            last_remote_sync: Arc::new(Mutex::new(None)),
            last_compaction: Arc::new(Mutex::new(None)),
        };
        (state, dir)
    }

    #[tokio::test]
    async fn enforces_rbac_roles_across_all_api_boundaries() {
        let auth = AuthConfig {
            admin_token: Some("admin-tok".into()),
            collector_token: Some("col-tok".into()),
            analyst_token: Some("ana-tok".into()),
            auditor_token: Some("aud-tok".into()),
            ..AuthConfig::default()
        };
        let (state, _dir) = test_state(auth, false);
        let app = build_router(state);

        // /healthz stays open for kubelet probes
        let resp = app
            .clone()
            .oneshot(Request::builder().uri("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get("x-frame-options").unwrap(), "DENY");

        // Unauthenticated -> 401
        let resp = app
            .clone()
            .oneshot(Request::builder().uri("/api/v1/traces").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // Query-string token rejected on REST routes -> 401
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/info?token=admin-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // Collector can ingest (201) but CANNOT read traces (403) or compact retention (403)
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/ingest")
                    .header("authorization", "Bearer col-tok")
                    .body(Body::from(r#"{"provider":"openai","model":"o3-mini","response":"hi"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/traces")
                    .header("authorization", "Bearer col-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Analyst can read traces (200) & verify ledger (200), but CANNOT ingest (403) or compact (403)
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/traces")
                    .header("authorization", "Bearer ana-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/retention/compact")
                    .header("authorization", "Bearer ana-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Auditor can verify ledger (200) & read retention status (200), but CANNOT read traces (403)
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/ledger/verify")
                    .header("authorization", "Bearer aud-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/traces")
                    .header("authorization", "Bearer aud-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Admin can run retention compaction (200)
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/retention/compact")
                    .header("authorization", "Bearer admin-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn read_only_mode_blocks_local_ingest_and_demo_seed() {
        let (state, _dir) = test_state(AuthConfig::default(), true);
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
        let (state, _dir) = test_state(AuthConfig::default(), false);
        let app = build_router(state);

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
    async fn end_to_end_remote_collector_sync_to_local_readonly_analyzer() {
        let auth = AuthConfig {
            analyst_token: Some("remote-analyst-tok".into()),
            ..AuthConfig::default()
        };
        let (remote_state, _remote_dir) = test_state(auth, false);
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

        let local_dir = tempfile::tempdir().unwrap();
        let local_store = TraceStore::open(local_dir.path(), true, false, true).unwrap();
        assert!(local_store.is_read_only());
        assert!(!local_dir.path().join("keys/ledger.key").exists());

        let remote_cfg = RemoteConfig {
            remote_collector_url: Some(format!("http://{}", addr)),
            remote_collector_token: Some("remote-analyst-tok".into()),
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
        assert!(sync.verified.unwrap().valid);

        server_handle.abort();
    }
}
