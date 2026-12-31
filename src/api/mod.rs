// Copyright 2026 Ken@Durazzo.us
// SPDX-License-Identifier: Apache-2.0

pub mod assets;
pub mod routes;
pub mod ws;

use crate::capture::proxy;
use crate::capture::remote_puller::PullerManager;
use crate::config::Config;
use crate::security::auth::{AuthEngine, Permission, Principal};
use crate::settings::{validate_cors_origin, RunningSnapshot};
use crate::storage::remote::RemoteSyncResult;
use crate::storage::retention::CompactionReport;
use crate::storage::TraceStore;
use axum::extract::{Request, State};
use axum::http::{HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, delete, get, post};
use axum::Router;
use std::sync::{Arc, Mutex};
use tokio::sync::RwLock;
use tower_http::cors::{Any, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::set_header::SetResponseHeaderLayer;

/// Tracks whether the request authenticated to TraceShark via `Authorization: Bearer ...`
/// so the reverse proxy never leaks TraceShark's own RBAC token / OIDC JWT to upstream LLMs.
#[derive(Clone, Copy, Debug, Default)]
pub struct AuthHeaderSource {
    pub used_authorization_header: bool,
}

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<RwLock<Config>>,
    pub running: RunningSnapshot,
    pub store: TraceStore,
    pub auth: AuthEngine,
    pub puller: PullerManager,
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
        .route("/api/v1/pullers/poll-all", post(routes::poll_all_pullers))
        .route("/api/v1/pullers/{id}/poll", post(routes::poll_puller))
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
        .route(
            "/api/v1/settings",
            get(routes::get_settings).put(routes::update_settings),
        )
        .route("/api/v1/pullers/{id}", delete(routes::delete_puller))
        .layer(require(Permission::AdminAction));

    // Per-method RBAC on `/api/v1/pullers` (GET = ReadTraces, POST = AdminAction)
    let puller_collection = get(routes::list_pullers)
        .layer(require(Permission::ReadTraces))
        .merge(post(routes::upsert_puller).layer(require(Permission::AdminAction)));

    let protected_api = Router::new()
        .route("/api/v1/pullers", puller_collection)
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

    let (cors_origin, max_body_bytes) = {
        let cfg = state
            .config
            .try_read()
            .expect("config lock uncontended during router initialization");
        (cfg.cors_origin.clone(), cfg.max_body_bytes)
    };

    let allowed_methods = [
        Method::GET,
        Method::POST,
        Method::PUT,
        Method::DELETE,
        Method::OPTIONS,
    ];
    // Secure-by-default Same-Origin CORS policy: never emit wildcard `Access-Control-Allow-Origin: *`
    // because TraceShark serves its embedded UI same-origin and defaults to auth-off locally.
    let cors = if let Some(origin) = &cors_origin {
        if let Ok(clean) = validate_cors_origin(origin) {
            if let Ok(hv) = HeaderValue::from_str(&clean) {
                CorsLayer::new()
                    .allow_origin(hv)
                    .allow_methods(allowed_methods)
                    .allow_headers(Any)
            } else {
                CorsLayer::new()
            }
        } else {
            CorsLayer::new()
        }
    } else {
        CorsLayer::new()
    };

    let mut router = Router::new()
        .route("/healthz", get(routes::healthz))
        .route("/readyz", get(routes::readyz))
        .merge(protected_api)
        .fallback(assets::serve_embedded_asset)
        .with_state(state.clone())
        .layer(RequestBodyLimitLayer::new(max_body_bytes))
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
    let from_ts_header = req
        .headers()
        .get("x-traceshark-token")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let from_auth_header = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
        })
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let from_ws_query = if req.uri().path() == "/api/v1/ws" {
        req.uri().query().and_then(|q| {
            q.split('&')
                .find_map(|kv| kv.strip_prefix("token="))
                .map(|s| s.to_string())
        })
    } else {
        None
    };

    let used_authorization_header =
        from_ts_header.is_none() && from_auth_header.is_some() && state.auth.is_enabled().await;
    let provided = from_ts_header.or(from_auth_header).or(from_ws_query);

    match state.auth.authenticate(provided.as_deref()).await {
        Ok(principal) => {
            req.extensions_mut().insert(principal);
            req.extensions_mut().insert(AuthHeaderSource {
                used_authorization_header,
            });
            next.run(req).await
        }
        Err(reason) => (
            StatusCode::UNAUTHORIZED,
            axum::Json(serde_json::json!({
                "error": "unauthorized",
                "message": reason,
                "oidc_enabled": state.auth.oidc_enabled().await,
                "oidc_issuer": state.auth.oidc_issuer().await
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
        let http_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let auth = AuthEngine::new(auth_cfg.clone(), http_client.clone());
        let puller = PullerManager::open(dir.path());
        let config = Config {
            host: "127.0.0.1".into(),
            port: 9740,
            bind_addr: "127.0.0.1:9740".parse().unwrap(),
            otlp_grpc_port: 0,
            otlp_grpc_addr: None,
            data_dir: dir.path().to_path_buf(),
            auth: auth_cfg,
            max_body_bytes: 4 * 1024 * 1024,
            redact_secrets: true,
            redact_pii: false,
            read_only,
            lock_config: false,
            seed_demo: false,
            proxy_upstreams: Config::default_proxy_upstreams(),
            allowed_proxy_hosts: Config::default_allowed_proxy_hosts(),
            cors_origin: None,
            remote: RemoteConfig::default(),
            retention: RetentionConfig::default(),
            pull_sources: Vec::new(),
        };
        let running = RunningSnapshot {
            bind_addr: "127.0.0.1:9740".into(),
            otlp_grpc_addr: None,
            read_only,
            cors_origin: None,
            max_body_bytes: 4 * 1024 * 1024,
        };
        let state = AppState {
            config: Arc::new(RwLock::new(config)),
            running,
            store,
            auth,
            puller,
            http_client,
            last_remote_sync: Arc::new(Mutex::new(None)),
            last_compaction: Arc::new(Mutex::new(None)),
        };
        (state, dir)
    }

    #[tokio::test]
    async fn enforces_rbac_roles_across_all_api_boundaries() {
        let auth = AuthConfig {
            enabled: true,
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

        // Collector can ingest (201) but CANNOT read traces (403), compact (403), or read settings (403)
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

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/settings")
                    .header("authorization", "Bearer col-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Analyst can read traces (200), verify ledger (200), list pullers (200),
        // but CANNOT ingest (403), compact (403), or read settings (403)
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
                    .uri("/api/v1/pullers")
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

        // Admin can run retention compaction (200) and read settings (200)
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/settings")
                    .header("authorization", "Bearer admin-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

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
    async fn rbac_is_disabled_by_default_even_if_tokens_exist() {
        let auth = AuthConfig {
            enabled: false,
            admin_token: Some("unused-while-disabled".into()),
            ..AuthConfig::default()
        };
        let (state, _dir) = test_state(auth, false);
        let app = build_router(state);

        // Requests succeed without Authorization header when RBAC is disabled (default),
        // AND default CORS never emits wildcard `Access-Control-Allow-Origin: *`!
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/settings")
                    .header("origin", "https://evil.example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get("access-control-allow-origin").is_none());
        let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let text = std::str::from_utf8(&body).unwrap();
        assert!(!text.contains("unused-while-disabled"));
        let json: serde_json::Value = serde_json::from_str(text).unwrap();
        assert_eq!(json["auth"]["enabled"], false);
        assert_eq!(json["auth"]["admin_token_configured"], true);
    }

    #[tokio::test]
    async fn settings_api_persists_hot_reloads_rbac_and_enforces_lock_config() {
        let (state, dir) = test_state(AuthConfig::default(), false);
        let app = build_router(state.clone());

        // 1. Enabling RBAC without any credentials fails lockout guardrail (400)
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/v1/settings")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"auth":{"enabled":true}}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // 2. Enabling RBAC with admin_token succeeds, persists settings.json (0600), and hot-reloads AuthEngine live!
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/v1/settings")
                    .header("origin", "http://127.0.0.1:9749")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"redact_pii":true,"auth":{"enabled":true,"admin_token":"live-admin-secret"}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(dir.path().join("settings.json").exists());

        // Unauthenticated requests are now immediately rejected (401) with zero restart!
        let resp = app
            .clone()
            .oneshot(Request::builder().uri("/api/v1/settings").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // Authenticated with the newly configured admin token succeeds (200) and never leaks secret
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/settings")
                    .header("authorization", "Bearer live-admin-secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let text = std::str::from_utf8(&body).unwrap();
        assert!(!text.contains("live-admin-secret"));
        let parsed: serde_json::Value = serde_json::from_str(text).unwrap();
        assert_eq!(parsed["redact_pii"], true);
        assert_eq!(parsed["auth"]["enabled"], true);

        // 3. Locking configuration blocks further settings mutations (403)
        state.config.write().await.lock_config = true;
        let resp = app
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/v1/settings")
                    .header("authorization", "Bearer live-admin-secret")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"redact_pii":false}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn puller_crud_and_direct_poll_endpoint_ingests_and_deduplicates() {
        // Start a mock remote OpenAI Stored Completions API server
        let mock_app = Router::new().route(
            "/v1/chat/completions",
            get(|| async {
                axum::Json(serde_json::json!({
                    "object": "list",
                    "data": [{
                        "id": "chatcmpl_remote_api_1",
                        "model": "o3-mini",
                        "choices": [{
                            "message": {
                                "role": "assistant",
                                "reasoning_content": "Step 1: Verify outbound container pull.",
                                "content": "Pulled directly from LLM API."
                            }
                        }],
                        "usage": { "prompt_tokens": 90, "completion_tokens": 45, "total_tokens": 135 }
                    }]
                }))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mock_handle = tokio::spawn(async move {
            axum::serve(listener, mock_app).await.unwrap();
        });

        let (state, _dir) = test_state(AuthConfig::default(), false);
        let app = build_router(state.clone());

        // 1. Create a direct LLM pull source via POST /api/v1/pullers
        let create_payload = serde_json::json!({
            "id": "openai-prod",
            "name": "OpenAI Stored Completions",
            "kind": "openai_stored_completions",
            "enabled": true,
            "endpoint_url": format!("http://{}/v1/chat/completions", addr),
            "auth_header": "Authorization",
            "auth_scheme": "Bearer",
            "auth_secret": "sk-pull-secret-never-leaked",
            "poll_interval_secs": 0,
            "batch_limit": 25
        });
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/pullers")
                    .header("content-type", "application/json")
                    .body(Body::from(create_payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        assert!(!std::str::from_utf8(&body)
            .unwrap()
            .contains("sk-pull-secret-never-leaked"));

        // 2. Poll immediately -> seals 1 frame
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/pullers/openai-prod/poll")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let rep: serde_json::Value =
            serde_json::from_slice(&axum::body::to_bytes(resp.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(rep["newly_sealed"], 1);
        assert_eq!(rep["duplicates_skipped"], 0);
        assert_eq!(state.store.head_seq(), 1);

        // 3. Re-poll -> deduplicates cleanly (0 newly sealed, 1 duplicate skipped)
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/pullers/openai-prod/poll")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let rep2: serde_json::Value =
            serde_json::from_slice(&axum::body::to_bytes(resp.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(rep2["newly_sealed"], 0);
        assert_eq!(rep2["duplicates_skipped"], 1);

        // 4. Delete pull source
        let resp = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/v1/pullers/openai-prod")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(state.config.read().await.pull_sources.is_empty());

        mock_handle.abort();
    }

    #[tokio::test]
    async fn real_tcp_settings_ui_full_payload_and_puller_rbac_end_to_end() {
        let (state, dir) = test_state(AuthConfig::default(), false);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = build_router(state.clone());
        let handle = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let base = format!("http://{}", addr);

        // 1. GET /api/v1/settings succeeds with RBAC off by default
        let settings: serde_json::Value = client
            .get(format!("{}/api/v1/settings", base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(settings["auth"]["enabled"], false);

        // 2. PUT /api/v1/settings with full SettingsView.tsx payload + browser Origin header
        let full_payload = serde_json::json!({
            "host": "127.0.0.1",
            "port": 9749,
            "otlp_grpc_port": 14319,
            "max_body_bytes": 16 * 1024 * 1024,
            "redact_secrets": true,
            "redact_pii": true,
            "read_only": false,
            "cors_origin": "",
            "proxy_upstreams": {
                "anthropic": "https://api.anthropic.com",
                "deepseek": "https://api.deepseek.com",
                "gemini": "https://generativelanguage.googleapis.com",
                "ollama": "http://127.0.0.1:11434",
                "openai": "https://api.openai.com"
            },
            "allowed_proxy_hosts": [
                "api.anthropic.com",
                "api.openai.com",
                "generativelanguage.googleapis.com",
                "api.deepseek.com",
                "127.0.0.1",
                "localhost"
            ],
            "auth": {
                "enabled": false,
                "clear_admin_token": false,
                "clear_collector_token": false,
                "clear_analyst_token": false,
                "clear_auditor_token": false,
                "oidc_issuer": "",
                "oidc_audience": "",
                "oidc_jwks_uri": "",
                "oidc_role_claim": "roles",
                "oidc_admin_groups": [],
                "oidc_collector_groups": [],
                "oidc_analyst_groups": [],
                "oidc_auditor_groups": [],
                "oidc_default_role": "",
                "allow_insecure_oidc_http": false
            },
            "remote": {
                "s3_endpoint": "",
                "s3_bucket": "",
                "s3_region": "us-east-1",
                "s3_prefix": "traceshark/",
                "clear_s3_access_key_id": false,
                "clear_s3_secret_access_key": false,
                "clear_s3_session_token": false,
                "s3_auto_push_secs": 0,
                "remote_collector_url": "",
                "clear_remote_collector_token": false,
                "remote_pull_interval_secs": 0,
                "allow_insecure_http": false
            },
            "retention": {
                "hot_days": 30,
                "max_hot_records": 0,
                "compact_interval_secs": 0,
                "archive_to_s3": true,
                "prune_archived_segments": false,
                "allow_local_prune_without_s3": false
            }
        });
        let put_resp = client
            .put(format!("{}/api/v1/settings", base))
            .header("origin", &base)
            .json(&full_payload)
            .send()
            .await
            .unwrap();
        assert_eq!(put_resp.status(), reqwest::StatusCode::OK);
        let updated: serde_json::Value = put_resp.json().await.unwrap();
        assert_eq!(updated["redact_pii"], true);
        assert!(dir.path().join("settings.json").exists());

        // 3. POST /api/v1/pullers with exact LiteLLM pull source from SettingsView.tsx
        let puller_payload = serde_json::json!({
            "id": "litellm-k8s",
            "name": "LiteLLM Proxy Logs",
            "kind": "litellm_logs",
            "enabled": true,
            "endpoint_url": "https://litellm.example.com/spend/logs",
            "auth_header": "Authorization",
            "auth_scheme": "Bearer",
            "provider_hint": null,
            "trace_id_prefix": null,
            "poll_interval_secs": 60,
            "batch_limit": 50,
            "allow_insecure_http": false,
            "extra_headers": {}
        });
        let post_resp = client
            .post(format!("{}/api/v1/pullers", base))
            .header("origin", &base)
            .json(&puller_payload)
            .send()
            .await
            .unwrap();
        assert_eq!(post_resp.status(), reqwest::StatusCode::OK);

        // 4. Enable RBAC live with admin + analyst tokens and verify Analyst cannot POST/DELETE/poll pullers
        let enable_rbac = serde_json::json!({
            "auth": {
                "enabled": true,
                "admin_token": "adm-tok",
                "analyst_token": "ana-tok"
            }
        });
        let rbac_resp = client
            .put(format!("{}/api/v1/settings", base))
            .json(&enable_rbac)
            .send()
            .await
            .unwrap();
        assert_eq!(rbac_resp.status(), reqwest::StatusCode::OK);

        // Analyst -> 403 on POST /api/v1/pullers, DELETE /api/v1/pullers/{id}, POST /api/v1/pullers/{id}/poll
        let r1 = client
            .post(format!("{}/api/v1/pullers", base))
            .header("authorization", "Bearer ana-tok")
            .json(&puller_payload)
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), reqwest::StatusCode::FORBIDDEN);

        let r2 = client
            .delete(format!("{}/api/v1/pullers/litellm-k8s", base))
            .header("authorization", "Bearer ana-tok")
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), reqwest::StatusCode::FORBIDDEN);

        let r3 = client
            .post(format!("{}/api/v1/pullers/litellm-k8s/poll", base))
            .header("authorization", "Bearer ana-tok")
            .send()
            .await
            .unwrap();
        assert_eq!(r3.status(), reqwest::StatusCode::FORBIDDEN);

        handle.abort();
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
            enabled: true,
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
