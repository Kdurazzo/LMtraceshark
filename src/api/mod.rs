// Copyright 2026 TraceShark Contributors
// SPDX-License-Identifier: Apache-2.0

pub mod assets;
pub mod routes;
pub mod ws;

use crate::capture::proxy;
use crate::config::Config;
use crate::security::crypto::constant_time_eq;
use crate::storage::TraceStore;
use axum::extract::{Request, State};
use axum::http::{HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::Router;
use std::sync::Arc;
use tower_http::cors::{Any, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::set_header::SetResponseHeaderLayer;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub store: TraceStore,
    pub http_client: reqwest::Client,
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
        .route("/api/v1/ledger/verify", get(routes::verify_ledger))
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
async fn auth_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let Some(expected) = &state.config.api_token else {
        return next.run(req).await;
    };

    // Allow proxy routes to carry upstream provider API keys in `Authorization` while checking
    // `X-TraceShark-Token` if provided.
    let provided = req
        .headers()
        .get("x-traceshark-token")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .or_else(|| {
            req.headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
                .map(|s| s.trim().to_string())
        })
        .or_else(|| {
            // Support WebSocket query auth (`?token=...`)
            req.uri().query().and_then(|q| {
                q.split('&')
                    .find_map(|kv| kv.strip_prefix("token="))
                    .map(|s| s.to_string())
            })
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
