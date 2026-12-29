// Copyright 2026 TraceShark Contributors
// SPDX-License-Identifier: Apache-2.0

use crate::api::AppState;
use crate::filter::CompiledFilter;
use crate::model::TraceSummary;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::response::IntoResponse;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct WsQuery {
    pub filter: Option<String>,
}

/// Live WebSocket trace stream — pushes newly sealed trace frames to the UI in real time.
pub async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    Query(query): Query<WsQuery>,
) -> impl IntoResponse {
    let compiled = query
        .filter
        .as_deref()
        .and_then(|f| CompiledFilter::compile(f).ok());

    ws.on_upgrade(move |socket| handle_socket(socket, state, compiled))
}

async fn handle_socket(
    mut socket: WebSocket,
    state: AppState,
    compiled_filter: Option<CompiledFilter>,
) {
    let mut rx = state.store.subscribe();

    loop {
        tokio::select! {
            rec = rx.recv() => {
                match rec {
                    Ok(sealed) => {
                        if let Some(ref flt) = compiled_filter {
                            if !flt.matches(&sealed) {
                                continue;
                            }
                        }
                        let summary = TraceSummary::from(&sealed);
                        if let Ok(json) = serde_json::to_string(&summary) {
                            if socket.send(Message::Text(json.into())).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(Message::Ping(p))) => {
                        if socket.send(Message::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}
