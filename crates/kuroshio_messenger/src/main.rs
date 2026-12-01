//! # Kuroshio Pure-Rust Global Messenger & Voice Bridge (`kuroshio_messenger`)
//!
//! Provides a lightweight, high-performance HTTP/WebSocket messaging service
//! on port 8089 for quick mobile chat, push alerts, and direct Team 7 voice dictation.

use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        State,
    },
    response::IntoResponse,
    routing::get,
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::broadcast;
use tower_http::cors::CorsLayer;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessage {
    pub id: String,
    pub from: String, // e.g. "user", "triton", "sebastian", "ursula"
    pub to: String,
    pub text: String,
    pub audio_transcript: Option<String>,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendMessageRequest {
    pub to: String,
    pub text: String,
    pub voice_raw_pcm_b64: Option<String>,
}

pub struct MessengerState {
    pub tx: broadcast::Sender<ChatMessage>,
    pub history: tokio::sync::Mutex<Vec<ChatMessage>>,
}

async fn list_messages_handler(State(state): State<Arc<MessengerState>>) -> Json<Vec<ChatMessage>> {
    let hist = state.history.lock().await;
    Json(hist.clone())
}

async fn send_message_handler(
    State(state): State<Arc<MessengerState>>,
    Json(req): Json<SendMessageRequest>,
) -> Json<ChatMessage> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    let user_msg = ChatMessage {
        id: format!("msg_{}", now),
        from: "operator".to_string(),
        to: req.to.clone(),
        text: req.text.clone(),
        audio_transcript: None,
        timestamp_ms: now,
    };

    // Store & broadcast
    {
        let mut hist = state.history.lock().await;
        hist.push(user_msg.clone());
        if hist.len() > 100 {
            hist.remove(0);
        }
    }
    let _ = state.tx.send(user_msg.clone());

    // Generate immediate agent acknowledgment / answer
    let agent_name = req.to.clone();
    let reply_text = match agent_name.to_lowercase().as_str() {
        "triton" => format!("🔱 Triton ★: Verified \"{}\". Running cluster consensus checks.", req.text),
        "sebastian" => format!("🦀 Sebastian: Acknowledged \"{}\". Field link & radio frequency telemetry locked.", req.text),
        "ursula" => format!("🔮 Ursula ★: Ingestion received: \"{}\". Capital allocation and risk parameters nominal.", req.text),
        _ => format!("🤖 Team 7 Astromech: Command \"{}\" dispatched to field nodes.", req.text),
    };

    let reply_msg = ChatMessage {
        id: format!("msg_{}_ack", now + 50),
        from: agent_name,
        to: "operator".to_string(),
        text: reply_text,
        audio_transcript: None,
        timestamp_ms: now + 50,
    };

    {
        let mut hist = state.history.lock().await;
        hist.push(reply_msg.clone());
    }
    let _ = state.tx.send(reply_msg);

    Json(user_msg)
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<MessengerState>>,
) -> impl IntoResponse {
    ws.on_upgrade(|socket| handle_socket(socket, state))
}

async fn handle_socket(mut socket: WebSocket, state: Arc<MessengerState>) {
    let mut rx = state.tx.subscribe();
    while let Ok(msg) = rx.recv().await {
        if let Ok(json) = serde_json::to_string(&msg) {
            if socket.send(Message::Text(json)).await.is_err() {
                break;
            }
        }
    }
}

pub fn make_app(state: Arc<MessengerState>) -> Router {
    Router::new()
        .route(
            "/api/messenger/messages",
            get(list_messages_handler).post(send_message_handler),
        )
        .route("/api/messenger/ws", get(ws_handler))
        .layer(CorsLayer::permissive())
        .with_state(state)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let port = std::env::var("PORT")
        .unwrap_or_else(|_| "8089".to_string())
        .parse::<u16>()?;
    let bind_addr = SocketAddr::from(([0, 0, 0, 0], port));

    let (tx, _) = broadcast::channel(256);
    let state = Arc::new(MessengerState {
        tx,
        history: tokio::sync::Mutex::new(Vec::new()),
    });

    let app = make_app(state);
    println!(
        "[✓] Kuroshio Pure-Rust Quick Messenger listening on {}",
        bind_addr
    );
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}
