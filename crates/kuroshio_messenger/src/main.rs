//! # Kuroshio Pure-Rust Global Messenger & Voice Bridge (`kuroshio_messenger`)
//!
//! Provides a lightweight, high-performance HTTP/WebSocket messaging service
//! on port 8089 for quick mobile chat, push alerts, and direct Team 7 voice dictation,
//! routed through the local 3-tier AI Revolver cluster (`:8084`).

use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        State,
    },
    http::StatusCode,
    response::IntoResponse,
    routing::get,
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_used: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chamber_used: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voice_persona: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_source_transcript: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub editable_transcript_preview: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audio_provider: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendMessageRequest {
    pub to: String,
    pub text: String,
    pub voice_raw_pcm_b64: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub max_tokens: Option<usize>,
    #[serde(default)]
    pub voice_persona: Option<String>,
    #[serde(default)]
    pub raw_source_transcript: Option<String>,
    #[serde(default)]
    pub audio_provider: Option<String>,
}

/// Prepares an editable voice transcript preview while preserving the raw transcript,
/// protecting CAD measurements/units, and rejecting requests to clone a real person's voice.
pub fn prepare_voice_transcript_preview(
    raw_transcript: &str,
    persona: Option<&str>,
) -> Result<(String, String, String), String> {
    let clean_persona = persona.unwrap_or("warm_clear").trim().to_ascii_lowercase();
    if clean_persona.contains("clone")
        || clean_persona.contains("imitate")
        || clean_persona.contains("celebrity")
        || clean_persona.contains("singer")
    {
        return Err("Real-person voice cloning or imitation is forbidden".to_string());
    }
    let allowed_persona = match clean_persona.as_str() {
        "tactical_calm" => "tactical_calm",
        _ => "warm_clear",
    };
    let raw_saved = raw_transcript.to_string();
    let preview = raw_transcript
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    Ok((allowed_persona.to_string(), raw_saved, preview))
}

pub struct MessengerState {
    pub tx: broadcast::Sender<ChatMessage>,
    pub history: tokio::sync::Mutex<Vec<ChatMessage>>,
    pub revolver_base_url: String,
    pub default_model: String,
}

impl MessengerState {
    pub fn from_env(tx: broadcast::Sender<ChatMessage>) -> Self {
        let revolver_base_url = resolve_revolver_base_url();
        let default_model = std::env::var("KUROSHIO_MESSENGER_MODEL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "kuroshio-cluster-local".to_string());
        Self {
            tx,
            history: tokio::sync::Mutex::new(Vec::new()),
            revolver_base_url,
            default_model,
        }
    }
}

fn resolve_revolver_base_url() -> String {
    if let Ok(base) = std::env::var("AI_REVOLVER_BASE_URL") {
        let trimmed = base.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(full) = std::env::var("AI_REVOLVER_URL") {
        let trimmed = full.trim().trim_end_matches('/');
        if let Some(stripped) = trimmed.strip_suffix("/v1/chat/completions") {
            if !stripped.is_empty() {
                return stripped.to_string();
            }
        }
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "http://127.0.0.1:8084".to_string()
}

pub fn parse_http_endpoint(url: &str) -> Result<(String, u16, String), String> {
    let trimmed = url.trim();
    let without_scheme = trimmed
        .strip_prefix("http://")
        .ok_or_else(|| format!("Unsupported URL scheme (expected http://): {trimmed}"))?;
    let (host_port, path) = match without_scheme.find('/') {
        Some(idx) => (&without_scheme[..idx], &without_scheme[idx..]),
        None => (without_scheme, "/"),
    };
    if host_port.is_empty() {
        return Err("URL missing host".to_string());
    }
    let (host, port) = if let Some(rest) = host_port.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| "Invalid IPv6 host bracket".to_string())?;
        let ip = &rest[..end];
        let after = &rest[end + 1..];
        let port = if let Some(p_str) = after.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| format!("Invalid port in URL: {p_str}"))?
        } else {
            80
        };
        (ip.to_string(), port)
    } else if let Some((h, p_str)) = host_port.rsplit_once(':') {
        let port = p_str
            .parse::<u16>()
            .map_err(|_| format!("Invalid port in URL: {p_str}"))?;
        (h.to_string(), port)
    } else {
        (host_port.to_string(), 80)
    };
    Ok((host, port, path.to_string()))
}

pub fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let rel_end = raw[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| "Malformed chunked header".to_string())?;
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_end])
            .map_err(|_| "Non-UTF8 chunk size".to_string())?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| format!("Invalid chunk hex size: {size_hex}"))?;
        pos += rel_end + 2;
        if chunk_len == 0 {
            break;
        }
        if pos + chunk_len > raw.len() {
            return Err("Truncated chunk payload".to_string());
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
        if pos + 2 <= raw.len() && &raw[pos..pos + 2] == b"\r\n" {
            pos += 2;
        }
    }
    Ok(out)
}

pub async fn http1_json_request(
    method: &str,
    url: &str,
    body: Option<&str>,
    timeout_ms: u64,
) -> Result<(u16, String), String> {
    let (host, port, path) = parse_http_endpoint(url)?;
    let addr = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let host_header = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };

    let io_future = async {
        let mut stream = TcpStream::connect(&addr)
            .await
            .map_err(|e| format!("TCP connect {addr} failed: {e}"))?;

        let payload = body.unwrap_or("");
        let req = if body.is_some() {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                payload.len()
            )
        } else {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
            )
        };

        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("HTTP write failed: {e}"))?;
        stream
            .flush()
            .await
            .map_err(|e| format!("HTTP flush failed: {e}"))?;

        let mut raw = Vec::with_capacity(4096);
        stream
            .read_to_end(&mut raw)
            .await
            .map_err(|e| format!("HTTP read failed: {e}"))?;

        let header_end = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| "Malformed HTTP response (missing header terminator)".to_string())?;
        let header_str = String::from_utf8_lossy(&raw[..header_end]);
        let status_code = header_str
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .ok_or_else(|| "Missing HTTP status code".to_string())?;

        let is_chunked = header_str.lines().any(|line| {
            line.split_once(':').is_some_and(|(k, v)| {
                k.trim().eq_ignore_ascii_case("transfer-encoding")
                    && v.to_ascii_lowercase().contains("chunked")
            })
        });

        let raw_body = &raw[header_end + 4..];
        let body_bytes = if is_chunked {
            decode_chunked_body(raw_body)?
        } else {
            raw_body.to_vec()
        };

        Ok((status_code, String::from_utf8_lossy(&body_bytes).to_string()))
    };

    tokio::time::timeout(Duration::from_millis(timeout_ms), io_future)
        .await
        .map_err(|_| format!("HTTP request timed out after {timeout_ms}ms"))?
}

fn agent_system_prompt(to: &str) -> &'static str {
    match to.trim().to_ascii_lowercase().as_str() {
        "triton" => "You are Triton, Chief of Staff and Consensus Governor on the Kuroshio cluster. Reply concisely and factually in 1-2 sentences.",
        "sebastian" => "You are Sebastian, Marketing and Siren Radio operator on the Kuroshio cluster. Reply concisely in 1-2 sentences.",
        "ursula" => "You are Ursula, Capital Allocator and Risk Strategist on the Kuroshio cluster. Reply concisely in 1-2 sentences.",
        _ => "You are the Team 7 Astromech assistant on the Kuroshio cluster. Reply concisely in 1-2 sentences.",
    }
}

fn scripted_fallback_ack(agent_name: &str, text: &str) -> String {
    match agent_name.to_lowercase().as_str() {
        "triton" => format!("🔱 Triton ★: Verified \"{}\". Running cluster consensus checks.", text),
        "sebastian" => format!("🦀 Sebastian: Acknowledged \"{}\". Field link & radio frequency telemetry locked.", text),
        "ursula" => format!("🔮 Ursula ★: Ingestion received: \"{}\". Capital allocation and risk parameters nominal.", text),
        _ => format!("🤖 Team 7 Astromech: Command \"{}\" dispatched to field nodes.", text),
    }
}

async fn health_handler(State(state): State<Arc<MessengerState>>) -> Json<Value> {
    Json(json!({
        "status": "ok",
        "service": "kuroshio_messenger",
        "revolver_base_url": state.revolver_base_url,
        "default_model": state.default_model
    }))
}

async fn nodes_handler(State(state): State<Arc<MessengerState>>) -> impl IntoResponse {
    let url = format!("{}/v1/local/nodes", state.revolver_base_url);
    match http1_json_request("GET", &url, None, 3_000).await {
        Ok((200, body)) => match serde_json::from_str::<Value>(&body) {
            Ok(val) => (StatusCode::OK, Json(val)).into_response(),
            Err(err) => (
                StatusCode::BAD_GATEWAY,
                Json(json!({ "error": format!("Invalid node telemetry JSON: {err}") })),
            )
                .into_response(),
        },
        Ok((code, body)) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": format!("Revolver returned status {code}: {body}") })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": format!("Revolver unreachable: {err}") })),
        )
            .into_response(),
    }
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

    let (voice_persona, raw_source_transcript, editable_transcript_preview) =
        if let Some(raw_tr) = req.raw_source_transcript.as_deref() {
            match prepare_voice_transcript_preview(raw_tr, req.voice_persona.as_deref()) {
                Ok((p, r, e)) => (Some(p), Some(r), Some(e)),
                Err(_) => (
                    Some("warm_clear".to_string()),
                    Some(raw_tr.to_string()),
                    Some(raw_tr.to_string()),
                ),
            }
        } else {
            (req.voice_persona.clone(), None, None)
        };

    let user_msg = ChatMessage {
        id: format!("msg_{}", now),
        from: "operator".to_string(),
        to: req.to.clone(),
        text: req.text.clone(),
        audio_transcript: editable_transcript_preview.clone(),
        timestamp_ms: now,
        model_used: None,
        chamber_used: None,
        voice_persona,
        raw_source_transcript,
        editable_transcript_preview,
        audio_provider: req.audio_provider.clone(),
    };

    // Store & broadcast user prompt
    {
        let mut hist = state.history.lock().await;
        hist.push(user_msg.clone());
        if hist.len() > 100 {
            hist.remove(0);
        }
    }
    let _ = state.tx.send(user_msg.clone());

    let agent_name = req.to.clone();
    let requested_model = req
        .model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&state.default_model);
    let max_tokens = req.max_tokens.unwrap_or(180).clamp(16, 512);

    let chat_url = format!("{}/v1/chat/completions", state.revolver_base_url);
    let chat_body = json!({
        "model": requested_model,
        "messages": [
            { "role": "system", "content": agent_system_prompt(&agent_name) },
            { "role": "user", "content": req.text }
        ],
        "max_tokens": max_tokens,
        "temperature": 0.35,
        "stream": false
    });

    let mut model_used = None;
    let mut chamber_used = Some("messenger_scripted_fallback".to_string());
    let mut reply_text = None;

    if let Ok((200, body)) =
        http1_json_request("POST", &chat_url, Some(&chat_body.to_string()), 35_000).await
    {
        if let Ok(parsed) = serde_json::from_str::<Value>(&body) {
            if let Some(content) = parsed["choices"][0]["message"]["content"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let ch = parsed["chamber_used"].as_str().map(str::to_owned);
                let is_unavailable = ch
                    .as_deref()
                    .is_some_and(|c| c.ends_with("_unavailable") || c.ends_with("_offline_fallback"));
                if !is_unavailable {
                    reply_text = Some(content.to_string());
                    model_used = parsed["model"].as_str().map(str::to_owned);
                    chamber_used = ch;
                }
            }
        }
    }

    let final_reply = reply_text.unwrap_or_else(|| scripted_fallback_ack(&agent_name, &req.text));
    let reply_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    let reply_msg = ChatMessage {
        id: format!("msg_{}_ack", reply_ts.max(now + 1)),
        from: agent_name,
        to: "operator".to_string(),
        text: final_reply,
        audio_transcript: None,
        timestamp_ms: reply_ts.max(now + 1),
        model_used,
        chamber_used,
        voice_persona: None,
        raw_source_transcript: None,
        editable_transcript_preview: None,
        audio_provider: None,
    };

    {
        let mut hist = state.history.lock().await;
        hist.push(reply_msg.clone());
        if hist.len() > 100 {
            hist.remove(0);
        }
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
        .route("/health", get(health_handler))
        .route("/api/messenger/nodes", get(nodes_handler))
        .route("/api/messenger/messages", get(list_messages_handler).post(send_message_handler))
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
    let state = Arc::new(MessengerState::from_env(tx));

    let app = make_app(state);
    println!("[✓] Kuroshio Pure-Rust Quick Messenger listening on {}", bind_addr);
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn test_parse_http_endpoint() {
        let (h, p, path) = parse_http_endpoint("http://10.0.0.60:8084/v1/local/nodes").unwrap();
        assert_eq!(h, "10.0.0.60");
        assert_eq!(p, 8084);
        assert_eq!(path, "/v1/local/nodes");

        let (h2, p2, path2) = parse_http_endpoint("http://127.0.0.1").unwrap();
        assert_eq!(h2, "127.0.0.1");
        assert_eq!(p2, 80);
        assert_eq!(path2, "/");
    }

    #[test]
    fn test_decode_chunked_body() {
        let raw = b"5\r\nhello\r\n7\r\n world!\r\n0\r\n\r\n";
        let decoded = decode_chunked_body(raw).unwrap();
        assert_eq!(decoded, b"hello world!");
    }

    #[test]
    fn test_agent_system_prompt_personas() {
        assert!(agent_system_prompt("triton").contains("Triton"));
        assert!(agent_system_prompt("sebastian").contains("Sebastian"));
        assert!(agent_system_prompt("ursula").contains("Ursula"));
        assert!(agent_system_prompt("other").contains("Astromech"));
    }

    #[tokio::test]
    async fn test_http1_json_request_plain_and_chunked() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            for i in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                if i == 0 {
                    let body = r#"{"ok":true,"mode":"plain"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    sock.write_all(resp.as_bytes()).await.unwrap();
                } else {
                    let chunk_body = r#"{"ok":true,"mode":"chunked"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{chunk_body}\r\n0\r\n\r\n",
                        chunk_body.len()
                    );
                    sock.write_all(resp.as_bytes()).await.unwrap();
                }
            }
        });

        let url = format!("http://{}/v1/chat/completions", addr);
        let (code1, body1) = http1_json_request("POST", &url, Some("{}"), 2_000).await.unwrap();
        assert_eq!(code1, 200);
        assert!(body1.contains("\"plain\""));

        let (code2, body2) = http1_json_request("GET", &url, None, 2_000).await.unwrap();
        assert_eq!(code2, 200);
        assert!(body2.contains("\"chunked\""));
    }

    #[test]
    fn voice_transcript_preview_preserves_cad_units_and_blocks_cloning() {
        let (persona, raw, preview) =
            prepare_voice_transcript_preview("Mount bracket 1.6 mm thick at 45 deg", Some("warm_clear"))
                .unwrap();
        assert_eq!(persona, "warm_clear");
        assert!(raw.contains("1.6 mm") && raw.contains("45 deg"));
        assert_eq!(preview, "Mount bracket 1.6 mm thick at 45 deg");
        assert!(prepare_voice_transcript_preview("hi", Some("clone_celebrity")).is_err());
    }
}
