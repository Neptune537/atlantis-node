//! # Atlantis Read-Only Signed Sonar Telemetry (`atlantis_sonar`, Pure Rust)
//!
//! Replaces legacy Python `siren-radio/radio_streamer/sonar_telemetry.py`:
//! - Binds `127.0.0.1:8086` (override via `SONAR_BIND`)
//! - Loads/generates persistent 32-byte Ed25519 seed (`ed25519.key`, mode 0600)
//! - Writes public key manifest `sonar-config.json` in `SONAR_STATE_DIR`
//! - Enforces origin allowlist & `Sec-WebSocket-Protocol: sonar.v1` on `/ws/sonar`
//! - Periodically queries `127.0.0.1:8082/api/status` and broadcasts Ed25519-signed
//!   `MESH_SIGNAL` telemetry envelopes on `gyre:sonar:tactical` & `gyre:telemetry:gods_eye`

use axum::{
    extract::{
        ws::{CloseFrame, Message, WebSocket},
        State, WebSocketUpgrade,
    },
    http::{header, HeaderMap, StatusCode},
    response::IntoResponse,
    routing::get,
    Json, Router,
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::process::Command;
use tokio::sync::{mpsc, RwLock};
use tower_http::cors::CorsLayer;
use tracing::{info, warn};

const DID: &str = "did:atlantis:seed-radio";
const MAX_CLIENTS: usize = 64;

const ALLOWED_ORIGINS: &[&str] = &[
    "https://heavenlysent-680ac.web.app",
    "https://heavenlysent-680ac.firebaseapp.com",
    "https://heavenlysent-lite-680ac.web.app",
    "https://heavenlysent-lite-680ac.firebaseapp.com",
    "https://tr7n7t7.com",
    "https://www.tr7n7t7.com",
    "https://heavenlybound-lite.pages.dev",
    "https://play.tr7n7t7.com",
    "https://lite.tr7n7t7.com",
    "https://office.tr7n7t7.com",
];

struct ClientEntry {
    tx: mpsc::Sender<String>,
    topics: HashSet<String>,
}

struct SonarState {
    signing_key: SigningKey,
    clients: RwLock<HashMap<usize, ClientEntry>>,
    next_id: AtomicUsize,
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{:02x}", b);
    }
    s
}

fn random_32_bytes() -> [u8; 32] {
    let mut seed = [0u8; 32];
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        if f.read_exact(&mut seed).is_ok() {
            return seed;
        }
    }
    let a = uuid::Uuid::new_v4();
    let b = uuid::Uuid::new_v4();
    seed[..16].copy_from_slice(a.as_bytes());
    seed[16..].copy_from_slice(b.as_bytes());
    seed
}

fn load_identity(dir: &Path) -> Result<SigningKey, Box<dyn std::error::Error>> {
    fs::create_dir_all(dir)?;
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    let key_path = dir.join("ed25519.key");
    let raw = if key_path.exists() {
        fs::read(&key_path)?
    } else {
        let seed = random_32_bytes();
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&key_path)?;
        f.write_all(&seed)?;
        seed.to_vec()
    };
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| "ed25519.key must be exactly 32 raw key bytes")?;
    Ok(SigningKey::from_bytes(&arr))
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn sign_mesh_signal(
    key: &SigningKey,
    id: String,
    observed_ms: u64,
    node_tier: &str,
    entity: Value,
) -> Value {
    let message_val = json!({
        "source_did": DID,
        "observed_at_unix_ms": observed_ms,
        "entity": entity,
    });
    let message = message_val.to_string();
    let sig = key.sign(message.as_bytes());
    json!({
        "id": id,
        "did": DID,
        "eventType": "MESH_SIGNAL",
        "payload": {
            "node_tier": node_tier,
            "message": message,
        },
        "signature": hex_encode(&sig.to_bytes()),
        "timestamp": observed_ms / 1000,
    })
}

fn build_signed_station_event(status: &Value, key: &SigningKey, now_ms: u64) -> Option<Value> {
    if status.get("live").and_then(|v| v.as_bool()) != Some(true)
        || status.get("status").and_then(|v| v.as_str()) != Some("online")
    {
        return None;
    }
    let measured = status.get("last_chunk_timestamp")?.as_f64()?;
    let now_s = (now_ms as f64) / 1000.0;
    let delta = now_s - measured;
    if !(0.0..15.0).contains(&delta) {
        return None;
    }
    let obs_ms = (measured * 1000.0) as u64;
    let daughter = status
        .get("active_daughter")
        .and_then(|d| {
            d.get("name")
                .and_then(|n| n.as_str())
                .or_else(|| d.as_str())
        })
        .unwrap_or("");
    let active_op: String = daughter.chars().take(120).collect();

    let entity = json!({
        "entity_id": "seven-daughters",
        "callsign": "Atlantis · Seven Daughters radio",
        "layer": "SdrSirenRadio",
        "geo": { "lat_deg": 29.614699, "lon_deg": -95.19318, "alt_meters": 0.0 },
        "ecef": [0.0, 0.0, 0.0],
        "heading_deg": 0.0,
        "pitch_deg": 0.0,
        "speed_mps": 0.0,
        "telemetry": {
            "SdrRadioStation": {
                "frequency_mhz": 0.0,
                "modulation": "HTTPS MP3",
                "active_daughter_or_op": active_op,
                "sabine_rt60_sec": 0.0
            }
        },
        "attached_bounty_cyan": 0.0,
        "claimed_by_guild_did": Value::Null,
    });
    Some(sign_mesh_signal(
        key,
        format!("seed-radio-{}", obs_ms),
        obs_ms,
        "Epipelagic",
        entity,
    ))
}

fn build_signed_trading_event(key: &SigningKey, now_ms: u64) -> Value {
    let entity = json!({
        "entity_id": "solana-charter-trading",
        "callsign": "Team 7 · Solana Quantum Escrow",
        "layer": "VrGuildMarketplace",
        "geo": { "lat_deg": 35.6595, "lon_deg": 139.7005, "alt_meters": 35.0 },
        "ecef": [0.0, 0.0, 0.0],
        "heading_deg": 90.0,
        "pitch_deg": 0.0,
        "speed_mps": 0.0,
        "telemetry": {
            "VrGuildContract": {
                "guild_did": "did:atlantis:guild-house-tide",
                "guild_house": "House Tide (Olympus Seed)",
                "contract_type": "Solana Jupiter Momentum Arbitrage & Escrow",
                "reward_cyan": 2500.0,
                "coral_escrow_locked": true,
                "min_poh_score": 0.65,
                "webxr_store_url": "https://heavenlysent-680ac.web.app/store/house-tide-escrow?mode=vr"
            }
        },
        "attached_bounty_cyan": 2500.0,
        "claimed_by_guild_did": "did:atlantis:charter-trader-solana"
    });
    sign_mesh_signal(
        key,
        format!("guild-solana-{}", now_ms),
        now_ms,
        "Abyssal",
        entity,
    )
}

async fn curl_json(url: &str) -> Option<Value> {
    let out = Command::new("curl")
        .args(["-sf", "--max-time", "3", url])
        .output()
        .await
        .ok()?;
    if !out.status.success() {
        return None;
    }
    serde_json::from_slice(&out.stdout).ok()
}

async fn broadcast_event(state: &Arc<SonarState>, event: Value) {
    let guards: Vec<(mpsc::Sender<String>, String)> = {
        let map = state.clients.read().await;
        map.values()
            .filter_map(|c| {
                let topic = if c.topics.contains("gyre:sonar:tactical") {
                    "gyre:sonar:tactical"
                } else if c.topics.contains("gyre:telemetry:gods_eye") {
                    "gyre:telemetry:gods_eye"
                } else {
                    return None;
                };
                let frame = json!({
                    "action": "publish",
                    "topic": topic,
                    "event": event,
                })
                .to_string();
                Some((c.tx.clone(), frame))
            })
            .collect()
    };
    for (tx, frame) in guards {
        let _ = tx.try_send(frame);
    }
}

async fn telemetry_loop(state: Arc<SonarState>) {
    let radio_status_url = std::env::var("RADIO_STATUS_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:8082/api/status".to_string());
    let mut ticker = tokio::time::interval(Duration::from_secs(5));

    loop {
        ticker.tick().await;
        let now_ms = now_unix_ms();

        if let Some(status) = curl_json(&radio_status_url).await {
            if let Some(ev) = build_signed_station_event(&status, &state.signing_key, now_ms) {
                broadcast_event(&state, ev).await;
            }
        }

        let trading_ev = build_signed_trading_event(&state.signing_key, now_ms);
        broadcast_event(&state, trading_ev).await;
    }
}

async fn health_handler() -> Json<Value> {
    Json(json!({
        "status": "ok",
        "service": "atlantis_sonar",
        "did": DID
    }))
}

async fn sonar_ws_handler(
    ws: WebSocketUpgrade,
    headers: HeaderMap,
    State(state): State<Arc<SonarState>>,
) -> impl IntoResponse {
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let origin_ok = ALLOWED_ORIGINS.contains(&origin);

    let protocols_hdr = headers
        .get("sec-websocket-protocol")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let proto_ok = protocols_hdr
        .split(',')
        .map(str::trim)
        .any(|p| p == "sonar.v1");

    if !origin_ok || !proto_ok {
        return StatusCode::FORBIDDEN.into_response();
    }

    if state.clients.read().await.len() >= MAX_CLIENTS {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }

    ws.protocols(["sonar.v1"])
        .max_message_size(4096)
        .on_upgrade(move |socket| handle_sonar_socket(socket, state))
}

async fn handle_sonar_socket(mut socket: WebSocket, state: Arc<SonarState>) {
    let client_id = state.next_id.fetch_add(1, Ordering::Relaxed);
    let (tx, mut rx) = mpsc::channel::<String>(32);

    {
        let mut map = state.clients.write().await;
        map.insert(
            client_id,
            ClientEntry {
                tx,
                topics: HashSet::new(),
            },
        );
    }

    loop {
        tokio::select! {
            Some(msg) = rx.recv() => {
                if socket.send(Message::Text(msg)).await.is_err() {
                    break;
                }
            }
            incoming = socket.recv() => {
                let Some(Ok(frame)) = incoming else {
                    break;
                };
                match frame {
                    Message::Text(text) => {
                        let Ok(val) = serde_json::from_str::<Value>(&text) else {
                            let _ = socket.send(Message::Close(Some(CloseFrame { code: 1008, reason: "Invalid subscription".into() }))).await;
                            break;
                        };
                        let topic = val.get("topic").and_then(|t| t.as_str()).unwrap_or("");
                        if topic != "gyre:sonar:tactical" && topic != "gyre:telemetry:gods_eye" {
                            let _ = socket.send(Message::Close(Some(CloseFrame { code: 1008, reason: "Topic denied".into() }))).await;
                            break;
                        }
                        match val.get("action").and_then(|a| a.as_str()).unwrap_or("") {
                            "subscribe" => {
                                if let Some(entry) = state.clients.write().await.get_mut(&client_id) {
                                    entry.topics.insert(topic.to_string());
                                }
                            }
                            "unsubscribe" => {
                                if let Some(entry) = state.clients.write().await.get_mut(&client_id) {
                                    entry.topics.remove(topic);
                                }
                            }
                            _ => {
                                let _ = socket.send(Message::Close(Some(CloseFrame { code: 1008, reason: "Read-only feed".into() }))).await;
                                break;
                            }
                        }
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
        }
    }

    state.clients.write().await.remove(&client_id);
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();

    let state_dir = std::env::var("SONAR_STATE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            let home = std::env::var("HOME").unwrap_or_else(|_| "/home/zero".to_string());
            PathBuf::from(home).join(".local/state/atlantis-sonar")
        });

    let signing_key = load_identity(&state_dir)?;
    let pub_hex = hex_encode(&signing_key.verifying_key().to_bytes());
    let config_json = serde_json::to_string_pretty(&json!({
        "endpoints": ["wss://radio.tr7n7t7.com/ws/sonar"],
        "publisher_keys": {
            (DID): pub_hex
        },
        "public_read_only": true
    }))?;
    fs::write(state_dir.join("sonar-config.json"), config_json)?;

    let state = Arc::new(SonarState {
        signing_key,
        clients: RwLock::new(HashMap::new()),
        next_id: AtomicUsize::new(1),
    });

    tokio::spawn(telemetry_loop(Arc::clone(&state)));

    let app = Router::new()
        .route("/health", get(health_handler))
        .route("/ws/sonar", get(sonar_ws_handler))
        .layer(CorsLayer::permissive())
        .with_state(state);

    let bind_addr = std::env::var("SONAR_BIND").unwrap_or_else(|_| "127.0.0.1:8086".to_string());
    info!(
        "Atlantis Signed Sonar Telemetry (Pure Rust) listening on http://{}",
        bind_addr
    );
    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
    axum::serve(listener, app).await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_signed_station_event_requires_fresh_online_status() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let now_ms = 1_795_902_219_509u64;
        let valid_status = json!({
            "status": "online",
            "live": true,
            "last_chunk_timestamp": 1_795_902_219.0,
            "active_daughter": { "name": "Asterope" }
        });
        let ev =
            build_signed_station_event(&valid_status, &key, now_ms).expect("fresh status signs");
        assert_eq!(ev["did"], DID);
        assert!(ev["signature"].as_str().unwrap().len() == 128);

        let stale_status = json!({
            "status": "online",
            "live": true,
            "last_chunk_timestamp": 1_795_902_100.0
        });
        assert!(build_signed_station_event(&stale_status, &key, now_ms).is_none());
    }
}
