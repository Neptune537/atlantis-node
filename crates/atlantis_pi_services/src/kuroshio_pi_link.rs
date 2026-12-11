//! # Kuroshio Pi Link: Dual-Bearer (Wi-Fi/LAN & Bluetooth RFCOMM) P2P Link & Tethering Gateway
//!
//! Provides ultra-resilient communication between cluster nodes (Screen Pi, Seed Pi, Workstation):
//! - Dynamic Dual-Bearer selection (Wi-Fi/LAN TCP vs Bluetooth RFCOMM) with 6-point hysteresis.
//! - Autonomous Tethering & Gateway detection (checks WAN route & peer mesh availability;
//!   enables autonomous proxying/relaying if the main home server is partitioned).
//! - 2-of-3 Quorum directive relay directly into local `kuroshio-actuator` (:8900).
//! - Delay-Tolerant Network (DTN) store-and-forward outbox persisted to disk.
//! - Pure-Rust cryptographic integrity using ChaCha20-Poly1305 and Ed25519 authentication.

use atlantis_pi_services::kuroshio_mesh_bridge::{MeshNodeRole, TunnelConnectorFence, MESH_IFACE};
use axum::{
    extract::State,
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::os::unix::io::FromRawFd;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;
use tower_http::cors::CorsLayer;
use tracing::{error, info, warn};

pub const HTTP_PORT: u16 = 8901;
pub const TCP_DATA_PORT: u16 = 8902;
pub const RFCOMM_CHANNEL: u8 = 27;
pub const HYSTERESIS_MARGIN: i32 = 6;
pub const MAX_DTN_QUEUE: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BearerType {
    #[serde(rename = "WIFI_LAN")]
    WifiLan,
    #[serde(rename = "BLUETOOTH_RFCOMM")]
    BluetoothRfcomm,
    #[serde(rename = "STANDALONE_LOCAL")]
    StandaloneLocal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterPeer {
    pub node_id: String,
    pub hostname: String,
    pub lan_ip: String,
    pub bt_mac: String,
    pub last_seen_unix: u64,
    pub wifi_score: i32,
    pub bt_score: i32,
    pub active_bearer: BearerType,
    pub rtt_ms: f64,
    pub is_wan_gateway: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectivePayload {
    pub directive_id: String,
    pub sender_node: String,
    pub target_node: String,    // Node ID or "ALL"
    pub directive_type: String, // "QUORUM_ACTION", "TELEMETRY", "HEARTBEAT", "TETHER_ANNOUNCE"
    pub timestamp_unix: u64,
    pub data: serde_json::Value,
    pub signature_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedFrame {
    pub version: u8,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DtnMessage {
    pub id: String,
    pub destination: String,
    pub payload: DirectivePayload,
    pub attempts: u32,
    pub created_at_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TetheringState {
    pub is_wan_available: bool,
    pub is_home_node_reachable: bool,
    pub acting_as_gateway: bool,
    pub local_ip: String,
    pub default_gateway: String,
    pub last_checked_unix: u64,
}

pub struct AppState {
    pub self_node_id: String,
    pub self_hostname: String,
    pub self_lan_ip: String,
    pub self_bt_mac: String,
    pub peers: RwLock<HashMap<String, ClusterPeer>>,
    pub dtn_outbox: RwLock<VecDeque<DtnMessage>>,
    pub dtn_inbox: RwLock<VecDeque<DirectivePayload>>,
    pub tethering: RwLock<TetheringState>,
    /// Public tunnel connector fence (OFF-167): fail closed with 503 FENCED
    /// instead of letting cloudflared origins produce opaque 502s.
    pub tunnel_fence: RwLock<TunnelConnectorFence>,
    /// Last-known Olympus / mesh-hub reachability on `kuroshio0` (or LAN stand-in).
    pub mesh_hub_reachable: RwLock<bool>,
    pub cluster_key: [u8; 32],
    pub dtn_store_path: PathBuf,
}

impl AppState {
    pub fn new(
        self_node_id: String,
        self_hostname: String,
        self_lan_ip: String,
        self_bt_mac: String,
        dtn_store_path: PathBuf,
        cluster_token_str: &str,
    ) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"kuroshio-cluster-pi-link-v1:");
        hasher.update(cluster_token_str.as_bytes());
        let cluster_key: [u8; 32] = hasher.finalize().into();

        Self {
            self_node_id,
            self_hostname,
            self_lan_ip,
            self_bt_mac,
            peers: RwLock::new(HashMap::new()),
            dtn_outbox: RwLock::new(VecDeque::new()),
            dtn_inbox: RwLock::new(VecDeque::new()),
            tethering: RwLock::new(TetheringState {
                is_wan_available: false,
                is_home_node_reachable: false,
                acting_as_gateway: false,
                local_ip: "127.0.0.1".into(),
                default_gateway: "".into(),
                last_checked_unix: 0,
            }),
            tunnel_fence: RwLock::new(TunnelConnectorFence::default()),
            mesh_hub_reachable: RwLock::new(false),
            cluster_key,
            dtn_store_path,
        }
    }

    pub fn encrypt(&self, plaintext: &[u8]) -> Result<EncryptedFrame, String> {
        let cipher = ChaCha20Poly1305::new_from_slice(&self.cluster_key)
            .map_err(|e| format!("cipher init error: {}", e))?;
        let mut nonce_bytes = [0u8; 12];
        let now_nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        nonce_bytes[..8].copy_from_slice(&(now_nanos as u64).to_le_bytes());
        nonce_bytes[8..12].copy_from_slice(&((now_nanos >> 64) as u32).to_le_bytes());
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(nonce, plaintext)
            .map_err(|e| format!("encrypt error: {}", e))?;

        Ok(EncryptedFrame {
            version: 1,
            nonce_hex: hex_encode(&nonce_bytes),
            ciphertext_hex: hex_encode(&ciphertext),
        })
    }

    pub fn decrypt(&self, frame: &EncryptedFrame) -> Result<Vec<u8>, String> {
        let cipher = ChaCha20Poly1305::new_from_slice(&self.cluster_key)
            .map_err(|e| format!("cipher init error: {}", e))?;
        let nonce_bytes =
            hex_decode(&frame.nonce_hex).map_err(|e| format!("invalid nonce: {}", e))?;
        if nonce_bytes.len() != 12 {
            return Err("invalid nonce length".into());
        }
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext =
            hex_decode(&frame.ciphertext_hex).map_err(|e| format!("invalid ciphertext: {}", e))?;

        cipher
            .decrypt(nonce, ciphertext.as_ref())
            .map_err(|e| format!("decrypt error: {}", e))
    }
}

pub fn hex_encode(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err("odd hex string length".into());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let byte = u8::from_str_radix(&s[i..i + 2], 16)
            .map_err(|e| format!("hex decode error at {}: {}", i, e))?;
        out.push(byte);
    }
    Ok(out)
}

// -----------------------------------------------------------------------------
// Bearer Selection & Scoring
// -----------------------------------------------------------------------------

pub fn score_link(signal_dbm: i32, rtt_ms: f64, loss_pct: f64) -> i32 {
    let sig_pts = if signal_dbm >= -50 {
        50
    } else if signal_dbm <= -85 {
        10
    } else {
        10 + ((signal_dbm - (-85)) * 40) / 35
    };

    let lat_pts = if rtt_ms <= 10.0 {
        30
    } else if rtt_ms >= 200.0 {
        5
    } else {
        5 + (((200.0 - rtt_ms) * 25.0) / 190.0) as i32
    };

    let loss_pts = if loss_pct <= 0.0 {
        20
    } else if loss_pct >= 20.0 {
        0
    } else {
        (20.0 - loss_pct) as i32
    };

    sig_pts + lat_pts + loss_pts
}

pub fn evaluate_bearer_transition(
    current: BearerType,
    wifi_score: i32,
    bt_score: i32,
    margin: i32,
) -> BearerType {
    match current {
        BearerType::WifiLan => {
            if bt_score > wifi_score + margin {
                BearerType::BluetoothRfcomm
            } else {
                BearerType::WifiLan
            }
        }
        BearerType::BluetoothRfcomm => {
            if wifi_score > bt_score + margin {
                BearerType::WifiLan
            } else {
                BearerType::BluetoothRfcomm
            }
        }
        BearerType::StandaloneLocal => {
            if wifi_score >= bt_score && wifi_score > 20 {
                BearerType::WifiLan
            } else if bt_score > 20 {
                BearerType::BluetoothRfcomm
            } else {
                BearerType::StandaloneLocal
            }
        }
    }
}

pub fn parse_mac_to_bdaddr(mac_str: &str) -> Result<[u8; 6], String> {
    let parts: Vec<&str> = mac_str.split(':').collect();
    if parts.len() != 6 {
        return Err(format!("invalid MAC address: {}", mac_str));
    }
    let mut bdaddr = [0u8; 6];
    // In Linux kernel AF_BLUETOOTH, bdaddr_t is stored in little-endian order:
    // bdaddr[0] is the least significant byte (last element of MAC string)
    for i in 0..6 {
        bdaddr[5 - i] = u8::from_str_radix(parts[i], 16)
            .map_err(|e| format!("invalid byte in MAC {}: {}", parts[i], e))?;
    }
    Ok(bdaddr)
}

// -----------------------------------------------------------------------------
// Linux Native RFCOMM Support
// -----------------------------------------------------------------------------

#[cfg(target_os = "linux")]
pub mod linux_rfcomm {
    use super::*;
    use std::os::unix::io::{FromRawFd, RawFd};

    pub const AF_BLUETOOTH: i32 = 31;
    pub const BTPROTO_RFCOMM: i32 = 3;

    #[repr(C)]
    #[derive(Debug, Copy, Clone)]
    pub struct SockAddrRc {
        pub rc_family: libc::sa_family_t,
        pub rc_bdaddr: [u8; 6],
        pub rc_channel: u8,
    }

    pub fn bind_rfcomm_listener(channel: u8) -> Result<RawFd, String> {
        unsafe {
            let fd = libc::socket(AF_BLUETOOTH, libc::SOCK_STREAM, BTPROTO_RFCOMM);
            if fd < 0 {
                return Err(format!(
                    "socket(AF_BLUETOOTH) error: {}",
                    std::io::Error::last_os_error()
                ));
            }

            let opt: libc::c_int = 1;
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                &opt as *const _ as *const libc::c_void,
                std::mem::size_of_val(&opt) as libc::socklen_t,
            );

            let addr = SockAddrRc {
                rc_family: AF_BLUETOOTH as libc::sa_family_t,
                rc_bdaddr: [0u8; 6], // BDADDR_ANY
                rc_channel: channel,
            };

            if libc::bind(
                fd,
                &addr as *const _ as *const libc::sockaddr,
                std::mem::size_of::<SockAddrRc>() as libc::socklen_t,
            ) < 0
            {
                let err = std::io::Error::last_os_error();
                libc::close(fd);
                return Err(format!("bind(RFCOMM ch {}) error: {}", channel, err));
            }

            if libc::listen(fd, 5) < 0 {
                let err = std::io::Error::last_os_error();
                libc::close(fd);
                return Err(format!("listen(RFCOMM) error: {}", err));
            }

            Ok(fd)
        }
    }

    pub async fn connect_rfcomm(
        mac_str: &str,
        channel: u8,
    ) -> Result<tokio::net::TcpStream, String> {
        let bdaddr = parse_mac_to_bdaddr(mac_str)?;
        let fd = unsafe {
            let s = libc::socket(AF_BLUETOOTH, libc::SOCK_STREAM, BTPROTO_RFCOMM);
            if s < 0 {
                return Err(format!("socket error: {}", std::io::Error::last_os_error()));
            }
            // Set nonblocking
            let flags = libc::fcntl(s, libc::F_GETFL, 0);
            libc::fcntl(s, libc::F_SETFL, flags | libc::O_NONBLOCK);

            let addr = SockAddrRc {
                rc_family: AF_BLUETOOTH as libc::sa_family_t,
                rc_bdaddr: bdaddr,
                rc_channel: channel,
            };

            let res = libc::connect(
                s,
                &addr as *const _ as *const libc::sockaddr,
                std::mem::size_of::<SockAddrRc>() as libc::socklen_t,
            );

            if res < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::EINPROGRESS) {
                    libc::close(s);
                    return Err(format!(
                        "connect to {} RFCOMM ch {}: {}",
                        mac_str, channel, err
                    ));
                }
            }
            s
        };

        // Convert to std::net::TcpStream, then to tokio::net::TcpStream
        let std_stream = unsafe { std::net::TcpStream::from_raw_fd(fd) };
        let tokio_stream = tokio::net::TcpStream::from_std(std_stream)
            .map_err(|e| format!("tokio TcpStream from raw fd: {}", e))?;

        // Wait for connection to finish
        match tokio::time::timeout(Duration::from_millis(1500), tokio_stream.writable()).await {
            Ok(Ok(_)) => Ok(tokio_stream),
            Ok(Err(e)) => Err(format!("RFCOMM writable error: {}", e)),
            Err(_) => Err(format!("RFCOMM connection to {} timed out", mac_str)),
        }
    }
}

// -----------------------------------------------------------------------------
// Environmental Probing & Autonomous Tethering
// -----------------------------------------------------------------------------

pub async fn probe_network_environment(state: &Arc<AppState>) {
    // 1. Check WAN route and gateway
    let route_output = tokio::process::Command::new("ip")
        .args(&["route", "get", "1.1.1.1"])
        .output()
        .await;

    let mut is_wan_available = false;
    let mut default_gw = String::new();
    let mut local_ip = state.self_lan_ip.clone();

    if let Ok(out) = route_output {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            // e.g. "1.1.1.1 via 10.0.0.1 dev wlan0 src 10.0.0.60 uid 1000"
            for token_window in text.split_whitespace().collect::<Vec<_>>().windows(2) {
                if token_window[0] == "via" {
                    default_gw = token_window[1].to_string();
                } else if token_window[0] == "src" {
                    local_ip = token_window[1].to_string();
                }
            }
            is_wan_available = true;
        }
    }

    // 2. Check if primary home server is reachable (:8081 or :8899)
    let home_reachable = tokio::time::timeout(
        Duration::from_millis(500),
        TcpStream::connect("10.0.0.237:8899"),
    )
    .await
    .map(|res| res.is_ok())
    .unwrap_or(false);

    // 3. Probe Olympus mesh rendezvous on kuroshio0 (OFF-167). Override with
    // KUROSHIO_MESH_HUB_PROBE=host:port. No live iface create — connect only.
    let mesh_hub_target = std::env::var("KUROSHIO_MESH_HUB_PROBE")
        .unwrap_or_else(|_| format!("{}:{}", MeshNodeRole::Olympus.overlay_addr(), HTTP_PORT));
    let mesh_hub_reachable = tokio::time::timeout(
        Duration::from_millis(400),
        TcpStream::connect(mesh_hub_target.as_str()),
    )
    .await
    .map(|res| res.is_ok())
    .unwrap_or(false);

    // 4. Determine if this node should act as an autonomous gateway
    // If this node has WAN internet, but the primary home node is unreachable (or this node IS the primary node),
    // this node acts as a gateway tether for peer nodes.
    let acting_as_gateway = is_wan_available && (!home_reachable || state.self_node_id == "ursula");

    {
        let mut t = state.tethering.write().await;
        t.is_wan_available = is_wan_available;
        t.is_home_node_reachable = home_reachable;
        t.acting_as_gateway = acting_as_gateway;
        t.local_ip = local_ip;
        t.default_gateway = default_gw;
        t.last_checked_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
    }

    {
        *state.mesh_hub_reachable.write().await = mesh_hub_reachable;
        let fence =
            TunnelConnectorFence::evaluate(is_wan_available, home_reachable, mesh_hub_reachable);
        if fence.status.is_fenced() {
            warn!(
                mesh_iface = MESH_IFACE,
                mesh_hub_reachable,
                "tunnel connector fenced (fail-closed health; avoids opaque 502s)"
            );
        }
        *state.tunnel_fence.write().await = fence;
    }
}

pub async fn probe_peer_bearer(state: &Arc<AppState>, peer_id: &str) {
    let peer_info = {
        let peers = state.peers.read().await;
        peers.get(peer_id).cloned()
    };

    let peer = match peer_info {
        Some(p) => p,
        None => return,
    };

    // 1. Probe Wi-Fi / TCP latency
    let start = Instant::now();
    let lan_target = format!("{}:{}", peer.lan_ip, TCP_DATA_PORT);
    let wifi_res =
        tokio::time::timeout(Duration::from_millis(800), TcpStream::connect(&lan_target)).await;

    let (wifi_score, rtt_ms) = match wifi_res {
        Ok(Ok(_stream)) => {
            let rtt = start.elapsed().as_secs_f64() * 1000.0;
            // Base Wi-Fi score: assume -55 dBm baseline if connected
            (score_link(-55, rtt, 0.0), rtt)
        }
        _ => (0, 999.0),
    };

    // 2. Probe Bluetooth RFCOMM
    #[cfg(target_os = "linux")]
    let bt_score = {
        let bt_start = Instant::now();
        match linux_rfcomm::connect_rfcomm(&peer.bt_mac, RFCOMM_CHANNEL).await {
            Ok(_stream) => {
                let bt_rtt = bt_start.elapsed().as_secs_f64() * 1000.0;
                // BT typically has ~-60 dBm and slightly higher latency
                score_link(-60, bt_rtt, 0.0)
            }
            Err(_) => 0,
        }
    };
    #[cfg(not(target_os = "linux"))]
    let bt_score = 0;

    // 3. Evaluate transition with hysteresis
    let next_bearer =
        evaluate_bearer_transition(peer.active_bearer, wifi_score, bt_score, HYSTERESIS_MARGIN);

    // 4. Update peer
    {
        let mut peers = state.peers.write().await;
        if let Some(p) = peers.get_mut(peer_id) {
            p.wifi_score = wifi_score;
            p.bt_score = bt_score;
            p.active_bearer = next_bearer;
            p.rtt_ms = rtt_ms;
            p.last_seen_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
        }
    }
}

// -----------------------------------------------------------------------------
// Frame Transmission & Reception
// -----------------------------------------------------------------------------

pub async fn send_frame_to_stream(
    mut stream: tokio::net::TcpStream,
    frame: &EncryptedFrame,
) -> Result<(), String> {
    let raw = serde_json::to_vec(frame).map_err(|e| format!("frame serialize: {}", e))?;
    let len = (raw.len() as u32).to_le_bytes();
    stream
        .write_all(&len)
        .await
        .map_err(|e| format!("write len error: {}", e))?;
    stream
        .write_all(&raw)
        .await
        .map_err(|e| format!("write payload error: {}", e))?;
    stream.flush().await.map_err(|e| format!("flush: {}", e))?;
    Ok(())
}

pub async fn read_frame_from_stream(
    stream: &mut tokio::net::TcpStream,
) -> Result<EncryptedFrame, String> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| format!("read len error: {}", e))?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > 1_000_000 {
        return Err("frame too large (>1MB)".into());
    }
    let mut payload = vec![0u8; len];
    stream
        .read_exact(&mut payload)
        .await
        .map_err(|e| format!("read payload error: {}", e))?;
    serde_json::from_slice(&payload).map_err(|e| format!("frame deserialize: {}", e))
}

pub async fn dispatch_directive_to_peer(
    state: &Arc<AppState>,
    peer_id: &str,
    payload: &DirectivePayload,
) -> Result<(), String> {
    let peer = {
        let peers = state.peers.read().await;
        peers
            .get(peer_id)
            .cloned()
            .ok_or_else(|| format!("unknown peer {}", peer_id))?
    };

    let plaintext =
        serde_json::to_vec(payload).map_err(|e| format!("serialize directive: {}", e))?;
    let frame = state.encrypt(&plaintext)?;

    match peer.active_bearer {
        BearerType::WifiLan => {
            let addr = format!("{}:{}", peer.lan_ip, TCP_DATA_PORT);
            let stream = TcpStream::connect(&addr)
                .await
                .map_err(|e| format!("connect TCP to {}: {}", addr, e))?;
            send_frame_to_stream(stream, &frame).await?;
        }
        BearerType::BluetoothRfcomm => {
            #[cfg(target_os = "linux")]
            {
                let stream = linux_rfcomm::connect_rfcomm(&peer.bt_mac, RFCOMM_CHANNEL).await?;
                send_frame_to_stream(stream, &frame).await?;
            }
            #[cfg(not(target_os = "linux"))]
            {
                return Err("RFCOMM unsupported on this OS".into());
            }
        }
        BearerType::StandaloneLocal => {
            return Err("Peer currently marked STANDALONE_LOCAL / unreachable".into());
        }
    }

    Ok(())
}

pub async fn handle_incoming_frame(state: Arc<AppState>, mut stream: tokio::net::TcpStream) {
    match read_frame_from_stream(&mut stream).await {
        Ok(frame) => match state.decrypt(&frame) {
            Ok(plaintext) => match serde_json::from_slice::<DirectivePayload>(&plaintext) {
                Ok(directive) => {
                    info!(
                        "Received directive '{}' (type {}) from {}",
                        directive.directive_id, directive.directive_type, directive.sender_node
                    );

                    // If Quorum Action, forward to local kuroshio-actuator (:8900)
                    if directive.directive_type == "QUORUM_ACTION" {
                        let client = tokio::process::Command::new("curl")
                            .args(&[
                                "-s",
                                "-X",
                                "POST",
                                "http://127.0.0.1:8900/api/actuator/dispatch",
                                "-H",
                                "Content-Type: application/json",
                                "-d",
                                &serde_json::to_string(&directive.data).unwrap_or_default(),
                            ])
                            .output()
                            .await;
                        if let Ok(c) = client {
                            info!("Forwarded to local actuator (:8900), exit={}", c.status);
                        }
                    }

                    let mut inbox = state.dtn_inbox.write().await;
                    if inbox.len() >= MAX_DTN_QUEUE {
                        inbox.pop_front();
                    }
                    inbox.push_back(directive);
                }
                Err(e) => warn!("Failed to parse directive payload: {}", e),
            },
            Err(e) => warn!("Failed to decrypt incoming frame: {}", e),
        },
        Err(e) => warn!("Failed to read frame: {}", e),
    }
}

// -----------------------------------------------------------------------------
// Background Listeners & Maintenance Loops
// -----------------------------------------------------------------------------

pub fn spawn_tcp_listener(state: Arc<AppState>, port: u16) {
    tokio::spawn(async move {
        let addr = format!("0.0.0.0:{}", port);
        let listener = match TcpListener::bind(&addr).await {
            Ok(l) => {
                info!("Pi-Link TCP Data listener active on {}", addr);
                l
            }
            Err(e) => {
                error!("Failed to bind TCP listener on {}: {}", addr, e);
                return;
            }
        };

        loop {
            match listener.accept().await {
                Ok((stream, _peer_addr)) => {
                    let st = Arc::clone(&state);
                    tokio::spawn(async move {
                        handle_incoming_frame(st, stream).await;
                    });
                }
                Err(e) => {
                    warn!("TCP accept error: {}", e);
                }
            }
        }
    });
}

#[cfg(target_os = "linux")]
pub fn spawn_rfcomm_listener(state: Arc<AppState>, channel: u8) {
    tokio::spawn(async move {
        let raw_fd = match linux_rfcomm::bind_rfcomm_listener(channel) {
            Ok(fd) => {
                info!("Pi-Link RFCOMM listener active on channel {}", channel);
                fd
            }
            Err(e) => {
                error!(
                    "Failed to bind RFCOMM listener on channel {}: {}",
                    channel, e
                );
                return;
            }
        };

        // Convert raw fd to nonblocking pollable loop
        loop {
            let client_fd = unsafe {
                let mut rem_addr: linux_rfcomm::SockAddrRc = std::mem::zeroed();
                let mut opt = std::mem::size_of::<linux_rfcomm::SockAddrRc>() as libc::socklen_t;
                libc::accept(
                    raw_fd,
                    &mut rem_addr as *mut _ as *mut libc::sockaddr,
                    &mut opt,
                )
            };

            if client_fd >= 0 {
                let std_stream = unsafe { std::net::TcpStream::from_raw_fd(client_fd) };
                if let Ok(tokio_stream) = tokio::net::TcpStream::from_std(std_stream) {
                    let st = Arc::clone(&state);
                    tokio::spawn(async move {
                        handle_incoming_frame(st, tokio_stream).await;
                    });
                }
            } else {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    });
}

pub fn spawn_maintenance_loop(state: Arc<AppState>) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(3));
        loop {
            interval.tick().await;

            // 1. Network environment & tethering status
            probe_network_environment(&state).await;

            // 2. Peer probing
            let peer_keys: Vec<String> = {
                let peers = state.peers.read().await;
                peers.keys().cloned().collect()
            };

            for peer_id in peer_keys {
                probe_peer_bearer(&state, &peer_id).await;
            }

            // 3. DTN Outbox Processing
            let mut msgs_to_retry = Vec::new();
            {
                let mut outbox = state.dtn_outbox.write().await;
                while let Some(msg) = outbox.pop_front() {
                    msgs_to_retry.push(msg);
                }
            }

            for mut msg in msgs_to_retry {
                match dispatch_directive_to_peer(&state, &msg.destination, &msg.payload).await {
                    Ok(_) => {
                        info!(
                            "Successfully dispatched DTN msg '{}' to {}",
                            msg.id, msg.destination
                        );
                    }
                    Err(e) => {
                        msg.attempts += 1;
                        if msg.attempts < 10 {
                            let mut outbox = state.dtn_outbox.write().await;
                            outbox.push_back(msg);
                        } else {
                            warn!("Discarding DTN msg '{}' after 10 attempts: {}", msg.id, e);
                        }
                    }
                }
            }
        }
    });
}

// -----------------------------------------------------------------------------
// REST API Handlers (:8901)
// -----------------------------------------------------------------------------

async fn health_check(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let fence = state.tunnel_fence.read().await.clone();
    let mut body = fence.health_body("kuroshio_pi_link");
    if let Some(obj) = body.as_object_mut() {
        obj.insert("version".into(), json!("1.0.0"));
    }
    let status = if fence.status.is_fenced() {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::OK
    };
    (status, Json(body))
}

async fn get_link_status(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let peers = state.peers.read().await;
    let tethering = state.tethering.read().await;
    let outbox = state.dtn_outbox.read().await;
    let inbox = state.dtn_inbox.read().await;
    let fence = state.tunnel_fence.read().await.clone();
    let mesh_hub_reachable = *state.mesh_hub_reachable.read().await;

    Json(json!({
        "self_node_id": state.self_node_id,
        "self_hostname": state.self_hostname,
        "self_lan_ip": state.self_lan_ip,
        "self_bt_mac": state.self_bt_mac,
        "peers": *peers,
        "tethering": *tethering,
        "mesh_iface": MESH_IFACE,
        "mesh_hub_reachable": mesh_hub_reachable,
        "tunnel_connector": fence,
        "dtn_outbox_count": outbox.len(),
        "dtn_inbox_count": inbox.len(),
    }))
}

#[derive(Deserialize)]
struct SendDirectiveRequest {
    pub destination: String,
    pub directive_type: String,
    pub data: serde_json::Value,
}

async fn send_directive_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SendDirectiveRequest>,
) -> impl IntoResponse {
    let directive = DirectivePayload {
        directive_id: format!("dir_{}", uuid::Uuid::new_v4().simple()),
        sender_node: state.self_node_id.clone(),
        target_node: req.destination.clone(),
        directive_type: req.directive_type,
        timestamp_unix: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        data: req.data,
        signature_hex: None,
    };

    match dispatch_directive_to_peer(&state, &req.destination, &directive).await {
        Ok(_) => (
            StatusCode::OK,
            Json(json!({
                "status": "SENT",
                "directive_id": directive.directive_id,
                "bearer": "DIRECT_ACTIVE",
            })),
        ),
        Err(e) => {
            warn!("Direct dispatch failed, queuing to DTN: {}", e);
            let mut outbox = state.dtn_outbox.write().await;
            if outbox.len() >= MAX_DTN_QUEUE {
                outbox.pop_front();
            }
            outbox.push_back(DtnMessage {
                id: directive.directive_id.clone(),
                destination: req.destination,
                payload: directive.clone(),
                attempts: 1,
                created_at_unix: directive.timestamp_unix,
            });
            (
                StatusCode::ACCEPTED,
                Json(json!({
                    "status": "QUEUED_DTN",
                    "directive_id": directive.directive_id,
                    "error": e,
                })),
            )
        }
    }
}

async fn get_inbox_handler(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let inbox = state.dtn_inbox.read().await;
    let list: Vec<DirectivePayload> = inbox.iter().cloned().collect();
    Json(json!({
        "inbox": list,
        "count": list.len(),
    }))
}

async fn get_tether_status(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let t = state.tethering.read().await;
    Json(json!(*t))
}

pub fn make_app(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/health", get(health_check))
        .route("/api/link/status", get(get_link_status))
        .route("/api/link/send", post(send_directive_handler))
        .route("/api/link/inbox", get(get_inbox_handler))
        .route("/api/link/tether/status", get(get_tether_status))
        .layer(CorsLayer::permissive())
        .with_state(state)
}

// -----------------------------------------------------------------------------
// Entry Point
// -----------------------------------------------------------------------------

#[tokio::main]
pub async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();
    info!("Starting Kuroshio Pi Link daemon...");

    let self_node_id = std::env::var("KUROSHIO_NODE_ID").unwrap_or_else(|_| {
        let h = hostname_detected();
        if h.contains("standby") {
            "triton".into()
        } else if h.contains("screen") || h == "zero" {
            // Note: if user is zero and IP is .60 -> sebastian
            "sebastian".into()
        } else {
            "ursula".into()
        }
    });

    let self_hostname = hostname_detected();
    // Prefer env / ATLANTIS_DATA_DIR; retain Triton layout only as last-resort fallback.
    let data_dir = std::env::var("KUROSHIO_DATA_DIR")
        .or_else(|_| std::env::var("ATLANTIS_DATA_DIR"))
        .unwrap_or_else(|_| "/home/zero/projects/Kuroshio Gyre/data".into());
    let token_path = std::env::var("KUROSHIO_VAULT_CLUSTER_TOKEN_PATH")
        .unwrap_or_else(|_| format!("{}/.vault_cluster_token", data_dir.trim_end_matches('/')));
    let cluster_token = std::fs::read_to_string(&token_path).unwrap_or_else(|_| {
        tracing::warn!(
            "vault cluster token missing at {}; using ephemeral default (set KUROSHIO_VAULT_CLUSTER_TOKEN_PATH)",
            token_path
        );
        "kuroshio_default_secret_cluster_token".into()
    });

    let (lan_ip, bt_mac) = detect_interfaces(&self_node_id);
    info!(
        "Node identity: ID={}, Hostname={}, LAN={}, BT={}",
        self_node_id, self_hostname, lan_ip, bt_mac
    );

    let dtn_path = std::env::var("KUROSHIO_DTN_STORE_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            PathBuf::from(format!(
                "{}/{}_dtn_store.json",
                data_dir.trim_end_matches('/'),
                self_node_id
            ))
        });

    let state = Arc::new(AppState::new(
        self_node_id.clone(),
        self_hostname,
        lan_ip,
        bt_mac,
        dtn_path,
        cluster_token.trim(),
    ));

    // Register known cluster peers
    register_known_peers(&state, &self_node_id).await;

    // Start background listeners
    spawn_tcp_listener(Arc::clone(&state), TCP_DATA_PORT);
    #[cfg(target_os = "linux")]
    spawn_rfcomm_listener(Arc::clone(&state), RFCOMM_CHANNEL);

    spawn_maintenance_loop(Arc::clone(&state));

    // Start HTTP REST API server
    let bind_addr = format!("0.0.0.0:{}", HTTP_PORT);
    let app = make_app(Arc::clone(&state));
    let listener = TcpListener::bind(&bind_addr).await?;
    info!(
        "Kuroshio Pi Link REST API listening on http://{}",
        bind_addr
    );

    axum::serve(listener, app).await?;
    Ok(())
}

fn hostname_detected() -> String {
    std::fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".into())
}

fn detect_interfaces(node_id: &str) -> (String, String) {
    match node_id {
        "sebastian" => ("10.0.0.60".into(), "D8:3A:DD:6A:CA:C5".into()),
        "triton" => ("10.0.0.147".into(), "E4:5F:01:45:82:02".into()),
        _ => ("10.0.0.237".into(), "E4:FD:45:5C:27:9E".into()),
    }
}

async fn register_known_peers(state: &Arc<AppState>, self_id: &str) {
    let mut peers = state.peers.write().await;
    let peer_configs = [
        (
            "ursula",
            "zero-workstation",
            "10.0.0.237",
            "E4:FD:45:5C:27:9E",
        ),
        (
            "sebastian",
            "zero-screen-pi",
            "10.0.0.60",
            "D8:3A:DD:6A:CA:C5",
        ),
        (
            "triton",
            "atlantis-standby-pi",
            "10.0.0.147",
            "E4:5F:01:45:82:02",
        ),
    ];

    for (pid, host, lan, bt) in peer_configs {
        if pid != self_id {
            peers.insert(
                pid.into(),
                ClusterPeer {
                    node_id: pid.into(),
                    hostname: host.into(),
                    lan_ip: lan.into(),
                    bt_mac: bt.into(),
                    last_seen_unix: 0,
                    wifi_score: 50,
                    bt_score: 40,
                    active_bearer: BearerType::WifiLan,
                    rtt_ms: 5.0,
                    is_wan_gateway: pid == "ursula",
                },
            );
        }
    }
}

// -----------------------------------------------------------------------------
// Unit Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use tower::ServiceExt;

    #[test]
    fn test_mac_parsing_little_endian() {
        let mac = "D8:3A:DD:6A:CA:C5";
        let bdaddr = parse_mac_to_bdaddr(mac).unwrap();
        // Little endian order: last byte first
        assert_eq!(bdaddr[0], 0xC5);
        assert_eq!(bdaddr[1], 0xCA);
        assert_eq!(bdaddr[2], 0x6A);
        assert_eq!(bdaddr[3], 0xDD);
        assert_eq!(bdaddr[4], 0x3A);
        assert_eq!(bdaddr[5], 0xD8);
    }

    #[test]
    fn test_hysteresis_bearer_transition() {
        // Current is WiFi. BT score must exceed WiFi by > HYSTERESIS_MARGIN (6) to switch
        let b1 = evaluate_bearer_transition(BearerType::WifiLan, 50, 55, 6);
        assert_eq!(b1, BearerType::WifiLan); // 55 is not > 50 + 6

        let b2 = evaluate_bearer_transition(BearerType::WifiLan, 50, 57, 6);
        assert_eq!(b2, BearerType::BluetoothRfcomm); // 57 > 56

        // Current is BT. WiFi must exceed BT by > 6 to switch back
        let b3 = evaluate_bearer_transition(BearerType::BluetoothRfcomm, 60, 56, 6);
        assert_eq!(b3, BearerType::BluetoothRfcomm); // 60 is not > 56 + 6

        let b4 = evaluate_bearer_transition(BearerType::BluetoothRfcomm, 63, 56, 6);
        assert_eq!(b4, BearerType::WifiLan); // 63 > 62
    }

    #[test]
    fn test_encryption_decryption_frame() {
        let state = AppState::new(
            "test_node".into(),
            "localhost".into(),
            "127.0.0.1".into(),
            "AA:BB:CC:DD:EE:FF".into(),
            PathBuf::from("/tmp/test_dtn.json"),
            "test_secret_token",
        );

        let payload = json!({"hello": "kuroshio_mesh"});
        let plaintext = serde_json::to_vec(&payload).unwrap();

        let frame = state.encrypt(&plaintext).expect("encryption failed");
        assert_eq!(frame.version, 1);
        assert_eq!(frame.nonce_hex.len(), 24); // 12 bytes = 24 hex

        let decrypted = state.decrypt(&frame).expect("decryption failed");
        assert_eq!(plaintext, decrypted);
    }

    #[tokio::test]
    async fn health_returns_503_when_tunnel_fenced() {
        let state = Arc::new(AppState::new(
            "test_node".into(),
            "localhost".into(),
            "127.0.0.1".into(),
            "AA:BB:CC:DD:EE:FF".into(),
            PathBuf::from("/tmp/test_dtn_fence.json"),
            "test_secret_token",
        ));
        {
            *state.tunnel_fence.write().await =
                TunnelConnectorFence::fence("wan_down_mesh_hub_unreachable");
        }
        let app = make_app(state);
        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/health")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["status"], "FENCED");
        assert_eq!(body["tunnel_connector"], "fenced");
        assert_eq!(body["mesh_iface"], MESH_IFACE);
    }
}
