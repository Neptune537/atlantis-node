//! # Kuroshio Pi Link: Dual-Bearer (Wi-Fi/LAN & Bluetooth RFCOMM) P2P Link & Tethering Gateway
//!
//! Provides ultra-resilient communication between cluster nodes (Screen Pi, Seed Pi, Workstation):
//! - Dynamic Dual-Bearer selection (Wi-Fi/LAN TCP vs Bluetooth RFCOMM) with 6-point hysteresis.
//! - Autonomous Tethering & Gateway detection (checks WAN route & peer mesh availability;
//!   enables autonomous proxying/relaying if the main home server is partitioned).
//! - 2-of-3 Quorum directive relay directly into local `kuroshio-actuator` (:8900).
//! - Delay-Tolerant Network (DTN) retry outbox (currently process memory).
//! - Pure-Rust cryptographic integrity using ChaCha20-Poly1305 and Ed25519 authentication.

use axum::{
    extract::{ConnectInfo, Query, State},
    http::{HeaderMap, StatusCode},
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
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, RwLock};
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
    pub target_node: String, // Node ID or "ALL"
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
struct AgentProcessedRecord {
    id: String,
    sender_node: String,
    recipient_agent: String,
    processed_ms: u64,
    receipt_sent: bool,
    #[serde(default)]
    remote_ack: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TetheringState {
    pub is_wan_available: bool,
    pub is_home_node_reachable: bool,
    pub acting_as_gateway: bool,
    pub local_ip: String,
    pub default_gateway: String,
    pub primary_wan_gateway: String,
    pub secondary_router_gateway: String,
    pub eth0_carrier: bool,
    pub wlan0_carrier: bool,
    pub wlan0_rssi_dbm: i32,
    pub repeater_mode: String,
    pub loose_cord_failover_active: bool,
    pub last_checked_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AtlantisRouterNode {
    pub did: String,
    pub node_id: String,
    pub model: String,
    pub firmware: String,
    pub lan_ip: String,
    pub lan_mac: String,
    pub wan_ip: String,
    pub wan_mac: String,
    pub anchor_node: String,
    pub eth0_reachable: bool,
    pub wan_reachable: bool,
    pub relay_reachable: bool,
    pub eth0_rtt_ms: f64,
    pub wan_rtt_ms: f64,
    pub active_path: String,
    pub loose_cord_failover_active: bool,
    pub subnet_192_neighbors: Vec<String>,
    pub sector_geohash: String,
    pub ecef_anchor: [f64; 3],
    pub last_checked_unix: u64,
}

impl Default for AtlantisRouterNode {
    fn default() -> Self {
        Self {
            did: "did:atlantis:tenda-ac19".into(),
            node_id: "tenda_ac19".into(),
            model: "Tenda AC19 (Realtek RTL8197F MIPS 1GHz AC2100)".into(),
            firmware: "ac19_V2.0.0.0(6424)_cn".into(),
            lan_ip: "192.168.0.1".into(),
            lan_mac: "04:95:E6:55:0C:70".into(),
            wan_ip: "10.0.0.43".into(),
            wan_mac: "04:95:E6:55:0C:79".into(),
            anchor_node: "sebastian".into(),
            eth0_reachable: false,
            wan_reachable: false,
            relay_reachable: false,
            eth0_rtt_ms: 999.0,
            wan_rtt_ms: 999.0,
            active_path: "PROBING".into(),
            loose_cord_failover_active: false,
            subnet_192_neighbors: Vec::new(),
            sector_geohash: "9vk1".into(),
            ecef_anchor: [-741782.4, -5462198.1, 3198014.6],
            last_checked_unix: 0,
        }
    }
}

pub struct AppState {
    pub self_node_id: String,
    pub self_hostname: String,
    pub self_lan_ip: String,
    pub self_bt_mac: String,
    pub peers: RwLock<HashMap<String, ClusterPeer>>,
    pub dtn_outbox: RwLock<VecDeque<DtnMessage>>,
    pub dtn_inbox: RwLock<VecDeque<DirectivePayload>>,
    pub agent_inbox_lock: Mutex<()>,
    pub tethering: RwLock<TetheringState>,
    pub router_node: RwLock<AtlantisRouterNode>,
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
            agent_inbox_lock: Mutex::new(()),
            tethering: RwLock::new(TetheringState {
                is_wan_available: false,
                is_home_node_reachable: false,
                acting_as_gateway: false,
                local_ip: "127.0.0.1".into(),
                default_gateway: "".into(),
                primary_wan_gateway: "10.0.0.1".into(),
                secondary_router_gateway: "192.168.0.1".into(),
                eth0_carrier: false,
                wlan0_carrier: false,
                wlan0_rssi_dbm: -99,
                repeater_mode: "INITIALIZING".into(),
                loose_cord_failover_active: false,
                last_checked_unix: 0,
            }),
            router_node: RwLock::new(AtlantisRouterNode::default()),
            cluster_key,
            dtn_store_path,
        }
    }

    pub fn encrypt(&self, plaintext: &[u8]) -> Result<EncryptedFrame, String> {
        let cipher = ChaCha20Poly1305::new_from_slice(&self.cluster_key)
            .map_err(|e| format!("cipher init error: {}", e))?;
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(&uuid::Uuid::new_v4().as_bytes()[..12]);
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
        let nonce_bytes = hex_decode(&frame.nonce_hex)
            .map_err(|e| format!("invalid nonce: {}", e))?;
        if nonce_bytes.len() != 12 {
            return Err("invalid nonce length".into());
        }
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = hex_decode(&frame.ciphertext_hex)
            .map_err(|e| format!("invalid ciphertext: {}", e))?;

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
                return Err(format!("socket(AF_BLUETOOTH) error: {}", std::io::Error::last_os_error()));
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

    pub async fn connect_rfcomm(mac_str: &str, channel: u8) -> Result<tokio::net::TcpStream, String> {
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
                    return Err(format!("connect to {} RFCOMM ch {}: {}", mac_str, channel, err));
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
// Environmental Probing, Router Node & Autonomous Tethering
// -----------------------------------------------------------------------------

fn read_carrier(iface: &str) -> bool {
    std::fs::read_to_string(format!("/sys/class/net/{}/carrier", iface))
        .map(|s| s.trim() == "1")
        .unwrap_or(false)
}

fn read_wlan0_rssi() -> i32 {
    if let Ok(text) = std::fs::read_to_string("/proc/net/wireless") {
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("wlan0:") {
                let cols: Vec<&str> = trimmed.split_whitespace().collect();
                if let Some(level_str) = cols.get(3) {
                    if let Ok(val) = level_str.trim_end_matches('.').parse::<f64>() {
                        return val as i32;
                    }
                }
            }
        }
    }
    -99
}

fn read_192_arp_neighbors() -> Vec<String> {
    let mut neighbors = Vec::new();
    if let Ok(text) = std::fs::read_to_string("/proc/net/arp") {
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 4 {
                let ip = cols[0];
                let flags = cols[2];
                let mac = cols[3];
                if ip.starts_with("192.168.0.")
                    && flags != "0x0"
                    && mac != "00:00:00:00:00:00"
                {
                    neighbors.push(format!("{ip} ({mac})"));
                }
            }
        }
    }
    neighbors.sort();
    neighbors
}

pub fn select_router_path(
    eth0_ok: bool,
    wan_ok: bool,
    relay_ok: bool,
    is_anchor: bool,
) -> (&'static str, bool) {
    if eth0_ok {
        ("ETH0_DIRECT_192_168_0_1", false)
    } else if wan_ok {
        ("WLAN0_WISP_10_0_0_43", is_anchor)
    } else if relay_ok {
        ("PI_REPEATER_RELAY_60", is_anchor)
    } else {
        ("OFFLINE", is_anchor)
    }
}

fn extract_route_token(text: &str, key: &str) -> Option<String> {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    for pair in tokens.windows(2) {
        if pair[0] == key {
            return Some(pair[1].to_string());
        }
    }
    None
}

async fn http_get_json_simple(host: &str, port: u16, path: &str, timeout_ms: u64) -> Option<serde_json::Value> {
    let addr = format!("{}:{}", host, port);
    let mut stream = tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        TcpStream::connect(&addr),
    )
    .await
    .ok()?
    .ok()?;
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        path, addr
    );
    tokio::time::timeout(Duration::from_millis(timeout_ms), stream.write_all(req.as_bytes()))
        .await
        .ok()?
        .ok()?;
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_millis(timeout_ms), stream.read_to_end(&mut buf)).await;
    let sep = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    serde_json::from_slice(&buf[sep + 4..]).ok()
}

pub async fn probe_network_environment(state: &Arc<AppState>) {
    let eth0_carrier = read_carrier("eth0");
    let wlan0_carrier = read_carrier("wlan0");
    let wlan0_rssi_dbm = read_wlan0_rssi();

    // 1. Check WAN route & prefer 10.0.0.1 over 192.168.0.1 for primary cluster/WAN egress
    let route_10_out = tokio::process::Command::new("ip")
        .args(&["route", "get", "10.0.0.1"])
        .output()
        .await;
    let route_wan_out = tokio::process::Command::new("ip")
        .args(&["route", "get", "1.1.1.1"])
        .output()
        .await;
    let default_routes_out = tokio::process::Command::new("ip")
        .args(&["-o", "-4", "route", "show", "default"])
        .output()
        .await;

    let mut is_wan_available = false;
    let mut default_gw = String::new();
    let mut local_ip = state.self_lan_ip.clone();
    let mut secondary_router_gateway = String::new();
    let mut has_10_default = false;

    if let Ok(out) = default_routes_out {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                if line.contains("via 10.0.0.1 ") {
                    has_10_default = true;
                }
                if line.contains("via 192.168.0.1 ") {
                    secondary_router_gateway = "192.168.0.1".into();
                }
            }
        }
    }

    if let Ok(out) = route_wan_out {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Some(via) = extract_route_token(&text, "via") {
                default_gw = via;
            }
            if let Some(src) = extract_route_token(&text, "src") {
                local_ip = src;
            }
            is_wan_available = true;
        }
    }

    if has_10_default {
        if let Ok(out) = route_10_out {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                if let Some(src) = extract_route_token(&text, "src") {
                    if src.starts_with("10.0.0.") {
                        local_ip = src;
                        default_gw = "10.0.0.1".into();
                    }
                }
            }
        }
    }

    if secondary_router_gateway.is_empty() && eth0_carrier && state.self_node_id == "sebastian" {
        secondary_router_gateway = "192.168.0.1".into();
    }

    // 2. Check if primary home server is reachable (:8081 or :8899)
    let home_reachable = tokio::time::timeout(
        Duration::from_millis(500),
        TcpStream::connect("10.0.0.237:8899"),
    )
    .await
    .map(|res| res.is_ok())
    .unwrap_or(false);

    let acting_as_gateway = is_wan_available && (!home_reachable || state.self_node_id == "ursula");
    let (repeater_mode, loose_cord_failover_active) = match state.self_node_id.as_str() {
        "sebastian" => {
            if wlan0_carrier && eth0_carrier {
                ("WLAN0_TO_ETH0_BRIDGE_READY".to_string(), false)
            } else if wlan0_carrier {
                ("WLAN0_FAILOVER_ONLY".to_string(), true)
            } else {
                ("ETH0_ONLY".to_string(), false)
            }
        }
        "triton" => {
            if eth0_carrier && wlan0_carrier {
                ("ETH0_TO_WLAN0_AP".to_string(), false)
            } else if eth0_carrier {
                ("ETH0_STANDBY_WIFI_STAGED".to_string(), false)
            } else if wlan0_carrier {
                ("WLAN0_FAILOVER".to_string(), true)
            } else {
                ("OFFLINE".to_string(), true)
            }
        }
        _ => ("CLUSTER_GATEWAY_HOST".to_string(), false),
    };

    {
        let mut t = state.tethering.write().await;
        t.is_wan_available = is_wan_available;
        t.is_home_node_reachable = home_reachable;
        t.acting_as_gateway = acting_as_gateway;
        t.local_ip = local_ip;
        t.default_gateway = default_gw.clone();
        t.primary_wan_gateway = if has_10_default || default_gw == "10.0.0.1" {
            "10.0.0.1".into()
        } else {
            default_gw
        };
        t.secondary_router_gateway = secondary_router_gateway;
        t.eth0_carrier = eth0_carrier;
        t.wlan0_carrier = wlan0_carrier;
        t.wlan0_rssi_dbm = wlan0_rssi_dbm;
        t.repeater_mode = repeater_mode;
        t.loose_cord_failover_active = loose_cord_failover_active;
        t.last_checked_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
    }
}

fn resolve_sebastian_lan_ip() -> String {
    if let Ok(env_ip) = std::env::var("KUROSHIO_SCREEN_PI_HOST") {
        let trimmed = env_ip.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(arp) = std::fs::read_to_string("/proc/net/arp") {
        let mut has_59 = false;
        for line in arp.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 4 {
                let ip = cols[0];
                let flags = cols[2];
                let mac = cols[3];
                if flags != "0x0" && mac.eq_ignore_ascii_case("d8:3a:dd:6a:ca:c4") {
                    return ip.to_string();
                }
                if flags != "0x0" && ip == "10.0.0.59" {
                    has_59 = true;
                }
            }
        }
        if has_59 {
            return "10.0.0.59".to_string();
        }
    }
    "10.0.0.60".to_string()
}

pub async fn probe_tenda_router_node(state: &Arc<AppState>) {
    let is_anchor = state.self_node_id == "sebastian";
    let eth0_start = Instant::now();
    let eth0_ok = if is_anchor {
        tokio::time::timeout(Duration::from_millis(500), TcpStream::connect("192.168.0.1:80"))
            .await
            .map(|r| r.is_ok())
            .unwrap_or(false)
    } else {
        false
    };
    let eth0_rtt_ms = if eth0_ok {
        eth0_start.elapsed().as_secs_f64() * 1000.0
    } else {
        999.0
    };

    let wan_start = Instant::now();
    let wan_ok = tokio::time::timeout(Duration::from_millis(500), TcpStream::connect("10.0.0.43:80"))
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false);
    let wan_rtt_ms = if wan_ok {
        wan_start.elapsed().as_secs_f64() * 1000.0
    } else {
        999.0
    };

    let mut relay_ok = false;
    let mut remote_failover = false;
    let mut neighbors = if is_anchor {
        read_192_arp_neighbors()
    } else {
        Vec::new()
    };

    if !is_anchor && !eth0_ok {
        let resolved_ip = resolve_sebastian_lan_ip();
        let mut candidates = vec![resolved_ip];
        for fallback in ["10.0.0.59", "10.0.0.60"] {
            if !candidates.iter().any(|ip| ip == fallback) {
                candidates.push(fallback.to_string());
            }
        }
        for host in candidates {
            if let Some(remote) = http_get_json_simple(&host, 8901, "/api/link/router", 800).await {
                let rem_eth0 = remote
                    .get("eth0_reachable")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let rem_wan = remote
                    .get("wan_reachable")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                relay_ok = rem_eth0 || rem_wan;
                remote_failover = remote
                    .get("loose_cord_failover_active")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if let Some(arr) = remote.get("subnet_192_neighbors").and_then(|v| v.as_array()) {
                    neighbors = arr
                        .iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect();
                }
                break;
            }
        }
    }

    let (active_path, mut failover_active) = select_router_path(eth0_ok, wan_ok, relay_ok, is_anchor);
    if !is_anchor && relay_ok {
        failover_active = remote_failover;
    }

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    {
        let mut rn = state.router_node.write().await;
        rn.eth0_reachable = eth0_ok;
        rn.wan_reachable = wan_ok;
        rn.relay_reachable = relay_ok;
        rn.eth0_rtt_ms = eth0_rtt_ms;
        rn.wan_rtt_ms = wan_rtt_ms;
        rn.active_path = active_path.to_string();
        rn.loose_cord_failover_active = failover_active;
        rn.subnet_192_neighbors = neighbors;
        rn.last_checked_unix = now_unix;
    }

    let online = eth0_ok || wan_ok || relay_ok;
    let best_rtt = if eth0_ok {
        eth0_rtt_ms
    } else if wan_ok {
        wan_rtt_ms
    } else if relay_ok {
        5.0
    } else {
        999.0
    };
    let mut peers = state.peers.write().await;
    if let Some(p) = peers.get_mut("tenda_ac19") {
        p.wifi_score = if online { score_link(-55, best_rtt, 0.0) } else { 0 };
        p.active_bearer = if online {
            BearerType::WifiLan
        } else {
            BearerType::StandaloneLocal
        };
        p.rtt_ms = best_rtt;
        if online {
            p.last_seen_unix = now_unix;
        }
    }
}

pub async fn probe_peer_bearer(state: &Arc<AppState>, peer_id: &str) {
    if peer_id == "tenda_ac19" {
        return;
    }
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
    let resolved_ip = if peer_id == "sebastian" {
        resolve_sebastian_lan_ip()
    } else {
        peer.lan_ip.clone()
    };
    let lan_target = format!("{}:{}", resolved_ip, TCP_DATA_PORT);
    let wifi_res = tokio::time::timeout(
        Duration::from_millis(800),
        TcpStream::connect(&lan_target),
    )
    .await;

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
    let next_bearer = evaluate_bearer_transition(
        peer.active_bearer,
        wifi_score,
        bt_score,
        HYSTERESIS_MARGIN,
    );

    // 4. Update peer
    {
        let mut peers = state.peers.write().await;
        if let Some(p) = peers.get_mut(peer_id) {
            if peer_id == "sebastian" {
                p.lan_ip = resolved_ip;
            }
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
    write_frame(&mut stream, frame).await
}

async fn write_frame(stream: &mut tokio::net::TcpStream, frame: &EncryptedFrame) -> Result<(), String> {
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

fn agent_inbox_path(state: &AppState) -> PathBuf {
    state.dtn_store_path.with_extension("agent_mail_inbox.json")
}

fn agent_processed_path(state: &AppState) -> PathBuf {
    state.dtn_store_path.with_extension("agent_mail_processed.json")
}

fn read_agent_processed(state: &AppState) -> Result<Vec<AgentProcessedRecord>, String> {
    match std::fs::read(agent_processed_path(state)) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| format!("processed receipt parse: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("processed receipt read: {e}")),
    }
}

fn save_agent_processed(state: &AppState, records: &[AgentProcessedRecord]) -> Result<(), String> {
    use std::io::Write;
    let path = agent_processed_path(state);
    if let Some(parent) = path.parent() { std::fs::create_dir_all(parent).map_err(|e| e.to_string())?; }
    let tmp = path.with_extension(format!("processed.tmp-{}", uuid::Uuid::new_v4().simple()));
    let bytes = serde_json::to_vec(records).map_err(|e| e.to_string())?;
    let write = (|| -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        std::fs::rename(&tmp, &path)?;
        if let Some(parent) = path.parent() { std::fs::File::open(parent)?.sync_all()?; }
        Ok(())
    })();
    if write.is_err() { let _ = std::fs::remove_file(tmp); }
    write.map_err(|e| format!("processed receipt persist: {e}"))
}

fn matching_agent_token(agent: &str, token: &str) -> bool {
    if token.len() < 32 || agent.is_empty() || agent.len() > 64 { return false; }
    let Ok(path) = std::env::var("KUROSHIO_AGENT_MAIL_AGENT_TOKENS_PATH") else { return false; };
    let Ok(bytes) = std::fs::read(path) else { return false; };
    let Ok(tokens) = serde_json::from_slice::<HashMap<String, String>>(&bytes) else { return false; };
    let Some(expected) = tokens.get(agent) else { return false; };
    if expected.len() != token.len() || expected.len() < 32 { return false; }
    let mismatch = expected.as_bytes().iter().zip(token.as_bytes()).fold(0u8, |v, (a,b)| v | (a ^ b));
    mismatch == 0
}

fn authorized_agent(addr: SocketAddr, headers: &HeaderMap, agent: &str) -> bool {
    if !addr.ip().is_loopback() { return false; }
    headers.get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|token| matching_agent_token(agent, token))
}

async fn persist_agent_message(state: &AppState, directive: &DirectivePayload) -> Result<bool, String> {
    if directive.target_node != state.self_node_id || directive.directive_id.is_empty()
        || directive.directive_id.len() > 96
        || !directive.directive_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        || directive.sender_node == state.self_node_id
        || !directive.data.get("recipient_agent").and_then(|v| v.as_str()).is_some_and(|s| !s.is_empty() && s.len() <= 64)
        || !directive.data.get("body").and_then(|v| v.as_str()).is_some_and(|s| !s.trim().is_empty() && s.len() <= 4096)
    { return Err("invalid agent message or target".into()); }
    let _guard = state.agent_inbox_lock.lock().await;
    let path = agent_inbox_path(state);
    let mut inbox: Vec<DirectivePayload> = match std::fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| format!("agent inbox parse: {e}"))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(format!("agent inbox read: {e}")),
    };
    if let Some(existing) = inbox.iter().find(|m| m.directive_id == directive.directive_id) {
        if existing.sender_node != directive.sender_node || existing.data != directive.data { return Err("conflicting agent message ID".into()); }
        return Ok(false);
    }
    if inbox.len() >= MAX_DTN_QUEUE { return Err("agent inbox full".into()); }
    inbox.push(directive.clone());
    if let Some(parent) = path.parent() { std::fs::create_dir_all(parent).map_err(|e| format!("agent inbox directory: {e}"))?; }
    let tmp = path.with_extension(format!("agent_mail_inbox.tmp-{}", uuid::Uuid::new_v4().simple()));
    let bytes = serde_json::to_vec(&inbox).map_err(|e| e.to_string())?;
    let write = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        std::fs::rename(&tmp, &path)?;
        if let Some(parent) = path.parent() { std::fs::File::open(parent)?.sync_all()?; }
        Ok(())
    })();
    if write.is_err() { let _ = std::fs::remove_file(&tmp); }
    write.map_err(|e| format!("agent inbox persist: {e}"))?;
    Ok(true)
}

pub async fn read_frame_from_stream(
    stream: &mut tokio::net::TcpStream,
) -> Result<Option<EncryptedFrame>, String> {
    let mut len_buf = [0u8; 4];
    match stream.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(format!("read len error: {}", e)),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > 1_000_000 {
        return Err("frame too large (>1MB)".into());
    }
    let mut payload = vec![0u8; len];
    stream
        .read_exact(&mut payload)
        .await
        .map_err(|e| format!("read payload error: {}", e))?;
    let frame = serde_json::from_slice(&payload).map_err(|e| format!("frame deserialize: {}", e))?;
    Ok(Some(frame))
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
            let mut stream = TcpStream::connect(&addr)
                .await
                .map_err(|e| format!("connect TCP to {}: {}", addr, e))?;
            write_frame(&mut stream, &frame).await?;
            if payload.directive_type == "AGENT_MESSAGE" || payload.directive_type == "AGENT_PROCESSED_RECEIPT" {
                await_agent_receipt(state, &mut stream, payload).await?;
            }
        }
        BearerType::BluetoothRfcomm => {
            #[cfg(target_os = "linux")]
            {
                let mut stream =
                    linux_rfcomm::connect_rfcomm(&peer.bt_mac, RFCOMM_CHANNEL).await?;
                write_frame(&mut stream, &frame).await?;
                if payload.directive_type == "AGENT_MESSAGE" || payload.directive_type == "AGENT_PROCESSED_RECEIPT" {
                    await_agent_receipt(state, &mut stream, payload).await?;
                }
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

async fn await_agent_receipt(state: &AppState, stream: &mut TcpStream, message: &DirectivePayload) -> Result<(), String> {
    let frame = tokio::time::timeout(Duration::from_secs(5), read_frame_from_stream(stream))
        .await.map_err(|_| "delivery receipt timeout".to_string())??
        .ok_or("delivery receipt missing")?;
    let plain = state.decrypt(&frame)?;
    let receipt: DirectivePayload = serde_json::from_slice(&plain).map_err(|e| format!("delivery receipt parse: {e}"))?;
    let (expected_type, expected_status) = if message.directive_type == "AGENT_PROCESSED_RECEIPT" {
        ("AGENT_PROCESSED_STORED", "DURABLE")
    } else { ("AGENT_DELIVERY_RECEIPT", "DURABLE") };
    if receipt.directive_type != expected_type
        || receipt.directive_id != message.directive_id
        || receipt.sender_node != message.target_node
        || receipt.target_node != state.self_node_id
        || receipt.data.get("status").and_then(|v| v.as_str()) != Some(expected_status)
    { return Err("delivery receipt mismatch".into()); }
    Ok(())
}

pub async fn handle_incoming_frame(state: Arc<AppState>, mut stream: tokio::net::TcpStream) {
    match read_frame_from_stream(&mut stream).await {
        Ok(None) => {}
        Ok(Some(frame)) => match state.decrypt(&frame) {
            Ok(plaintext) => match serde_json::from_slice::<DirectivePayload>(&plaintext) {
                Ok(directive) => {
                    info!(
                        "Received directive '{}' (type {}) from {}",
                        directive.directive_id, directive.directive_type, directive.sender_node
                    );

                    if directive.directive_type == "AGENT_MESSAGE" {
                        match persist_agent_message(&state, &directive).await {
                            Ok(new) => {
                                if new {
                                    let mut inbox = state.dtn_inbox.write().await;
                                    if inbox.len() >= MAX_DTN_QUEUE { inbox.pop_front(); }
                                    inbox.push_back(directive.clone());
                                }
                                let receipt = DirectivePayload {
                                    directive_id: directive.directive_id,
                                    sender_node: state.self_node_id.clone(),
                                    target_node: directive.sender_node,
                                    directive_type: "AGENT_DELIVERY_RECEIPT".into(),
                                    timestamp_unix: SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
                                    data: json!({"status":"DURABLE"}),
                                    signature_hex: None,
                                };
                                if let Ok(bytes) = serde_json::to_vec(&receipt) {
                                    if let Ok(frame) = state.encrypt(&bytes) { let _ = write_frame(&mut stream, &frame).await; }
                                }
                            }
                            Err(e) => warn!("Agent message rejected: {e}"),
                        }
                        return;
                    }

                    if directive.directive_type == "AGENT_PROCESSED_RECEIPT" {
                        let agent = directive.data.get("recipient_agent").and_then(|v| v.as_str()).unwrap_or("");
                        let processed_ms = directive.data.get("processed_ms").and_then(|v| v.as_u64()).unwrap_or(0);
                        if directive.target_node != state.self_node_id || agent.is_empty() || agent.len() > 64
                            || processed_ms == 0 || directive.directive_id.is_empty() || directive.directive_id.len() > 96 {
                            warn!("Rejected malformed processed receipt");
                            return;
                        }
                        let _guard = state.agent_inbox_lock.lock().await;
                        match read_agent_processed(&state) {
                            Ok(mut records) => {
                                let mut durable = false;
                                if let Some(existing) = records.iter().find(|r| r.id == directive.directive_id && r.remote_ack) {
                                    if existing.sender_node != directive.sender_node || existing.recipient_agent != agent || existing.processed_ms != processed_ms {
                                        warn!("Conflicting processed receipt for {}", directive.directive_id);
                                    } else { durable = true; }
                                } else if records.len() < MAX_DTN_QUEUE {
                                    records.push(AgentProcessedRecord {
                                        id: directive.directive_id.clone(), sender_node: directive.sender_node.clone(),
                                        recipient_agent: agent.into(), processed_ms, receipt_sent: true, remote_ack: true,
                                    });
                                    match save_agent_processed(&state, &records) {
                                        Ok(()) => durable = true,
                                        Err(e) => warn!("Could not persist processed receipt: {e}"),
                                    }
                                }
                                if durable {
                                    let ack = DirectivePayload {
                                        directive_id: directive.directive_id, sender_node: state.self_node_id.clone(),
                                        target_node: directive.sender_node, directive_type: "AGENT_PROCESSED_STORED".into(),
                                        timestamp_unix: SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
                                        data: json!({"status":"DURABLE"}), signature_hex: None,
                                    };
                                    if let Ok(bytes) = serde_json::to_vec(&ack) {
                                        if let Ok(frame) = state.encrypt(&bytes) { let _ = write_frame(&mut stream, &frame).await; }
                                    }
                                }
                            }
                            Err(e) => warn!("Could not read processed receipts: {e}"),
                        }
                        return;
                    }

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
                            info!(
                                "Forwarded to local actuator (:8900), exit={}",
                                c.status
                            );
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
                error!("Failed to bind RFCOMM listener on channel {}: {}", channel, e);
                return;
            }
        };

        // Convert raw fd to nonblocking pollable loop
        loop {
            let client_fd = unsafe {
                let mut rem_addr: linux_rfcomm::SockAddrRc = std::mem::zeroed();
                let mut opt = std::mem::size_of::<linux_rfcomm::SockAddrRc>() as libc::socklen_t;
                libc::accept(raw_fd, &mut rem_addr as *mut _ as *mut libc::sockaddr, &mut opt)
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

            // 1b. Tenda AC19 router node health & failover path
            probe_tenda_router_node(&state).await;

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
                        info!("Successfully dispatched DTN msg '{}' to {}", msg.id, msg.destination);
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

            // Processed receipts survive restarts and are retried until the sender persists them.
            let pending = {
                let _guard = state.agent_inbox_lock.lock().await;
                read_agent_processed(&state).unwrap_or_default().into_iter()
                    .filter(|r| !r.remote_ack && !r.receipt_sent).take(5).collect::<Vec<_>>()
            };
            for record in pending {
                let receipt = DirectivePayload {
                    directive_id: record.id.clone(), sender_node: state.self_node_id.clone(),
                    target_node: record.sender_node.clone(), directive_type: "AGENT_PROCESSED_RECEIPT".into(),
                    timestamp_unix: record.processed_ms / 1000,
                    data: json!({"recipient_agent":record.recipient_agent,"processed_ms":record.processed_ms}),
                    signature_hex: None,
                };
                if dispatch_directive_to_peer(&state, &record.sender_node, &receipt).await.is_ok() {
                    let _guard = state.agent_inbox_lock.lock().await;
                    if let Ok(mut records) = read_agent_processed(&state) {
                        if let Some(r) = records.iter_mut().find(|r| r.id == record.id && !r.remote_ack) {
                            r.receipt_sent = true;
                            if let Err(e) = save_agent_processed(&state, &records) { warn!("Processed receipt update failed: {e}"); }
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

async fn health_check() -> impl IntoResponse {
    (StatusCode::OK, Json(json!({"status": "HEALTHY", "service": "kuroshio_pi_link", "version": "1.0.0"})))
}

async fn get_link_status(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let peers = state.peers.read().await;
    let tethering = state.tethering.read().await;
    let outbox = state.dtn_outbox.read().await;
    let inbox = state.dtn_inbox.read().await;

    Json(json!({
        "self_node_id": state.self_node_id,
        "self_hostname": state.self_hostname,
        "self_lan_ip": state.self_lan_ip,
        "self_bt_mac": state.self_bt_mac,
        "peers": *peers,
        "tethering": *tethering,
        "dtn_outbox_count": outbox.len(),
        "dtn_inbox_count": inbox.len(),
    }))
}

#[derive(Deserialize)]
struct SendDirectiveRequest {
    #[serde(default)]
    pub directive_id: Option<String>,
    pub destination: String,
    pub directive_type: String,
    pub data: serde_json::Value,
}

fn authorized_local_control(state: &AppState, addr: SocketAddr, headers: &HeaderMap) -> bool {
    if !addr.ip().is_loopback() { return false; }
    let Some(token) = headers.get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer ")) else { return false; };
    if token.len() < 32 { return false; }
    let mut hasher = Sha256::new();
    hasher.update(b"kuroshio-cluster-pi-link-v1:");
    hasher.update(token.as_bytes());
    let candidate: [u8; 32] = hasher.finalize().into();
    let mismatch = candidate.iter().zip(state.cluster_key.iter()).fold(0u8, |v, (a,b)| v | (a ^ b));
    mismatch == 0
}

async fn send_directive_handler(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
    Json(req): Json<SendDirectiveRequest>,
) -> impl IntoResponse {
    if !authorized_local_control(&state, addr, &headers) {
        return (StatusCode::FORBIDDEN, Json(json!({"status":"REJECTED","reason":"local_auth_required"})));
    }
    if req.directive_id.as_ref().is_some_and(|id| id.is_empty() || id.len() > 96 || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')) {
        return (StatusCode::BAD_REQUEST, Json(json!({"status":"REJECTED","reason":"invalid_directive_id"})));
    }
    let directive = DirectivePayload {
        directive_id: req.directive_id.unwrap_or_else(|| format!("dir_{}", uuid::Uuid::new_v4().simple())),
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
                "status": if directive.directive_type == "AGENT_MESSAGE" { "DELIVERED" } else { "SENT" },
                "directive_id": directive.directive_id,
                "bearer": "DIRECT_ACTIVE",
            })),
        ),
        Err(e) => {
            if directive.directive_type == "AGENT_MESSAGE" {
                return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({
                    "status": "NOT_SENT",
                    "directive_id": directive.directive_id,
                    "error": e,
                })));
            }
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

async fn get_inbox_handler(ConnectInfo(addr): ConnectInfo<SocketAddr>, headers: HeaderMap, State(state): State<Arc<AppState>>) -> impl IntoResponse {
    if !authorized_local_control(&state, addr, &headers) {
        return (StatusCode::FORBIDDEN, Json(json!({"status":"REJECTED","reason":"local_auth_required"})));
    }
    let inbox = state.dtn_inbox.read().await;
    let list: Vec<DirectivePayload> = inbox.iter().cloned().collect();
    (StatusCode::OK, Json(json!({
        "inbox": list,
        "count": list.len(),
    })))
}

async fn get_agent_mail_inbox(ConnectInfo(addr): ConnectInfo<SocketAddr>, headers: HeaderMap, State(state): State<Arc<AppState>>) -> impl IntoResponse {
    if !authorized_local_control(&state, addr, &headers) {
        return (StatusCode::FORBIDDEN, Json(json!({"status":"REJECTED","reason":"local_auth_required"})));
    }
    let _guard = state.agent_inbox_lock.lock().await;
    let path = agent_inbox_path(&state);
    let messages: Vec<DirectivePayload> = match std::fs::read(&path) {
        Ok(bytes) => match serde_json::from_slice(&bytes) {
            Ok(messages) => messages,
            Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error":format!("agent inbox parse: {e}")}))),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error":format!("agent inbox read: {e}")}))),
    };
    (StatusCode::OK, Json(json!({"inbox":messages,"count":messages.len()})))
}

#[derive(Deserialize)]
struct AgentInboxQuery { agent: String }

async fn get_agent_mail_for_agent(
    ConnectInfo(addr): ConnectInfo<SocketAddr>, headers: HeaderMap,
    State(state): State<Arc<AppState>>, Query(query): Query<AgentInboxQuery>,
) -> impl IntoResponse {
    if !authorized_agent(addr, &headers, &query.agent) {
        return (StatusCode::FORBIDDEN, Json(json!({"error":"agent_auth_required"})));
    }
    let _guard = state.agent_inbox_lock.lock().await;
    let inbox: Vec<DirectivePayload> = match std::fs::read(agent_inbox_path(&state)) {
        Ok(bytes) => match serde_json::from_slice(&bytes) { Ok(v) => v, Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error":e.to_string()}))) },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error":e.to_string()}))),
    };
    let processed = match read_agent_processed(&state) {
        Ok(v) => v,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error":e}))),
    };
    let pending: Vec<_> = inbox.into_iter().filter(|m| {
        m.data.get("recipient_agent").and_then(|v| v.as_str()) == Some(query.agent.as_str())
            && !processed.iter().any(|p| p.id == m.directive_id)
    }).collect();
    (StatusCode::OK, Json(json!({"inbox":pending,"messages":pending,"count":pending.len()})))
}

#[derive(Deserialize)]
struct MarkAgentProcessed { id: String, recipient_agent: String }

async fn mark_agent_mail_processed(
    ConnectInfo(addr): ConnectInfo<SocketAddr>, headers: HeaderMap,
    State(state): State<Arc<AppState>>, Json(req): Json<MarkAgentProcessed>,
) -> impl IntoResponse {
    if !authorized_agent(addr, &headers, &req.recipient_agent) {
        return (StatusCode::FORBIDDEN, Json(json!({"error":"agent_auth_required"})));
    }
    let record = {
        let _guard = state.agent_inbox_lock.lock().await;
        let inbox: Vec<DirectivePayload> = match std::fs::read(agent_inbox_path(&state)) {
            Ok(bytes) => match serde_json::from_slice(&bytes) { Ok(v) => v, Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error":e.to_string()}))) },
            Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error":e.to_string()}))),
        };
        let Some(message) = inbox.iter().find(|m| m.directive_id == req.id && m.target_node == state.self_node_id
            && m.data.get("recipient_agent").and_then(|v| v.as_str()) == Some(req.recipient_agent.as_str())) else {
            return (StatusCode::NOT_FOUND, Json(json!({"error":"message_not_found_for_agent"})));
        };
        let mut records = match read_agent_processed(&state) {
            Ok(v) => v,
            Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error":e}))),
        };
        let record = if let Some(existing) = records.iter().find(|r| r.id == req.id) {
            existing.clone()
        } else {
            if records.len() >= MAX_DTN_QUEUE { return (StatusCode::INSUFFICIENT_STORAGE, Json(json!({"error":"processed_receipts_full"}))); }
            let new = AgentProcessedRecord {
                id: req.id.clone(), sender_node: message.sender_node.clone(), recipient_agent: req.recipient_agent.clone(),
                processed_ms: SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64,
                receipt_sent: false, remote_ack: false,
            };
            records.push(new.clone());
            if let Err(e) = save_agent_processed(&state, &records) { return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error":e}))); }
            new
        };
        record
    };
    if record.receipt_sent || record.remote_ack { return (StatusCode::OK, Json(json!({"id":record.id,"state":"processed","receipt":"sent"}))); }
    let receipt = DirectivePayload {
        directive_id: record.id.clone(), sender_node: state.self_node_id.clone(), target_node: record.sender_node.clone(),
        directive_type: "AGENT_PROCESSED_RECEIPT".into(), timestamp_unix: record.processed_ms / 1000,
        data: json!({"recipient_agent":record.recipient_agent,"processed_ms":record.processed_ms}), signature_hex: None,
    };
    let sent = dispatch_directive_to_peer(&state, &record.sender_node, &receipt).await.is_ok();
    if sent {
        let _guard = state.agent_inbox_lock.lock().await;
        if let Ok(mut records) = read_agent_processed(&state) {
            if let Some(r) = records.iter_mut().find(|r| r.id == req.id) {
                r.receipt_sent = true;
                if let Err(e) = save_agent_processed(&state, &records) { return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error":e}))); }
            }
        }
    }
    (StatusCode::OK, Json(json!({"id":req.id,"state":"processed","receipt":if sent {"sent"} else {"pending"}})))
}

async fn get_agent_mail_receipts(
    ConnectInfo(addr): ConnectInfo<SocketAddr>, headers: HeaderMap, State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    if !authorized_local_control(&state, addr, &headers) {
        return (StatusCode::FORBIDDEN, Json(json!({"error":"local_auth_required"})));
    }
    let _guard = state.agent_inbox_lock.lock().await;
    match read_agent_processed(&state) {
        Ok(records) => {
            let receipts: Vec<_> = records.into_iter().filter(|r| r.remote_ack).collect();
            (StatusCode::OK, Json(json!({"receipts":receipts})))
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error":e}))),
    }
}

async fn get_tether_status(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let t = state.tethering.read().await;
    Json(json!(*t))
}

async fn get_router_node(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let rn = state.router_node.read().await;
    Json(json!(*rn))
}

async fn get_repeater_status(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let tethering = state.tethering.read().await.clone();
    let router_node = state.router_node.read().await.clone();
    let peers = state.peers.read().await.clone();
    Json(json!({
        "self_node_id": state.self_node_id,
        "self_lan_ip": state.self_lan_ip,
        "tethering": tethering,
        "router_node": router_node,
        "peers": peers,
    }))
}

#[derive(Deserialize)]
struct RepeaterRelayRequest {
    pub target_url: String,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub body: Option<serde_json::Value>,
}

fn parse_allowed_local_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| "only http:// local targets are supported".to_string())?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (
            h.to_string(),
            p.parse::<u16>().map_err(|_| "invalid port".to_string())?,
        ),
        None => (authority.to_string(), 80),
    };
    let allowed = host.starts_with("192.168.0.")
        || host.starts_with("10.0.0.")
        || host == "127.0.0.1";
    if !allowed {
        return Err(format!("target host '{}' is outside Kuroshio local subnets", host));
    }
    Ok((host, port, path.to_string()))
}

async fn exec_http_relay(
    host: &str,
    port: u16,
    path: &str,
    method: &str,
    body_bytes: Option<&[u8]>,
) -> Result<(u16, String), String> {
    let addr = format!("{}:{}", host, port);
    let mut stream = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(&addr))
        .await
        .map_err(|_| format!("connect timeout to {}", addr))?
        .map_err(|e| format!("connect failed to {}: {}", addr, e))?;

    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
        method, path, addr
    );
    if let Some(b) = body_bytes {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            b.len()
        ));
    }
    req.push_str("\r\n");

    tokio::time::timeout(Duration::from_secs(3), stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| "write header timeout".to_string())?
        .map_err(|e| format!("write header error: {}", e))?;
    if let Some(b) = body_bytes {
        tokio::time::timeout(Duration::from_secs(3), stream.write_all(b))
            .await
            .map_err(|_| "write body timeout".to_string())?
            .map_err(|e| format!("write body error: {}", e))?;
    }
    let _ = stream.flush().await;

    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut raw)).await;
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed upstream HTTP response".to_string())?;
    let hdr = String::from_utf8_lossy(&raw[..sep]);
    let status = hdr
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(502);
    let body_slice = &raw[sep + 4..];
    let capped = &body_slice[..body_slice.len().min(65_536)];
    Ok((status, String::from_utf8_lossy(capped).to_string()))
}

async fn repeater_relay_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RepeaterRelayRequest>,
) -> impl IntoResponse {
    let (host, port, path) = match parse_allowed_local_url(&req.target_url) {
        Ok(parsed) => parsed,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": err })),
            );
        }
    };

    let method = req
        .method
        .as_deref()
        .unwrap_or("GET")
        .to_ascii_uppercase();
    if method != "GET" && method != "POST" {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "method must be GET or POST" })),
        );
    }

    // Forward 192.168.0.* targets automatically through Screen Pi (10.0.0.60) when called on another node
    if host.starts_with("192.168.0.") && state.self_node_id != "sebastian" {
        let forward_payload = json!({
            "target_url": req.target_url,
            "method": method,
            "body": req.body,
        });
        let encoded = serde_json::to_vec(&forward_payload).unwrap_or_default();
        return match exec_http_relay(
            "10.0.0.60",
            HTTP_PORT,
            "/api/link/repeater/relay",
            "POST",
            Some(&encoded),
        )
        .await
        {
            Ok((status, resp_body)) => {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&resp_body) {
                    (
                        StatusCode::from_u16(status).unwrap_or(StatusCode::OK),
                        Json(val),
                    )
                } else {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "ok": status < 400,
                            "status": status,
                            "via_node": format!("{}->sebastian", state.self_node_id),
                            "target": req.target_url,
                            "body": resp_body,
                        })),
                    )
                }
            }
            Err(err) => (
                StatusCode::BAD_GATEWAY,
                Json(json!({ "ok": false, "error": err })),
            ),
        };
    }

    let body_bytes = req
        .body
        .as_ref()
        .and_then(|v| serde_json::to_vec(v).ok());
    match exec_http_relay(&host, port, &path, &method, body_bytes.as_deref()).await {
        Ok((status, body_text)) => (
            StatusCode::OK,
            Json(json!({
                "ok": status < 400,
                "status": status,
                "via_node": state.self_node_id,
                "target": req.target_url,
                "body": body_text,
            })),
        ),
        Err(err) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({
                "ok": false,
                "via_node": state.self_node_id,
                "target": req.target_url,
                "error": err,
            })),
        ),
    }
}

pub fn make_app(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/health", get(health_check))
        .route("/api/link/status", get(get_link_status))
        .route("/api/link/send", post(send_directive_handler))
        .route("/api/link/inbox", get(get_inbox_handler))
        .route("/api/link/agent-mail/inbox", get(get_agent_mail_inbox))
        .route("/api/link/agent-mail/for-agent", get(get_agent_mail_for_agent))
        .route("/api/link/agent-mail/processed", post(mark_agent_mail_processed))
        .route("/api/link/agent-mail/receipts", get(get_agent_mail_receipts))
        .route("/api/link/tether/status", get(get_tether_status))
        .route("/api/link/router", get(get_router_node))
        .route("/api/link/repeater/status", get(get_repeater_status))
        .route("/api/link/repeater/relay", post(repeater_relay_handler))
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
        .unwrap_or_else(|_| {
            [
                "/home/zero/projects/Kuroshio Gyre/data",
                "/home/zero/kuroshio_sealed_node/data",
                "/home/zero/data",
                "./data",
            ]
            .into_iter()
            .find(|dir| std::path::Path::new(dir).join(".vault_cluster_token").is_file())
            .unwrap_or("/home/zero/projects/Kuroshio Gyre/data")
            .to_string()
        });
    let token_path = std::env::var("KUROSHIO_VAULT_CLUSTER_TOKEN_PATH").unwrap_or_else(|_| {
        format!("{}/.vault_cluster_token", data_dir.trim_end_matches('/'))
    });
    let cluster_token = std::fs::read_to_string(&token_path)?;
    if cluster_token.trim().len() < 32 {
        return Err(format!("Pi Link cluster token at {token_path} is too short").into());
    }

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
    info!("Kuroshio Pi Link REST API listening on http://{}", bind_addr);

    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await?;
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
        ("ursula", "zero-workstation", "10.0.0.237", "E4:FD:45:5C:27:9E"),
        ("sebastian", "zero-screen-pi", "10.0.0.60", "D8:3A:DD:6A:CA:C5"),
        ("triton", "atlantis-standby-pi", "10.0.0.147", "E4:5F:01:45:82:02"),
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

    peers.insert(
        "tenda_ac19".into(),
        ClusterPeer {
            node_id: "tenda_ac19".into(),
            hostname: "did:atlantis:tenda-ac19".into(),
            lan_ip: if self_id == "sebastian" {
                "192.168.0.1".into()
            } else {
                "10.0.0.43".into()
            },
            bt_mac: "04:95:E6:55:0C:70".into(),
            last_seen_unix: 0,
            wifi_score: 0,
            bt_score: 0,
            active_bearer: BearerType::StandaloneLocal,
            rtt_ms: 999.0,
            is_wan_gateway: false,
        },
    );
}

// -----------------------------------------------------------------------------
// Unit Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn test_control_api_requires_local_matching_token() {
        let token = "test-cluster-token-at-least-32-bytes-long";
        let state = AppState::new("test_node".into(), "localhost".into(), "127.0.0.1".into(), "AA:BB:CC:DD:EE:FF".into(), PathBuf::from("/tmp/test_dtn_auth.json"), token);
        let mut headers = HeaderMap::new();
        headers.insert(axum::http::header::AUTHORIZATION, format!("Bearer {token}").parse().unwrap());
        assert!(authorized_local_control(&state, "127.0.0.1:1000".parse().unwrap(), &headers));
        assert!(!authorized_local_control(&state, "10.0.0.237:1000".parse().unwrap(), &headers));
        headers.insert(axum::http::header::AUTHORIZATION, "Bearer wrong-token-at-least-32-bytes-long".parse().unwrap());
        assert!(!authorized_local_control(&state, "127.0.0.1:1000".parse().unwrap(), &headers));
    }

    #[tokio::test]
    async fn agent_mail_inbox_is_durable_and_deduplicated() {
        let base = std::env::temp_dir().join(format!("pi-link-mail-{}.json", uuid::Uuid::new_v4().simple()));
        let state = AppState::new("sebastian".into(), "localhost".into(), "127.0.0.1".into(), "AA:BB:CC:DD:EE:FF".into(), base, "test-cluster-token-at-least-32-bytes-long");
        let message = DirectivePayload {
            directive_id: "am_test_1".into(), sender_node: "ursula".into(), target_node: "sebastian".into(),
            directive_type: "AGENT_MESSAGE".into(), timestamp_unix: 1,
            data: json!({"recipient_agent":"sebastian","body":"hello"}), signature_hex: None,
        };
        assert_eq!(persist_agent_message(&state, &message).await.unwrap(), true);
        assert_eq!(persist_agent_message(&state, &message).await.unwrap(), false);
        let saved: Vec<DirectivePayload> = serde_json::from_slice(&std::fs::read(agent_inbox_path(&state)).unwrap()).unwrap();
        assert_eq!(saved.len(), 1);
        let processed = AgentProcessedRecord {
            id: message.directive_id.clone(), sender_node: message.sender_node.clone(),
            recipient_agent: "sebastian".into(), processed_ms: 1234,
            receipt_sent: false, remote_ack: false,
        };
        save_agent_processed(&state, &[processed]).unwrap();
        let restored = read_agent_processed(&state).unwrap();
        assert_eq!(restored.len(), 1);
        assert_eq!(restored[0].processed_ms, 1234);
        assert!(!restored[0].receipt_sent);
        let mut wrong_target = message.clone();
        wrong_target.directive_id = "am_test_2".into();
        wrong_target.target_node = "triton".into();
        assert!(persist_agent_message(&state, &wrong_target).await.is_err());
        let _ = std::fs::remove_file(agent_inbox_path(&state));
        let _ = std::fs::remove_file(agent_processed_path(&state));
    }

    #[test]
    fn test_tenda_router_failover_paths() {
        assert_eq!(
            select_router_path(true, false, false, true),
            ("ETH0_DIRECT_192_168_0_1", false)
        );
        assert_eq!(
            select_router_path(false, true, false, true),
            ("WLAN0_WISP_10_0_0_43", true)
        );
        assert_eq!(
            select_router_path(false, false, true, true),
            ("PI_REPEATER_RELAY_60", true)
        );
        assert_eq!(
            select_router_path(false, false, true, false),
            ("PI_REPEATER_RELAY_60", false)
        );
        assert_eq!(
            select_router_path(false, false, false, true),
            ("OFFLINE", true)
        );
    }

    #[test]
    fn test_relay_url_subnet_allowlist() {
        let (h, p, path) = parse_allowed_local_url("http://192.168.0.1/js/macro_config.js").unwrap();
        assert_eq!(h, "192.168.0.1");
        assert_eq!(p, 80);
        assert_eq!(path, "/js/macro_config.js");

        let (h2, p2, path2) = parse_allowed_local_url("http://10.0.0.60:8901/api/link/router").unwrap();
        assert_eq!(h2, "10.0.0.60");
        assert_eq!(p2, 8901);
        assert_eq!(path2, "/api/link/router");

        assert!(parse_allowed_local_url("http://169.254.169.254/latest").is_err());
        assert!(parse_allowed_local_url("https://example.com/").is_err());
    }
}
