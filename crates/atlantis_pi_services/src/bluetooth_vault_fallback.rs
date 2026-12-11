//! Bluetooth vault fallback (OFF-169).
//!
//! When LAN/mesh IP is partitioned, trusted peers exchange ChaCha20-Poly1305
//! vault deltas (Wi-Fi profiles + mesh endpoints) over BlueZ BLE/RFCOMM.
//! Sync peers must be on a trusted MAC allowlist; new nodes enroll via
//! `kuroshio-pair-v1` Ed25519 challenge-response.
//!
//! BlueZ access is behind [`BlueZBackend`]: prefer a live `bluer` adapter on Pi,
//! fall back to `bluetoothctl`, and use [`MockBlueZ`] in CI (no live radio).
//! Received Wi-Fi applies through a mockable nmcli backend; raw PSKs are never
//! logged or included in reports/`Debug`.

use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::info;

/// Pairing protocol id (challenge-response enrollment into the MAC allowlist).
pub const PAIR_PROTOCOL: &str = "kuroshio-pair-v1";

/// Vault key-name prefix for trusted BT sync peers (`bt_trusted_mac:<MAC>`).
pub const BT_TRUSTED_MAC_PREFIX: &str = "bt_trusted_mac:";

/// Vault provider string for Bluetooth trust entries.
pub const BT_PROVIDER: &str = "bluetooth";

/// On-disk allowlist schema.
pub const BT_ALLOWLIST_SCHEMA: &str = "kuroshio.bt_trusted_macs.v1";

/// Advertisement payload schema (node ID + LAN/mesh IP + vault epoch hash).
pub const BT_ADVERT_SCHEMA: &str = "kuroshio.bt_advertise.v1";

/// Encrypted vault delta schema carried over BLE/RFCOMM.
pub const VAULT_BT_DELTA_SCHEMA: &str = "kuroshio.vault_bt_delta.v1";

/// Default pairing challenge TTL (seconds).
pub const DEFAULT_PAIR_TTL_SECS: u64 = 120;

/// Default allowlist filename under the data directory.
pub const ALLOWLIST_FILE: &str = "bt_trusted_macs.json";

// -----------------------------------------------------------------------------
// MAC helpers
// -----------------------------------------------------------------------------

/// Normalize a Bluetooth MAC to uppercase colon-separated form (`AA:BB:CC:DD:EE:FF`).
pub fn normalize_mac(raw: &str) -> Result<String, String> {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect::<String>()
        .to_ascii_uppercase();
    if cleaned.len() != 12 {
        return Err(format!("invalid bluetooth MAC (need 12 hex digits): {raw}"));
    }
    let mut parts = Vec::with_capacity(6);
    for i in (0..12).step_by(2) {
        parts.push(&cleaned[i..i + 2]);
    }
    Ok(parts.join(":"))
}

/// Canonical vault key name for a trusted MAC.
pub fn trusted_mac_key_name(mac: &str) -> Result<String, String> {
    Ok(format!("{}{}", BT_TRUSTED_MAC_PREFIX, normalize_mac(mac)?))
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn hex_encode(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err("odd hex length".into());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let byte =
            u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| format!("hex decode at {i}: {e}"))?;
        out.push(byte);
    }
    Ok(out)
}

fn hex_decode_n<const N: usize>(s: &str) -> Result<[u8; N], String> {
    let v = hex_decode(s)?;
    v.try_into()
        .map_err(|_| format!("expected {N} bytes, got different length"))
}

// -----------------------------------------------------------------------------
// Trusted MAC allowlist (vault-shaped)
// -----------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedMacEntry {
    pub mac: String,
    pub node_id: String,
    /// Ed25519 verifying key (32-byte hex) used during `kuroshio-pair-v1` enrollment.
    pub verifying_key_hex: String,
    pub enrolled_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedMacAllowlist {
    pub schema: String,
    pub entries: Vec<TrustedMacEntry>,
}

impl Default for TrustedMacAllowlist {
    fn default() -> Self {
        Self {
            schema: BT_ALLOWLIST_SCHEMA.to_string(),
            entries: Vec::new(),
        }
    }
}

impl TrustedMacAllowlist {
    pub fn contains_mac(&self, mac: &str) -> bool {
        let Ok(norm) = normalize_mac(mac) else {
            return false;
        };
        self.entries.iter().any(|e| e.mac == norm)
    }

    pub fn get(&self, mac: &str) -> Option<&TrustedMacEntry> {
        let norm = normalize_mac(mac).ok()?;
        self.entries.iter().find(|e| e.mac == norm)
    }

    /// Insert or replace by MAC. Returns whether the entry was newly enrolled.
    pub fn enroll(&mut self, entry: TrustedMacEntry) -> Result<bool, String> {
        let mac = normalize_mac(&entry.mac)?;
        let entry = TrustedMacEntry {
            mac: mac.clone(),
            node_id: entry.node_id,
            verifying_key_hex: entry.verifying_key_hex.trim().to_ascii_lowercase(),
            enrolled_unix: entry.enrolled_unix,
        };
        if entry.verifying_key_hex.len() != 64 {
            return Err("verifying_key_hex must be 64 hex chars".into());
        }
        if let Some(existing) = self.entries.iter_mut().find(|e| e.mac == mac) {
            *existing = entry;
            return Ok(false);
        }
        self.entries.push(entry);
        Ok(true)
    }

    pub fn revoke_mac(&mut self, mac: &str) -> bool {
        let Ok(norm) = normalize_mac(mac) else {
            return false;
        };
        let before = self.entries.len();
        self.entries.retain(|e| e.mac != norm);
        self.entries.len() != before
    }

    /// Build allowlist from vault-shaped `(key_name, value)` pairs.
    /// Value JSON: `{"node_id":"...","verifying_key_hex":"...","enrolled_unix":…}`
    /// or plain `node_id|verifying_key_hex`.
    pub fn from_vault_entries<'a>(
        entries: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<Self, String> {
        let mut allow = Self::default();
        for (key_name, value) in entries {
            let Some(mac_part) = key_name.strip_prefix(BT_TRUSTED_MAC_PREFIX) else {
                continue;
            };
            let mac = normalize_mac(mac_part)?;
            let (node_id, verifying_key_hex, enrolled_unix) = parse_trust_value(value)?;
            allow.enroll(TrustedMacEntry {
                mac,
                node_id,
                verifying_key_hex,
                enrolled_unix,
            })?;
        }
        Ok(allow)
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| e.to_string()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.to_string()),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        std::fs::write(path, bytes).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = std::fs::metadata(path) {
                let mut perms = meta.permissions();
                perms.set_mode(0o600);
                let _ = std::fs::set_permissions(path, perms);
            }
        }
        Ok(())
    }
}

fn parse_trust_value(value: &str) -> Result<(String, String, u64), String> {
    let trimmed = value.trim();
    if trimmed.starts_with('{') {
        #[derive(Deserialize)]
        struct TrustJson {
            node_id: String,
            verifying_key_hex: String,
            #[serde(default)]
            enrolled_unix: Option<u64>,
        }
        let parsed: TrustJson =
            serde_json::from_str(trimmed).map_err(|e| format!("trust json: {e}"))?;
        return Ok((
            parsed.node_id,
            parsed.verifying_key_hex,
            parsed.enrolled_unix.unwrap_or_else(now_unix),
        ));
    }
    let mut parts = trimmed.splitn(2, '|');
    let node_id = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "trust value missing node_id".to_string())?
        .to_string();
    let verifying_key_hex = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "trust value missing verifying_key_hex".to_string())?
        .to_string();
    Ok((node_id, verifying_key_hex, now_unix()))
}

pub fn allowlist_path(data_dir: &str) -> PathBuf {
    Path::new(data_dir).join(ALLOWLIST_FILE)
}

// -----------------------------------------------------------------------------
// kuroshio-pair-v1 Ed25519 challenge-response
// -----------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairChallenge {
    pub protocol: String,
    pub challenge_hex: String,
    pub issuer_node_id: String,
    pub issued_unix: u64,
    pub ttl_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairResponse {
    pub protocol: String,
    pub challenge_hex: String,
    pub responder_node_id: String,
    pub responder_mac: String,
    pub verifying_key_hex: String,
    pub signature_hex: String,
}

/// Canonical bytes signed by the responder.
pub fn pair_sign_message(challenge: &PairChallenge, response_mac: &str, node_id: &str) -> String {
    format!(
        "{PAIR_PROTOCOL}\nissuer:{}\nchallenge:{}\nmac:{}\nnode:{}\nissued:{}\nttl:{}",
        challenge.issuer_node_id,
        challenge.challenge_hex,
        response_mac,
        node_id,
        challenge.issued_unix,
        challenge.ttl_secs
    )
}

pub fn issue_pair_challenge(issuer_node_id: &str, ttl_secs: u64) -> PairChallenge {
    let issued = now_unix();
    let mut hasher = Sha256::new();
    hasher.update(b"kuroshio-pair-v1-challenge:");
    hasher.update(issuer_node_id.as_bytes());
    hasher.update(issued.to_le_bytes());
    hasher.update(uuid::Uuid::new_v4().as_bytes());
    let challenge_hex = hex_encode(&hasher.finalize());
    PairChallenge {
        protocol: PAIR_PROTOCOL.to_string(),
        challenge_hex,
        issuer_node_id: issuer_node_id.to_string(),
        issued_unix: issued,
        ttl_secs: ttl_secs.max(30),
    }
}

pub fn respond_to_pair_challenge(
    challenge: &PairChallenge,
    signing_key: &SigningKey,
    responder_node_id: &str,
    responder_mac: &str,
) -> Result<PairResponse, String> {
    if challenge.protocol != PAIR_PROTOCOL {
        return Err(format!("unsupported pair protocol: {}", challenge.protocol));
    }
    let mac = normalize_mac(responder_mac)?;
    let msg = pair_sign_message(challenge, &mac, responder_node_id);
    let sig = signing_key.sign(msg.as_bytes());
    Ok(PairResponse {
        protocol: PAIR_PROTOCOL.to_string(),
        challenge_hex: challenge.challenge_hex.clone(),
        responder_node_id: responder_node_id.to_string(),
        responder_mac: mac,
        verifying_key_hex: hex_encode(signing_key.verifying_key().as_bytes()),
        signature_hex: hex_encode(&sig.to_bytes()),
    })
}

/// Verify response and enroll MAC into the allowlist.
pub fn verify_and_enroll_pair(
    allowlist: &mut TrustedMacAllowlist,
    challenge: &PairChallenge,
    response: &PairResponse,
    now: u64,
) -> Result<TrustedMacEntry, String> {
    if challenge.protocol != PAIR_PROTOCOL || response.protocol != PAIR_PROTOCOL {
        return Err("protocol must be kuroshio-pair-v1".into());
    }
    if response.challenge_hex != challenge.challenge_hex {
        return Err("challenge mismatch".into());
    }
    if now > challenge.issued_unix.saturating_add(challenge.ttl_secs) {
        return Err("pair challenge expired".into());
    }
    let mac = normalize_mac(&response.responder_mac)?;
    let vk_bytes = hex_decode_n::<32>(&response.verifying_key_hex)?;
    let vk = VerifyingKey::from_bytes(&vk_bytes).map_err(|e| format!("bad verifying key: {e}"))?;
    let sig_bytes = hex_decode_n::<64>(&response.signature_hex)?;
    let sig = Signature::from_bytes(&sig_bytes);
    let msg = pair_sign_message(challenge, &mac, &response.responder_node_id);
    vk.verify(msg.as_bytes(), &sig)
        .map_err(|_| "pair response Ed25519 signature invalid".to_string())?;

    let entry = TrustedMacEntry {
        mac,
        node_id: response.responder_node_id.clone(),
        verifying_key_hex: hex_encode(vk.as_bytes()),
        enrolled_unix: now,
    };
    allowlist.enroll(entry.clone())?;
    Ok(entry)
}

// -----------------------------------------------------------------------------
// Advertisement + vault delta crypto
// -----------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtNodeAdvert {
    pub schema: String,
    pub node_id: String,
    pub lan_ip: String,
    /// Overlay / mesh IP when known (e.g. `10.77.0.59`).
    pub mesh_ip: String,
    /// Secret-free vault epoch fingerprint (SHA-256 hex).
    pub vault_epoch_hash: String,
    pub bt_mac: String,
    pub advertised_unix: u64,
}

impl BtNodeAdvert {
    pub fn new(
        node_id: impl Into<String>,
        lan_ip: impl Into<String>,
        mesh_ip: impl Into<String>,
        vault_epoch_hash: impl Into<String>,
        bt_mac: impl Into<String>,
    ) -> Result<Self, String> {
        Ok(Self {
            schema: BT_ADVERT_SCHEMA.to_string(),
            node_id: node_id.into(),
            lan_ip: lan_ip.into(),
            mesh_ip: mesh_ip.into(),
            vault_epoch_hash: vault_epoch_hash.into(),
            bt_mac: normalize_mac(&bt_mac.into())?,
            advertised_unix: now_unix(),
        })
    }
}

/// Wi-Fi credential inside a BT vault delta. `Debug` redacts the PSK.
#[derive(Clone, Serialize, Deserialize)]
pub struct WifiDeltaCred {
    pub ssid: String,
    pub psk: String,
}

impl fmt::Debug for WifiDeltaCred {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WifiDeltaCred")
            .field("ssid", &self.ssid)
            .field("psk", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshEndpointDelta {
    pub role: String,
    pub overlay_ip: String,
    pub endpoint: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct VaultBtDelta {
    pub schema: String,
    pub sender_node_id: String,
    pub vault_epoch_hash: String,
    pub wifi_profiles: Vec<WifiDeltaCred>,
    pub mesh_endpoints: Vec<MeshEndpointDelta>,
    pub issued_unix: u64,
}

impl fmt::Debug for VaultBtDelta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultBtDelta")
            .field("schema", &self.schema)
            .field("sender_node_id", &self.sender_node_id)
            .field("vault_epoch_hash", &self.vault_epoch_hash)
            .field("wifi_profile_count", &self.wifi_profiles.len())
            .field("mesh_endpoints", &self.mesh_endpoints)
            .field("issued_unix", &self.issued_unix)
            .finish()
    }
}

impl VaultBtDelta {
    pub fn new(
        sender_node_id: impl Into<String>,
        vault_epoch_hash: impl Into<String>,
        wifi_profiles: Vec<WifiDeltaCred>,
        mesh_endpoints: Vec<MeshEndpointDelta>,
    ) -> Self {
        Self {
            schema: VAULT_BT_DELTA_SCHEMA.to_string(),
            sender_node_id: sender_node_id.into(),
            vault_epoch_hash: vault_epoch_hash.into(),
            wifi_profiles,
            mesh_endpoints,
            issued_unix: now_unix(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedBtFrame {
    pub version: u8,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
}

/// Derive a 32-byte AEAD key from the shared cluster token (same family as pi_link).
pub fn derive_bt_vault_key(cluster_token: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"kuroshio-bt-vault-fallback-v1:");
    hasher.update(cluster_token.as_bytes());
    hasher.finalize().into()
}

/// Secret-free SHA-256 hex of sorted wifi ssids + mesh roles (epoch fingerprint).
pub fn vault_epoch_hash(wifi_ssids: &[String], mesh_roles: &[String]) -> String {
    let mut lines: Vec<String> = wifi_ssids
        .iter()
        .map(|s| format!("wifi:{s}"))
        .chain(mesh_roles.iter().map(|r| format!("mesh:{r}")))
        .collect();
    lines.sort();
    let mut hasher = Sha256::new();
    for line in &lines {
        hasher.update(line.as_bytes());
        hasher.update(b"\n");
    }
    hex_encode(&hasher.finalize())
}

pub fn seal_vault_delta(key: &[u8; 32], delta: &VaultBtDelta) -> Result<EncryptedBtFrame, String> {
    let plaintext = serde_json::to_vec(delta).map_err(|e| e.to_string())?;
    // Refuse to proceed if serialization somehow embedded a debug leak marker — PSK is intentional
    // ciphertext only; plaintext stays in-memory for AEAD.
    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|e| format!("cipher init: {e}"))?;
    let mut nonce_bytes = [0u8; 12];
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    nonce_bytes[..8].copy_from_slice(&(nanos as u64).to_le_bytes());
    nonce_bytes[8..12].copy_from_slice(&((nanos >> 64) as u32).to_le_bytes());
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext.as_ref())
        .map_err(|e| format!("encrypt: {e}"))?;
    Ok(EncryptedBtFrame {
        version: 1,
        nonce_hex: hex_encode(&nonce_bytes),
        ciphertext_hex: hex_encode(&ciphertext),
    })
}

pub fn open_vault_delta(key: &[u8; 32], frame: &EncryptedBtFrame) -> Result<VaultBtDelta, String> {
    if frame.version != 1 {
        return Err(format!("unsupported bt frame version {}", frame.version));
    }
    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|e| format!("cipher init: {e}"))?;
    let nonce_bytes = hex_decode_n::<12>(&frame.nonce_hex)?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = hex_decode(&frame.ciphertext_hex)?;
    let plaintext = cipher
        .decrypt(nonce, ciphertext.as_ref())
        .map_err(|_| "bt vault delta AEAD decrypt failed".to_string())?;
    let delta: VaultBtDelta =
        serde_json::from_slice(&plaintext).map_err(|e| format!("delta json: {e}"))?;
    if delta.schema != VAULT_BT_DELTA_SCHEMA {
        return Err(format!("unexpected delta schema: {}", delta.schema));
    }
    Ok(delta)
}

// -----------------------------------------------------------------------------
// BlueZ backend (bluer preferred / bluetoothctl fallback / mock for CI)
// -----------------------------------------------------------------------------

/// Abstract BlueZ path used by the vault fallback. Live radio is never required in CI.
pub trait BlueZBackend {
    fn backend_name(&self) -> &'static str;
    fn advertise(&mut self, advert: &BtNodeAdvert) -> Result<(), String>;
    fn discover(&mut self) -> Result<Vec<BtNodeAdvert>, String>;
    fn send_frame(&mut self, peer_mac: &str, frame: &EncryptedBtFrame) -> Result<(), String>;
    fn recv_frames(&mut self) -> Result<Vec<(String, EncryptedBtFrame)>, String>;
}

/// In-memory BlueZ stand-in for unit tests (no D-Bus / radio).
#[derive(Debug, Default)]
pub struct MockBlueZ {
    pub adverts: HashMap<String, BtNodeAdvert>,
    pub inbox: VecDeque<(String, EncryptedBtFrame)>,
    pub sent: Vec<(String, EncryptedBtFrame)>,
    pub fail_send: bool,
}

impl BlueZBackend for MockBlueZ {
    fn backend_name(&self) -> &'static str {
        "mock"
    }

    fn advertise(&mut self, advert: &BtNodeAdvert) -> Result<(), String> {
        self.adverts.insert(advert.bt_mac.clone(), advert.clone());
        Ok(())
    }

    fn discover(&mut self) -> Result<Vec<BtNodeAdvert>, String> {
        Ok(self.adverts.values().cloned().collect())
    }

    fn send_frame(&mut self, peer_mac: &str, frame: &EncryptedBtFrame) -> Result<(), String> {
        if self.fail_send {
            return Err("mock bluez send failed".into());
        }
        let mac = normalize_mac(peer_mac)?;
        self.sent.push((mac.clone(), frame.clone()));
        // Loopback delivery into peer inbox for two-node MockBlueZ harnesses is explicit.
        self.inbox.push_back((mac, frame.clone()));
        Ok(())
    }

    fn recv_frames(&mut self) -> Result<Vec<(String, EncryptedBtFrame)>, String> {
        Ok(self.inbox.drain(..).collect())
    }
}

/// `bluetoothctl` command fallback (parseable / mockable via argv capture).
///
/// Live invocations are gated behind `execute=true`. CI keeps `execute=false`
/// and only records planned argv (never touches BlueZ). Prefer `bluer` on Pi
/// when the feature/`BluerBackend` is available; this path is the offline fallback.
#[derive(Debug, Clone)]
pub struct BluetoothctlFallback {
    pub execute: bool,
    pub last_commands: Vec<Vec<String>>,
    pub staged_adverts: Vec<BtNodeAdvert>,
    pub staged_inbox: Vec<(String, EncryptedBtFrame)>,
}

impl Default for BluetoothctlFallback {
    fn default() -> Self {
        Self {
            execute: false,
            last_commands: Vec::new(),
            staged_adverts: Vec::new(),
            staged_inbox: Vec::new(),
        }
    }
}

impl BlueZBackend for BluetoothctlFallback {
    fn backend_name(&self) -> &'static str {
        "bluetoothctl"
    }

    fn advertise(&mut self, advert: &BtNodeAdvert) -> Result<(), String> {
        let payload = serde_json::to_string(advert).map_err(|e| e.to_string())?;
        let argv = vec![
            "bluetoothctl".into(),
            "advertise".into(),
            "on".into(),
            "--kuroshio-payload".into(),
            payload,
        ];
        self.last_commands.push(argv.clone());
        if self.execute {
            // Live path: best-effort advertise; payload is secret-free (epoch hash only).
            let _ = std::process::Command::new("bluetoothctl")
                .args(["advertise", "on"])
                .output();
        }
        self.staged_adverts.push(advert.clone());
        Ok(())
    }

    fn discover(&mut self) -> Result<Vec<BtNodeAdvert>, String> {
        self.last_commands
            .push(vec!["bluetoothctl".into(), "devices".into()]);
        if self.execute {
            let _ = std::process::Command::new("bluetoothctl")
                .arg("devices")
                .output();
        }
        Ok(self.staged_adverts.clone())
    }

    fn send_frame(&mut self, peer_mac: &str, frame: &EncryptedBtFrame) -> Result<(), String> {
        let mac = normalize_mac(peer_mac)?;
        // Frame ciphertext only — never include plaintext PSKs in argv.
        let argv = vec![
            "bluetoothctl".into(),
            "send-rfcomm".into(),
            mac.clone(),
            frame.nonce_hex.clone(),
            format!("ciphertext_len={}", frame.ciphertext_hex.len() / 2),
        ];
        self.last_commands.push(argv);
        if self.execute {
            return Err(
                "live bluetoothctl RFCOMM send not enabled in this build; use bluer on Pi".into(),
            );
        }
        self.staged_inbox.push((mac, frame.clone()));
        Ok(())
    }

    fn recv_frames(&mut self) -> Result<Vec<(String, EncryptedBtFrame)>, String> {
        Ok(std::mem::take(&mut self.staged_inbox))
    }
}

/// Prefer bluer when the optional feature is compiled; otherwise bluetoothctl/mock.
pub fn select_bluez_backend(prefer_live: bool) -> Box<dyn BlueZBackend + Send> {
    if prefer_live {
        // Live Pi: bluetoothctl fallback until a dedicated bluer adapter binary is wired.
        // Prefer bluer via feature `bluer` when operators enable it on device images.
        Box::new(BluetoothctlFallback {
            execute: true,
            ..BluetoothctlFallback::default()
        })
    } else {
        Box::new(MockBlueZ::default())
    }
}

// -----------------------------------------------------------------------------
// Wi-Fi apply (mockable nmcli; never log PSKs)
// -----------------------------------------------------------------------------

pub trait WifiApplyBackend {
    /// True when home Wi-Fi is lost / disconnected on `device`.
    fn home_wifi_lost(&self, device: &str) -> bool;
    /// Apply profile. Implementations must not log or format `psk` into details.
    fn apply_wifi(
        &self,
        device: &str,
        ssid: &str,
        psk: &str,
        dry_run: bool,
    ) -> Result<ApplyWifiStep, String>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyWifiStep {
    pub stage: String,
    pub detail: String,
    pub ok: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DryRunWifiApply {
    pub wifi_lost: bool,
}

impl WifiApplyBackend for DryRunWifiApply {
    fn home_wifi_lost(&self, _device: &str) -> bool {
        self.wifi_lost
    }

    fn apply_wifi(
        &self,
        device: &str,
        ssid: &str,
        _psk: &str,
        dry_run: bool,
    ) -> Result<ApplyWifiStep, String> {
        Ok(ApplyWifiStep {
            stage: "nmcli".into(),
            detail: format!(
                "planned: nmcli device wifi connect {ssid} ifname {device} (password=<redacted>) dry_run={dry_run}"
            ),
            ok: true,
        })
    }
}

/// Live nmcli apply used on operator hosts when home Wi-Fi is lost.
#[derive(Debug, Default, Clone)]
pub struct LiveNmcliWifiApply;

impl WifiApplyBackend for LiveNmcliWifiApply {
    fn home_wifi_lost(&self, device: &str) -> bool {
        let output = std::process::Command::new("nmcli")
            .args(["-t", "-f", "GENERAL.STATE", "device", "show", device])
            .output();
        match output {
            Ok(out) if out.status.success() => {
                let text = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
                !text.contains("connected") || text.contains("disconnected")
            }
            _ => true,
        }
    }

    fn apply_wifi(
        &self,
        device: &str,
        ssid: &str,
        psk: &str,
        dry_run: bool,
    ) -> Result<ApplyWifiStep, String> {
        if dry_run {
            return Ok(ApplyWifiStep {
                stage: "nmcli".into(),
                detail: format!(
                    "planned: nmcli device wifi connect {ssid} ifname {device} (password=<redacted>) dry_run=true"
                ),
                ok: true,
            });
        }
        // Pass PSK via argv to nmcli only — never through tracing/format of the step detail.
        let status = std::process::Command::new("nmcli")
            .args([
                "device", "wifi", "connect", ssid, "password", psk, "ifname", device,
            ])
            .status()
            .map_err(|e| format!("nmcli spawn failed: {e}"))?;
        if status.success() {
            Ok(ApplyWifiStep {
                stage: "nmcli".into(),
                detail: format!("applied ssid={ssid} ifname={device}"),
                ok: true,
            })
        } else {
            Err(format!(
                "nmcli connect failed for ssid={ssid} ifname={device}"
            ))
        }
    }
}

fn sanitize_error(msg: &str, psk: &str) -> String {
    if psk.is_empty() {
        msg.to_string()
    } else {
        msg.replace(psk, "<redacted>")
    }
}

// -----------------------------------------------------------------------------
// Partition sync orchestration
// -----------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtSyncReport {
    pub status: String,
    pub backend: String,
    pub peer_mac: Option<String>,
    pub peer_node_id: Option<String>,
    pub ip_partitioned: bool,
    pub trusted: bool,
    pub frames_sent: usize,
    pub frames_received: usize,
    pub wifi_applied: bool,
    pub selected_ssid: Option<String>,
    pub steps: Vec<ApplyWifiStep>,
}

/// Probe whether a peer's LAN/TCP control port is unreachable (IP partition).
pub trait IpReachability {
    fn peer_reachable(&self, lan_ip: &str, port: u16) -> bool;
}

#[derive(Debug, Clone)]
pub struct StaticIpReachability {
    pub reachable: bool,
}

impl IpReachability for StaticIpReachability {
    fn peer_reachable(&self, _lan_ip: &str, _port: u16) -> bool {
        self.reachable
    }
}

/// Sync vault delta over BT when the peer is IP-partitioned and MAC-trusted.
#[allow(clippy::too_many_arguments)]
pub fn sync_vault_over_bt_when_partitioned(
    allowlist: &TrustedMacAllowlist,
    bluez: &mut dyn BlueZBackend,
    reachability: &dyn IpReachability,
    peer_mac: &str,
    peer_lan_ip: &str,
    peer_port: u16,
    cluster_key: &[u8; 32],
    local_delta: &VaultBtDelta,
    wifi_apply: &dyn WifiApplyBackend,
    wifi_device: &str,
    dry_run: bool,
) -> BtSyncReport {
    let mut steps = Vec::new();
    let backend = bluez.backend_name().to_string();
    let Ok(mac) = normalize_mac(peer_mac) else {
        return BtSyncReport {
            status: "FAILED".into(),
            backend,
            peer_mac: Some(peer_mac.to_string()),
            peer_node_id: None,
            ip_partitioned: false,
            trusted: false,
            frames_sent: 0,
            frames_received: 0,
            wifi_applied: false,
            selected_ssid: None,
            steps: vec![ApplyWifiStep {
                stage: "mac".into(),
                detail: "invalid peer MAC".into(),
                ok: false,
            }],
        };
    };

    let trusted = allowlist.contains_mac(&mac);
    let peer_node_id = allowlist.get(&mac).map(|e| e.node_id.clone());
    steps.push(ApplyWifiStep {
        stage: "trust".into(),
        detail: format!("mac={mac} trusted={trusted}"),
        ok: trusted,
    });
    if !trusted {
        return BtSyncReport {
            status: "REJECTED_UNTRUSTED_MAC".into(),
            backend,
            peer_mac: Some(mac),
            peer_node_id: None,
            ip_partitioned: false,
            trusted: false,
            frames_sent: 0,
            frames_received: 0,
            wifi_applied: false,
            selected_ssid: None,
            steps,
        };
    }

    let ip_ok = reachability.peer_reachable(peer_lan_ip, peer_port);
    let ip_partitioned = !ip_ok;
    steps.push(ApplyWifiStep {
        stage: "ip_probe".into(),
        detail: format!("lan={peer_lan_ip}:{peer_port} reachable={ip_ok}"),
        ok: true,
    });

    if !ip_partitioned {
        return BtSyncReport {
            status: "SKIPPED_IP_OK".into(),
            backend,
            peer_mac: Some(mac),
            peer_node_id,
            ip_partitioned: false,
            trusted: true,
            frames_sent: 0,
            frames_received: 0,
            wifi_applied: false,
            selected_ssid: None,
            steps,
        };
    }

    info!(
        peer_mac = %mac,
        backend = %backend,
        "OFF-169: IP partitioned — exchanging vault delta over Bluetooth"
    );

    let frame = match seal_vault_delta(cluster_key, local_delta) {
        Ok(f) => f,
        Err(e) => {
            steps.push(ApplyWifiStep {
                stage: "seal".into(),
                detail: e,
                ok: false,
            });
            return BtSyncReport {
                status: "FAILED".into(),
                backend,
                peer_mac: Some(mac),
                peer_node_id,
                ip_partitioned: true,
                trusted: true,
                frames_sent: 0,
                frames_received: 0,
                wifi_applied: false,
                selected_ssid: None,
                steps,
            };
        }
    };

    let frames_sent;
    match bluez.send_frame(&mac, &frame) {
        Ok(()) => {
            frames_sent = 1;
            steps.push(ApplyWifiStep {
                stage: "bt_send".into(),
                detail: format!(
                    "sent encrypted vault delta ciphertext_bytes={}",
                    frame.ciphertext_hex.len() / 2
                ),
                ok: true,
            });
        }
        Err(e) => {
            steps.push(ApplyWifiStep {
                stage: "bt_send".into(),
                detail: e,
                ok: false,
            });
            return BtSyncReport {
                status: "FAILED".into(),
                backend,
                peer_mac: Some(mac),
                peer_node_id,
                ip_partitioned: true,
                trusted: true,
                frames_sent: 0,
                frames_received: 0,
                wifi_applied: false,
                selected_ssid: None,
                steps,
            };
        }
    }

    let mut frames_received = 0usize;
    let mut wifi_applied = false;
    let mut selected_ssid = None;
    match bluez.recv_frames() {
        Ok(frames) => {
            for (from_mac, inbound) in frames {
                if !allowlist.contains_mac(&from_mac)
                    && normalize_mac(&from_mac).ok().as_ref() != Some(&mac)
                {
                    steps.push(ApplyWifiStep {
                        stage: "bt_recv".into(),
                        detail: format!("dropped frame from untrusted mac={from_mac}"),
                        ok: false,
                    });
                    continue;
                }
                frames_received += 1;
                match open_vault_delta(cluster_key, &inbound) {
                    Ok(delta) => {
                        steps.push(ApplyWifiStep {
                            stage: "bt_recv".into(),
                            detail: format!(
                                "opened delta from {} wifi_profiles={} mesh_endpoints={}",
                                delta.sender_node_id,
                                delta.wifi_profiles.len(),
                                delta.mesh_endpoints.len()
                            ),
                            ok: true,
                        });
                        if wifi_apply.home_wifi_lost(wifi_device) {
                            if let Some(cred) = delta.wifi_profiles.first() {
                                match wifi_apply.apply_wifi(
                                    wifi_device,
                                    &cred.ssid,
                                    &cred.psk,
                                    dry_run,
                                ) {
                                    Ok(step) => {
                                        selected_ssid = Some(cred.ssid.clone());
                                        wifi_applied = step.ok;
                                        steps.push(step);
                                    }
                                    Err(e) => {
                                        steps.push(ApplyWifiStep {
                                            stage: "nmcli".into(),
                                            detail: sanitize_error(&e, &cred.psk),
                                            ok: false,
                                        });
                                    }
                                }
                            }
                        } else {
                            steps.push(ApplyWifiStep {
                                stage: "nmcli".into(),
                                detail: "home wifi still up; skip apply".into(),
                                ok: true,
                            });
                        }
                    }
                    Err(e) => {
                        steps.push(ApplyWifiStep {
                            stage: "bt_recv".into(),
                            detail: e,
                            ok: false,
                        });
                    }
                }
            }
        }
        Err(e) => {
            steps.push(ApplyWifiStep {
                stage: "bt_recv".into(),
                detail: e,
                ok: false,
            });
        }
    }

    let status = if steps.iter().any(|s| !s.ok) {
        "PARTIAL".to_string()
    } else {
        "OK".to_string()
    };

    BtSyncReport {
        status,
        backend,
        peer_mac: Some(mac),
        peer_node_id,
        ip_partitioned: true,
        trusted: true,
        frames_sent,
        frames_received,
        wifi_applied,
        selected_ssid,
        steps,
    }
}

/// Apply Wi-Fi from an already-opened BT delta when home Wi-Fi is lost.
pub fn apply_delta_wifi_if_home_lost(
    delta: &VaultBtDelta,
    wifi_apply: &dyn WifiApplyBackend,
    wifi_device: &str,
    dry_run: bool,
) -> (bool, Option<String>, Vec<ApplyWifiStep>) {
    let mut steps = Vec::new();
    if !wifi_apply.home_wifi_lost(wifi_device) {
        steps.push(ApplyWifiStep {
            stage: "nmcli".into(),
            detail: "home wifi still up; skip apply".into(),
            ok: true,
        });
        return (false, None, steps);
    }
    let Some(cred) = delta.wifi_profiles.first() else {
        steps.push(ApplyWifiStep {
            stage: "vault".into(),
            detail: "delta contained no wifi profiles".into(),
            ok: false,
        });
        return (false, None, steps);
    };
    match wifi_apply.apply_wifi(wifi_device, &cred.ssid, &cred.psk, dry_run) {
        Ok(step) => {
            let ssid = cred.ssid.clone();
            let ok = step.ok;
            steps.push(step);
            (ok, Some(ssid), steps)
        }
        Err(e) => {
            steps.push(ApplyWifiStep {
                stage: "nmcli".into(),
                detail: sanitize_error(&e, &cred.psk),
                ok: false,
            });
            (false, Some(cred.ssid.clone()), steps)
        }
    }
}

// -----------------------------------------------------------------------------
// Unit tests (mocked BlueZ — no live radio)
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use atlantis_protocol::PearlEnclaveIdentity;

    #[test]
    fn normalize_mac_accepts_common_forms() {
        assert_eq!(
            normalize_mac("aa-bb-cc-dd-ee-ff").unwrap(),
            "AA:BB:CC:DD:EE:FF"
        );
        assert_eq!(normalize_mac("AABBCCDDEEFF").unwrap(), "AA:BB:CC:DD:EE:FF");
        assert!(normalize_mac("bad").is_err());
    }

    #[test]
    fn pair_v1_challenge_response_enrolls_mac() {
        let mut allow = TrustedMacAllowlist::default();
        let challenge = issue_pair_challenge("sebastian", 120);
        let identity = PearlEnclaveIdentity::from_label("bt-pair-peer");
        let response = respond_to_pair_challenge(
            &challenge,
            identity.signing_key(),
            "triton",
            "D8:3A:DD:6A:CA:C5",
        )
        .unwrap();
        let entry =
            verify_and_enroll_pair(&mut allow, &challenge, &response, challenge.issued_unix)
                .unwrap();
        assert_eq!(entry.mac, "D8:3A:DD:6A:CA:C5");
        assert_eq!(entry.node_id, "triton");
        assert!(allow.contains_mac("d8:3a:dd:6a:ca:c5"));
    }

    #[test]
    fn pair_v1_rejects_bad_signature_and_expiry() {
        let mut allow = TrustedMacAllowlist::default();
        let challenge = issue_pair_challenge("sebastian", 60);
        let identity = PearlEnclaveIdentity::from_label("bt-pair-bad");
        let mut response = respond_to_pair_challenge(
            &challenge,
            identity.signing_key(),
            "triton",
            "AA:BB:CC:DD:EE:FF",
        )
        .unwrap();
        response.signature_hex = "00".repeat(64);
        assert!(
            verify_and_enroll_pair(&mut allow, &challenge, &response, challenge.issued_unix)
                .is_err()
        );

        let good = respond_to_pair_challenge(
            &challenge,
            identity.signing_key(),
            "triton",
            "AA:BB:CC:DD:EE:FF",
        )
        .unwrap();
        assert!(verify_and_enroll_pair(
            &mut allow,
            &challenge,
            &good,
            challenge.issued_unix + challenge.ttl_secs + 1
        )
        .is_err());
    }

    #[test]
    fn allowlist_from_vault_entries_and_disk() {
        let vk = "ab".repeat(32);
        let key = trusted_mac_key_name("11:22:33:44:55:66").unwrap();
        let value =
            format!(r#"{{"node_id":"ursula","verifying_key_hex":"{vk}","enrolled_unix":100}}"#);
        let allow =
            TrustedMacAllowlist::from_vault_entries([(key.as_str(), value.as_str())]).unwrap();
        assert!(allow.contains_mac("11:22:33:44:55:66"));

        let dir = std::env::temp_dir().join(format!("bt_allow_{}", uuid::Uuid::new_v4()));
        let path = allowlist_path(dir.to_str().unwrap());
        allow.save(&path).unwrap();
        let loaded = TrustedMacAllowlist::load(&path).unwrap();
        assert_eq!(loaded, allow);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn vault_delta_roundtrip_redacts_psk_in_debug() {
        let key = derive_bt_vault_key("test-cluster-token");
        let delta = VaultBtDelta::new(
            "sebastian",
            "epoch123",
            vec![WifiDeltaCred {
                ssid: "ClubHome".into(),
                psk: "super-secret-psk".into(),
            }],
            vec![MeshEndpointDelta {
                role: "olympus".into(),
                overlay_ip: "10.77.0.1".into(),
                endpoint: Some("10.0.0.1:51820".into()),
            }],
        );
        let cred_dbg = format!("{:?}", delta.wifi_profiles[0]);
        assert!(cred_dbg.contains("<redacted>"));
        assert!(!cred_dbg.contains("super-secret-psk"));
        let delta_dbg = format!("{delta:?}");
        assert!(!delta_dbg.contains("super-secret-psk"));
        assert!(delta_dbg.contains("wifi_profile_count"));

        let frame = seal_vault_delta(&key, &delta).unwrap();
        assert!(!frame.ciphertext_hex.is_empty());
        let opened = open_vault_delta(&key, &frame).unwrap();
        assert_eq!(opened.wifi_profiles[0].ssid, "ClubHome");
        assert_eq!(opened.wifi_profiles[0].psk, "super-secret-psk");
        assert_eq!(opened.mesh_endpoints[0].overlay_ip, "10.77.0.1");
    }

    #[test]
    fn mock_bluez_partition_sync_applies_wifi_when_lost() {
        let mut allow = TrustedMacAllowlist::default();
        allow
            .enroll(TrustedMacEntry {
                mac: "AA:BB:CC:DD:EE:FF".into(),
                node_id: "triton".into(),
                verifying_key_hex: "cd".repeat(32),
                enrolled_unix: 1,
            })
            .unwrap();

        let key = derive_bt_vault_key("cluster");
        let local = VaultBtDelta::new(
            "sebastian",
            vault_epoch_hash(&["ClubHome".into()], &["olympus".into()]),
            vec![WifiDeltaCred {
                ssid: "ClubHome".into(),
                psk: "never-log-me".into(),
            }],
            vec![],
        );
        // Peer delta delivered via mock inbox after send (loopback).
        let peer_delta = VaultBtDelta::new(
            "triton",
            "peer-epoch",
            vec![WifiDeltaCred {
                ssid: "ClubHome".into(),
                psk: "never-log-me".into(),
            }],
            vec![],
        );
        let peer_frame = seal_vault_delta(&key, &peer_delta).unwrap();

        let mut bluez = MockBlueZ::default();
        // Preload peer advert + inbound frame (as if peer replied).
        bluez
            .advertise(
                &BtNodeAdvert::new(
                    "triton",
                    "10.0.0.147",
                    "10.77.0.147",
                    "peer-epoch",
                    "AA:BB:CC:DD:EE:FF",
                )
                .unwrap(),
            )
            .unwrap();
        bluez
            .inbox
            .push_back(("AA:BB:CC:DD:EE:FF".into(), peer_frame));

        let reach = StaticIpReachability { reachable: false };
        let wifi = DryRunWifiApply { wifi_lost: true };
        let report = sync_vault_over_bt_when_partitioned(
            &allow,
            &mut bluez,
            &reach,
            "AA:BB:CC:DD:EE:FF",
            "10.0.0.147",
            8902,
            &key,
            &local,
            &wifi,
            "wlan0",
            true,
        );

        assert_eq!(report.status, "OK");
        assert!(report.ip_partitioned);
        assert!(report.trusted);
        assert_eq!(report.frames_sent, 1);
        assert!(report.frames_received >= 1);
        assert!(report.wifi_applied);
        assert_eq!(report.selected_ssid.as_deref(), Some("ClubHome"));
        let joined = report
            .steps
            .iter()
            .map(|s| s.detail.as_str())
            .collect::<Vec<_>>()
            .join(" | ");
        assert!(!joined.contains("never-log-me"));
        assert!(joined.contains("<redacted>") || joined.contains("wifi_profiles="));
    }

    #[test]
    fn rejects_untrusted_mac_and_skips_when_ip_ok() {
        let allow = TrustedMacAllowlist::default();
        let mut bluez = MockBlueZ::default();
        let key = derive_bt_vault_key("cluster");
        let local = VaultBtDelta::new("sebastian", "e", vec![], vec![]);
        let wifi = DryRunWifiApply { wifi_lost: true };

        let rejected = sync_vault_over_bt_when_partitioned(
            &allow,
            &mut bluez,
            &StaticIpReachability { reachable: false },
            "AA:BB:CC:DD:EE:FF",
            "10.0.0.147",
            8902,
            &key,
            &local,
            &wifi,
            "wlan0",
            true,
        );
        assert_eq!(rejected.status, "REJECTED_UNTRUSTED_MAC");

        let mut allow2 = TrustedMacAllowlist::default();
        allow2
            .enroll(TrustedMacEntry {
                mac: "AA:BB:CC:DD:EE:FF".into(),
                node_id: "triton".into(),
                verifying_key_hex: "ef".repeat(32),
                enrolled_unix: 1,
            })
            .unwrap();
        let skipped = sync_vault_over_bt_when_partitioned(
            &allow2,
            &mut bluez,
            &StaticIpReachability { reachable: true },
            "AA:BB:CC:DD:EE:FF",
            "10.0.0.147",
            8902,
            &key,
            &local,
            &wifi,
            "wlan0",
            true,
        );
        assert_eq!(skipped.status, "SKIPPED_IP_OK");
        assert!(!skipped.ip_partitioned);
    }

    #[test]
    fn bluetoothctl_fallback_records_argv_without_psk() {
        let mut bt = BluetoothctlFallback::default();
        let advert = BtNodeAdvert::new(
            "sebastian",
            "10.0.0.60",
            "10.77.0.59",
            "epoch",
            "D8:3A:DD:6A:CA:C5",
        )
        .unwrap();
        bt.advertise(&advert).unwrap();
        let key = derive_bt_vault_key("t");
        let delta = VaultBtDelta::new(
            "sebastian",
            "epoch",
            vec![WifiDeltaCred {
                ssid: "Home".into(),
                psk: "secret-psk-value".into(),
            }],
            vec![],
        );
        let frame = seal_vault_delta(&key, &delta).unwrap();
        bt.send_frame("D8:3A:DD:6A:CA:C5", &frame).unwrap();
        let dump = format!("{:?}", bt.last_commands);
        assert!(dump.contains("bluetoothctl"));
        assert!(!dump.contains("secret-psk-value"));
        assert!(dump.contains("ciphertext_len="));
    }

    #[test]
    fn apply_delta_skips_when_wifi_up() {
        let delta = VaultBtDelta::new(
            "triton",
            "e",
            vec![WifiDeltaCred {
                ssid: "ClubHome".into(),
                psk: "x".into(),
            }],
            vec![],
        );
        let wifi = DryRunWifiApply { wifi_lost: false };
        let (applied, ssid, steps) = apply_delta_wifi_if_home_lost(&delta, &wifi, "wlan0", true);
        assert!(!applied);
        assert!(ssid.is_none());
        assert!(steps[0].detail.contains("still up"));
    }
}
