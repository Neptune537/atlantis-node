//! # Atlantis Network Key Vault & Secret Store (ChaCha20-Poly1305 AEAD)
//!
//! Provides encrypted local storage (`cluster_vault.enc.json`, mode 0600) and
//! cluster-token-authenticated LAN distribution of API keys (Gemini, OpenAI,
//! Groq, OpenRouter, Cloudflare, Wi-Fi PSKs, etc.) to authorized cluster nodes
//! and services.
//!
//! Wi-Fi credentials use structured key names `wifi_profile:<ssid>` with
//! provider `"wifi"`. Raw PSKs must never be logged; only masked listings are
//! safe for general vault APIs. Local reconnect tooling pulls secrets via the
//! loopback-only `/api/vault/wifi-profiles` route (token-gated).

use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use tracing::{info, warn};
use uuid::Uuid;

/// Canonical vault key-name prefix for Wi-Fi profiles (`wifi_profile:<ssid>`).
pub const WIFI_PROFILE_PREFIX: &str = "wifi_profile:";

/// Provider string used for Wi-Fi PSK entries on `/api/vault/keys`.
pub const WIFI_PROVIDER: &str = "wifi";

/// Vault key-name prefix for Bluetooth sync trust (`bt_trusted_mac:<MAC>`).
/// Shared schema with `atlantis_pi_services::bluetooth_vault_fallback` (OFF-169).
pub const BT_TRUSTED_MAC_PREFIX: &str = "bt_trusted_mac:";

/// Provider string for Bluetooth trusted-MAC vault entries.
pub const BT_PROVIDER: &str = "bluetooth";

/// Sidecar allowlist filename consumed by `kuroshio_pi_link` Bluetooth fallback.
pub const BT_ALLOWLIST_FILE: &str = "bt_trusted_macs.json";

/// Allowlist document schema id (must match pi_services OFF-169).
pub const BT_ALLOWLIST_SCHEMA: &str = "kuroshio.bt_trusted_macs.v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultKeyEntry {
    pub provider: String,
    pub key_name: String,
    pub masked_value: String,
    pub description: String,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetKeyRequest {
    pub provider: String,
    pub key_name: String,
    pub api_key: String,
    pub description: Option<String>,
}

/// Structured Wi-Fi profile for local reconnect (loopback + vault token only).
///
/// `Debug` redacts the PSK so accidental `tracing` / format logging cannot leak it.
#[derive(Clone, Serialize, Deserialize)]
pub struct WifiProfile {
    pub ssid: String,
    pub key_name: String,
    pub psk: String,
    pub masked_psk: String,
    pub description: String,
    pub updated_at: u64,
}

impl fmt::Debug for WifiProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WifiProfile")
            .field("ssid", &self.ssid)
            .field("key_name", &self.key_name)
            .field("psk", &"<redacted>")
            .field("masked_psk", &self.masked_psk)
            .field("description", &self.description)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Bluetooth trusted-MAC vault entry (OFF-169). No Wi-Fi secrets.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustedBtMac {
    pub mac: String,
    pub key_name: String,
    pub node_id: String,
    pub verifying_key_hex: String,
    pub enrolled_unix: u64,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyExportBundle {
    pub node_id: String,
    pub keys: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPeerRequest {
    pub peer_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultSecuritySummary {
    pub encrypted_at_rest: bool,
    pub cipher: String,
    pub cluster_token_protected: bool,
    pub stored_key_count: usize,
    pub stored_providers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct PlaintextStore {
    keys: HashMap<String, (String, VaultKeyEntry)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EncryptedVaultEnvelope {
    version: u32,
    cipher: String,
    nonce_hex: String,
    ciphertext_hex: String,
}

pub struct NetworkKeyVault {
    data_dir: String,
    enc_file_path: PathBuf,
    master_key: [u8; 32],
    cluster_token: String,
    cache: RwLock<HashMap<String, (String, VaultKeyEntry)>>,
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(hex_str: &str) -> Result<Vec<u8>, String> {
    let s = hex_str.trim();
    if s.len() % 2 != 0 {
        return Err("Odd hex length".to_string());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("Invalid hex character: {}", b as char)),
    }
}

fn set_restrictive_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            let mut perms = meta.permissions();
            perms.set_mode(0o600);
            let _ = std::fs::set_permissions(path, perms);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn mask_secret(secret: &str) -> String {
    let s = secret.trim();
    if s.len() <= 8 {
        return "********".to_string();
    }
    format!("{}...{}", &s[0..4], &s[s.len() - 4..])
}

/// True when the peer socket is IPv4/IPv6 loopback (local-only vault routes).
pub fn is_loopback_socket_addr(addr: SocketAddr) -> bool {
    addr.ip().is_loopback()
}

/// Parses and validates an SSID from a vault key name or bare SSID string.
///
/// Accepts `wifi_profile:<ssid>` or a bare SSID. Rejects empty names, control
/// characters, and SSIDs longer than 32 Unicode scalar values (802.11 limit).
pub fn normalize_wifi_profile_key_name(raw_key_name: &str) -> Result<(String, String), String> {
    let trimmed = raw_key_name.trim();
    if trimmed.is_empty() {
        return Err("wifi profile key_name/SSID must be non-empty".to_string());
    }
    let ssid = trimmed
        .strip_prefix(WIFI_PROFILE_PREFIX)
        .unwrap_or(trimmed)
        .trim();
    if ssid.is_empty() {
        return Err("wifi profile SSID must be non-empty".to_string());
    }
    if ssid.chars().count() > 32 {
        return Err("wifi profile SSID must be at most 32 characters".to_string());
    }
    if ssid
        .chars()
        .any(|c| c.is_control() || c == '\n' || c == '\r')
    {
        return Err("wifi profile SSID must not contain control characters".to_string());
    }
    let key_name = format!("{}{}", WIFI_PROFILE_PREFIX, ssid);
    Ok((key_name, ssid.to_string()))
}

fn ssid_from_wifi_key_name(key_name: &str) -> Option<String> {
    key_name
        .strip_prefix(WIFI_PROFILE_PREFIX)
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty())
}

/// Normalize `bt_trusted_mac:<MAC>` (or bare MAC) to canonical vault key name.
pub fn normalize_bt_trusted_mac_key_name(raw_key_name: &str) -> Result<String, String> {
    let trimmed = raw_key_name.trim();
    if trimmed.is_empty() {
        return Err("bluetooth trusted MAC key_name must be non-empty".to_string());
    }
    let mac_part = trimmed
        .strip_prefix(BT_TRUSTED_MAC_PREFIX)
        .unwrap_or(trimmed)
        .trim();
    let mac = normalize_bt_mac(mac_part)?;
    Ok(format!("{}{}", BT_TRUSTED_MAC_PREFIX, mac))
}

fn mac_from_bt_key_name(key_name: &str) -> Option<String> {
    key_name
        .strip_prefix(BT_TRUSTED_MAC_PREFIX)
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty())
}

fn normalize_bt_mac(raw: &str) -> Result<String, String> {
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

fn parse_bt_trust_value(raw: &str, fallback_unix: u64) -> (String, String, u64) {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
            let node_id = v
                .get("node_id")
                .and_then(|x| x.as_str())
                .unwrap_or("unknown")
                .to_string();
            let verifying_key_hex = v
                .get("verifying_key_hex")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let enrolled_unix = v
                .get("enrolled_unix")
                .and_then(|x| x.as_u64())
                .unwrap_or(fallback_unix);
            return (node_id, verifying_key_hex, enrolled_unix);
        }
    }
    let mut parts = trimmed.splitn(2, '|');
    let node_id = parts.next().unwrap_or("unknown").to_string();
    let verifying_key_hex = parts.next().unwrap_or("").trim().to_ascii_lowercase();
    (node_id, verifying_key_hex, fallback_unix)
}

fn derive_master_key(node_id: &str) -> [u8; 32] {
    let seed = std::env::var("ATLANTIS_VAULT_MASTER_KEY")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| {
            std::fs::read_to_string("/etc/machine-id")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "kuroshio-local-enclave".to_string());

    let mut hasher = Sha256::new();
    hasher.update(b"kuroshio-network-vault-v2:");
    hasher.update(seed.as_bytes());
    hasher.update(b":");
    hasher.update(node_id.as_bytes());
    let digest = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest[..32]);
    key
}

fn load_or_init_cluster_token(data_dir: &str) -> String {
    if let Ok(env_tok) = std::env::var("ATLANTIS_VAULT_TOKEN") {
        let trimmed = env_tok.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }

    let token_path = Path::new(data_dir).join(".vault_cluster_token");
    if token_path.exists() {
        if let Ok(existing) = std::fs::read_to_string(&token_path) {
            let trimmed = existing.trim();
            if !trimmed.is_empty() {
                set_restrictive_permissions(&token_path);
                return trimmed.to_string();
            }
        }
    }

    let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let _ = std::fs::create_dir_all(data_dir);
    if let Err(e) = std::fs::write(&token_path, &token) {
        warn!(
            "[NetworkKeyVault] Could not persist cluster token file: {}",
            e
        );
    } else {
        set_restrictive_permissions(&token_path);
    }
    token
}

/// Validates that a URL targets only loopback or RFC1918 LAN IP ranges (`10.0.0.0/8`,
/// `192.168.0.0/16`, `172.16.0.0/12`, `127.0.0.1`, `localhost`) so cluster keys cannot
/// be pushed to public external hosts.
pub fn is_lan_or_loopback_url(url: &str) -> bool {
    let trimmed = url.trim();
    let rest = if let Some(r) = trimmed.strip_prefix("http://") {
        r
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        r
    } else {
        return false;
    };

    let host_port = rest.split('/').next().unwrap_or("");
    if host_port.is_empty() || host_port.contains('@') {
        return false;
    }
    let host = host_port
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if host == "localhost" || host == "127.0.0.1" {
        return true;
    }
    if host.starts_with("10.") || host.starts_with("192.168.") {
        return host.split('.').count() == 4
            && host.split('.').all(|oct| oct.parse::<u8>().is_ok());
    }
    if let Some(after_172) = host.strip_prefix("172.") {
        let parts: Vec<&str> = after_172.split('.').collect();
        if parts.len() == 3 && parts.iter().all(|oct| oct.parse::<u8>().is_ok()) {
            if let Ok(second) = parts[0].parse::<u8>() {
                return (16..=31).contains(&second);
            }
        }
    }
    false
}

impl NetworkKeyVault {
    pub fn new(data_dir: &str, node_id: &str) -> Self {
        let _ = std::fs::create_dir_all(data_dir);
        let enc_file_path = Path::new(data_dir).join("cluster_vault.enc.json");
        let legacy_file_path = Path::new(data_dir).join("cluster_vault.json");
        let master_key = derive_master_key(node_id);
        let cluster_token = load_or_init_cluster_token(data_dir);

        let vault = Self {
            data_dir: data_dir.to_string(),
            enc_file_path,
            master_key,
            cluster_token,
            cache: RwLock::new(HashMap::new()),
        };

        vault.load_or_migrate(&legacy_file_path);
        vault
    }

    pub fn data_dir(&self) -> &str {
        &self.data_dir
    }

    pub fn cluster_token(&self) -> &str {
        &self.cluster_token
    }

    /// Constant-time comparison of candidate cluster token.
    pub fn verify_cluster_token(&self, candidate: &str) -> bool {
        let a = self.cluster_token.as_bytes();
        let b = candidate.trim().as_bytes();
        if a.is_empty() || a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for (x, y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        diff == 0
    }

    fn load_or_migrate(&self, legacy_file_path: &Path) {
        if self.enc_file_path.exists() {
            if let Ok(bytes) = std::fs::read(&self.enc_file_path) {
                match serde_json::from_slice::<EncryptedVaultEnvelope>(&bytes) {
                    Ok(env) => match self.decrypt_envelope(&env) {
                        Ok(store) => {
                            let mut cache = self.cache.write().unwrap();
                            *cache = store
                                .keys
                                .into_iter()
                                .filter(|(k, (raw, _))| {
                                    !k.trim().is_empty() && !raw.trim().is_empty()
                                })
                                .collect();
                            info!(
                                "[NetworkKeyVault] Loaded {} ChaCha20-Poly1305 encrypted keys from {:?}",
                                cache.len(),
                                self.enc_file_path
                            );
                            if legacy_file_path.exists() {
                                let _ = std::fs::remove_file(legacy_file_path);
                            }
                            return;
                        }
                        Err(e) => {
                            warn!(
                                "[NetworkKeyVault] Failed decrypting {:?}: {}",
                                self.enc_file_path, e
                            );
                        }
                    },
                    Err(e) => {
                        warn!("[NetworkKeyVault] Invalid encrypted vault envelope: {}", e);
                    }
                }
            }
        }

        if legacy_file_path.exists() {
            if let Ok(bytes) = std::fs::read(legacy_file_path) {
                if let Ok(store) = serde_json::from_slice::<PlaintextStore>(&bytes) {
                    let filtered: HashMap<String, (String, VaultKeyEntry)> = store
                        .keys
                        .into_iter()
                        .filter(|(k, (raw, _))| !k.trim().is_empty() && !raw.trim().is_empty())
                        .collect();
                    let count = filtered.len();
                    {
                        let mut cache = self.cache.write().unwrap();
                        *cache = filtered;
                    }
                    if let Err(e) = self.persist_encrypted() {
                        warn!("[NetworkKeyVault] Failed migrating legacy vault: {}", e);
                    } else {
                        let _ = std::fs::remove_file(legacy_file_path);
                        info!(
                            "[NetworkKeyVault] Migrated {} legacy keys into encrypted {:?}",
                            count, self.enc_file_path
                        );
                    }
                    return;
                }
            }
        }

        // Ensure an initialized encrypted vault exists at rest
        if !self.enc_file_path.exists() {
            let _ = self.persist_encrypted();
        }
    }

    fn decrypt_envelope(&self, env: &EncryptedVaultEnvelope) -> Result<PlaintextStore, String> {
        let nonce_bytes = hex_decode(&env.nonce_hex)?;
        if nonce_bytes.len() != 12 {
            return Err("Invalid nonce length".to_string());
        }
        let ciphertext = hex_decode(&env.ciphertext_hex)?;
        let cipher = ChaCha20Poly1305::new_from_slice(&self.master_key)
            .map_err(|e| format!("Cipher init error: {}", e))?;
        let nonce = Nonce::from_slice(&nonce_bytes);
        let plaintext = cipher
            .decrypt(nonce, ciphertext.as_ref())
            .map_err(|_| "AEAD decryption authentication failed".to_string())?;
        serde_json::from_slice::<PlaintextStore>(&plaintext).map_err(|e| e.to_string())
    }

    fn persist_encrypted(&self) -> Result<(), String> {
        let snapshot = {
            let cache = self.cache.read().unwrap();
            PlaintextStore {
                keys: cache.clone(),
            }
        };
        let plaintext = serde_json::to_vec(&snapshot).map_err(|e| e.to_string())?;

        let mut nonce_bytes = [0u8; 12];
        let uuid_bytes = Uuid::new_v4();
        nonce_bytes.copy_from_slice(&uuid_bytes.as_bytes()[..12]);

        let cipher = ChaCha20Poly1305::new_from_slice(&self.master_key)
            .map_err(|e| format!("Cipher init error: {}", e))?;
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(nonce, plaintext.as_ref())
            .map_err(|_| "AEAD encryption error".to_string())?;

        let env = EncryptedVaultEnvelope {
            version: 2,
            cipher: "ChaCha20-Poly1305".to_string(),
            nonce_hex: hex_encode(&nonce_bytes),
            ciphertext_hex: hex_encode(&ciphertext),
        };
        let bytes = serde_json::to_vec_pretty(&env).map_err(|e| e.to_string())?;
        std::fs::write(&self.enc_file_path, bytes).map_err(|e| e.to_string())?;
        set_restrictive_permissions(&self.enc_file_path);
        Ok(())
    }

    pub fn set_key(&self, req: SetKeyRequest) -> Result<VaultKeyEntry, String> {
        let api_key = req.api_key.trim().to_string();
        let provider = req.provider.trim().to_ascii_lowercase();

        if api_key.is_empty() {
            return Err("key_name and api_key must be non-empty".to_string());
        }

        let provider_eff = if provider.is_empty() {
            "custom".to_string()
        } else {
            provider
        };

        let (key_name, provider_eff) = if provider_eff == WIFI_PROVIDER {
            let (normalized, _ssid) = normalize_wifi_profile_key_name(&req.key_name)?;
            (normalized, WIFI_PROVIDER.to_string())
        } else if provider_eff == BT_PROVIDER
            || req.key_name.trim().starts_with(BT_TRUSTED_MAC_PREFIX)
        {
            let normalized = normalize_bt_trusted_mac_key_name(&req.key_name)?;
            (normalized, BT_PROVIDER.to_string())
        } else {
            let key_name = req.key_name.trim().to_string();
            if key_name.is_empty() {
                return Err("key_name and api_key must be non-empty".to_string());
            }
            (key_name, provider_eff)
        };

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let masked = mask_secret(&api_key);
        let desc = req
            .description
            .map(|d| d.trim().to_string())
            .filter(|d| !d.is_empty())
            .unwrap_or_else(|| {
                if provider_eff == WIFI_PROVIDER {
                    format!(
                        "Wi-Fi profile {}",
                        ssid_from_wifi_key_name(&key_name).unwrap_or_else(|| key_name.clone())
                    )
                } else if provider_eff == BT_PROVIDER {
                    format!(
                        "Bluetooth trusted MAC {}",
                        mac_from_bt_key_name(&key_name).unwrap_or_else(|| key_name.clone())
                    )
                } else {
                    format!("Cluster {} key", provider_eff)
                }
            });

        let entry = VaultKeyEntry {
            key_name: key_name.clone(),
            provider: provider_eff.clone(),
            masked_value: masked,
            description: desc,
            updated_at: now,
        };

        // Log metadata only — never the raw secret / PSK.
        info!(
            key_name = %entry.key_name,
            provider = %entry.provider,
            masked = %entry.masked_value,
            "[NetworkKeyVault] Stored vault entry"
        );

        {
            let mut cache = self.cache.write().unwrap();
            cache.insert(key_name, (api_key, entry.clone()));
        }
        self.persist_encrypted()?;
        if entry.provider == BT_PROVIDER {
            // Refresh pi_link allowlist sidecar (secret-free).
            let _ = self.write_bt_allowlist_sidecar();
        }
        Ok(entry)
    }

    /// Secret-free Bluetooth trusted-MAC entries for OFF-169 pi_link allowlist sync.
    pub fn list_trusted_bt_macs(&self) -> Vec<TrustedBtMac> {
        let cache = self.cache.read().unwrap();
        let mut out: Vec<TrustedBtMac> = cache
            .iter()
            .filter_map(|(name, (raw, entry))| {
                if entry.provider != BT_PROVIDER && !name.starts_with(BT_TRUSTED_MAC_PREFIX) {
                    return None;
                }
                let mac =
                    mac_from_bt_key_name(name).or_else(|| mac_from_bt_key_name(&entry.key_name))?;
                let (node_id, verifying_key_hex, enrolled_unix) =
                    parse_bt_trust_value(raw, entry.updated_at);
                Some(TrustedBtMac {
                    mac,
                    key_name: entry.key_name.clone(),
                    node_id,
                    verifying_key_hex,
                    enrolled_unix,
                    description: entry.description.clone(),
                })
            })
            .collect();
        out.sort_by(|a, b| a.mac.cmp(&b.mac));
        out
    }

    /// Write `bt_trusted_macs.json` (0600) for `kuroshio_pi_link` — never includes Wi-Fi PSKs.
    pub fn write_bt_allowlist_sidecar(&self) -> Result<PathBuf, String> {
        let path = Path::new(&self.data_dir).join(BT_ALLOWLIST_FILE);
        let entries: Vec<serde_json::Value> = self
            .list_trusted_bt_macs()
            .into_iter()
            .map(|e| {
                serde_json::json!({
                    "mac": e.mac,
                    "node_id": e.node_id,
                    "verifying_key_hex": e.verifying_key_hex,
                    "enrolled_unix": e.enrolled_unix,
                })
            })
            .collect();
        let doc = serde_json::json!({
            "schema": BT_ALLOWLIST_SCHEMA,
            "entries": entries,
        });
        let bytes = serde_json::to_vec_pretty(&doc).map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&bytes);
        if text.contains("\"psk\"") {
            return Err("bt allowlist sidecar must never contain wifi psk fields".into());
        }
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::write(&path, bytes).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = std::fs::metadata(&path) {
                let mut perms = meta.permissions();
                perms.set_mode(0o600);
                let _ = std::fs::set_permissions(&path, perms);
            }
        }
        Ok(path)
    }

    /// Returns structured Wi-Fi profiles (including PSK) for local reconnect tooling.
    ///
    /// Callers must enforce loopback + vault-token gates before exposing this list.
    pub fn list_wifi_profiles(&self) -> Vec<WifiProfile> {
        let cache = self.cache.read().unwrap();
        let mut profiles: Vec<WifiProfile> = cache
            .iter()
            .filter_map(|(name, (raw, entry))| {
                if entry.provider != WIFI_PROVIDER && !name.starts_with(WIFI_PROFILE_PREFIX) {
                    return None;
                }
                let ssid = ssid_from_wifi_key_name(name)
                    .or_else(|| ssid_from_wifi_key_name(&entry.key_name))?;
                Some(WifiProfile {
                    ssid,
                    key_name: entry.key_name.clone(),
                    psk: raw.clone(),
                    masked_psk: entry.masked_value.clone(),
                    description: entry.description.clone(),
                    updated_at: entry.updated_at,
                })
            })
            .collect();
        profiles.sort_by(|a, b| a.ssid.cmp(&b.ssid));
        profiles
    }

    pub fn delete_key(&self, key_name: &str) -> Result<bool, String> {
        let trimmed = key_name.trim();
        if trimmed.is_empty() {
            return Err("key_name must be non-empty".to_string());
        }
        let removed = {
            let mut cache = self.cache.write().unwrap();
            cache.remove(trimmed).is_some()
        };
        if removed {
            self.persist_encrypted()?;
        }
        Ok(removed)
    }

    pub fn list_masked(&self) -> Vec<VaultKeyEntry> {
        let cache = self.cache.read().unwrap();
        let mut entries: Vec<VaultKeyEntry> =
            cache.values().map(|(_, entry)| entry.clone()).collect();
        entries.sort_by(|a, b| a.key_name.cmp(&b.key_name));
        entries
    }

    pub fn get_key(&self, key_name: &str) -> Option<String> {
        let cache = self.cache.read().unwrap();
        cache
            .get(key_name.trim())
            .map(|(raw, _)| raw.clone())
            .filter(|s| !s.trim().is_empty())
    }

    pub fn export_cluster_bundle(&self, node_id: &str) -> KeyExportBundle {
        let cache = self.cache.read().unwrap();
        let mut keys = HashMap::new();
        for (name, (raw, _)) in cache.iter() {
            if !name.trim().is_empty() && !raw.trim().is_empty() {
                keys.insert(name.clone(), raw.clone());
            }
        }
        KeyExportBundle {
            node_id: node_id.to_string(),
            keys,
        }
    }

    pub fn import_cluster_bundle(&self, bundle: KeyExportBundle) -> Result<usize, String> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut imported = 0usize;
        {
            let mut cache = self.cache.write().unwrap();
            for (name, raw) in bundle.keys {
                let k = name.trim().to_string();
                let v = raw.trim().to_string();
                if k.is_empty() || v.is_empty() {
                    continue;
                }
                let provider = if k.starts_with(WIFI_PROFILE_PREFIX) {
                    WIFI_PROVIDER
                } else if k.starts_with("GEMINI") {
                    "gemini"
                } else if k.starts_with("OPENAI") {
                    "openai"
                } else if k.starts_with("XAI") {
                    "xai"
                } else if k.starts_with("GROQ") {
                    "groq"
                } else if k.starts_with("OPENROUTER") {
                    "openrouter"
                } else if k.starts_with("CLOUDFLARE") {
                    "cloudflare"
                } else {
                    "synced"
                }
                .to_string();
                let entry = VaultKeyEntry {
                    key_name: k.clone(),
                    provider,
                    masked_value: mask_secret(&v),
                    description: format!("Synced from peer {}", bundle.node_id),
                    updated_at: now,
                };
                cache.insert(k, (v, entry));
                imported += 1;
            }
        }
        if imported > 0 {
            self.persist_encrypted()?;
        }
        Ok(imported)
    }

    pub fn vault_security_summary(&self) -> VaultSecuritySummary {
        let cache = self.cache.read().unwrap();
        let mut providers: Vec<String> = cache.values().map(|(_, e)| e.provider.clone()).collect();
        providers.sort();
        providers.dedup();
        VaultSecuritySummary {
            encrypted_at_rest: true,
            cipher: "ChaCha20-Poly1305".to_string(),
            cluster_token_protected: !self.cluster_token.is_empty(),
            stored_key_count: cache.len(),
            stored_providers: providers,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("atlantis_vault_test_{}_{}", name, Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_vault_chacha20_roundtrip_and_disk_encryption() {
        let dir = temp_dir("enc_roundtrip");
        let dir_str = dir.to_string_lossy().to_string();
        let secret = "AIzaSySecretKeyNeverPlaintextOnDisk9876";

        {
            let vault = NetworkKeyVault::new(&dir_str, "test-node-1");
            let entry = vault
                .set_key(SetKeyRequest {
                    provider: "gemini".to_string(),
                    key_name: "GEMINI_API_KEY".to_string(),
                    api_key: secret.to_string(),
                    description: Some("Test Gemini 4 key".to_string()),
                })
                .expect("should encrypt and store key");

            assert_eq!(entry.masked_value, "AIza...9876");
            assert_eq!(vault.get_key("GEMINI_API_KEY").as_deref(), Some(secret));
        }

        // Verify raw secret is NOT in plaintext on disk
        let enc_path = dir.join("cluster_vault.enc.json");
        let on_disk = std::fs::read_to_string(&enc_path).expect("encrypted vault file must exist");
        assert!(on_disk.contains("ChaCha20-Poly1305"));
        assert!(
            !on_disk.contains(secret),
            "raw secret must never be stored in plaintext"
        );

        // Reload from disk and verify decryption
        let reloaded = NetworkKeyVault::new(&dir_str, "test-node-1");
        assert_eq!(reloaded.get_key("GEMINI_API_KEY").as_deref(), Some(secret));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_vault_rejects_empty_key_and_supports_delete() {
        let dir = temp_dir("empty_delete");
        let dir_str = dir.to_string_lossy().to_string();
        let vault = NetworkKeyVault::new(&dir_str, "test-node-2");

        let err = vault
            .set_key(SetKeyRequest {
                provider: "gemini".to_string(),
                key_name: "GEMINI_API_KEY".to_string(),
                api_key: "   ".to_string(),
                description: None,
            })
            .expect_err("empty api_key must be rejected");
        assert!(err.contains("non-empty"));

        vault
            .set_key(SetKeyRequest {
                provider: "openai".to_string(),
                key_name: "OPENAI_API_KEY".to_string(),
                api_key: "sk-proj-test-1234567890".to_string(),
                description: None,
            })
            .unwrap();
        assert_eq!(vault.list_masked().len(), 1);
        assert!(vault.delete_key("OPENAI_API_KEY").unwrap());
        assert!(!vault.delete_key("OPENAI_API_KEY").unwrap());
        assert_eq!(vault.list_masked().len(), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_vault_cluster_token_verification_and_lan_url_guard() {
        let dir = temp_dir("token_lan");
        let dir_str = dir.to_string_lossy().to_string();
        let vault = NetworkKeyVault::new(&dir_str, "test-node-3");

        let tok = vault.cluster_token().to_string();
        assert!(!tok.is_empty());
        assert!(vault.verify_cluster_token(&tok));
        assert!(!vault.verify_cluster_token("wrong-token"));

        assert!(is_lan_or_loopback_url("http://127.0.0.1:8081"));
        assert!(is_lan_or_loopback_url("http://localhost:8081"));
        assert!(is_lan_or_loopback_url("http://10.0.0.58:8081"));
        assert!(is_lan_or_loopback_url("http://192.168.1.42:8081"));
        assert!(is_lan_or_loopback_url("http://172.16.0.10:8081"));
        assert!(!is_lan_or_loopback_url("http://172.32.0.10:8081"));
        assert!(!is_lan_or_loopback_url("https://evil.example.com"));
        assert!(!is_lan_or_loopback_url("ftp://10.0.0.58"));

        assert!(is_loopback_socket_addr("127.0.0.1:8081".parse().unwrap()));
        assert!(is_loopback_socket_addr("[::1]:8081".parse().unwrap()));
        assert!(!is_loopback_socket_addr("10.0.0.58:8081".parse().unwrap()));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_wifi_profile_set_list_and_psk_never_logged() {
        let dir = temp_dir("wifi_profiles");
        let dir_str = dir.to_string_lossy().to_string();
        let vault = NetworkKeyVault::new(&dir_str, "test-node-wifi");
        let psk = "SuperSecretWifiPsk-NeverLog-9f3a";

        let entry = vault
            .set_key(SetKeyRequest {
                provider: WIFI_PROVIDER.to_string(),
                key_name: "ClubHomeMesh".to_string(),
                api_key: psk.to_string(),
                description: Some("WPA2 club AP".to_string()),
            })
            .expect("wifi profile set should succeed");

        assert_eq!(entry.provider, WIFI_PROVIDER);
        assert_eq!(entry.key_name, "wifi_profile:ClubHomeMesh");
        assert_eq!(entry.masked_value, mask_secret(psk));
        assert!(!entry.masked_value.contains(psk));

        // Bare SSID and prefixed key_name both normalize.
        let (prefixed, ssid) =
            normalize_wifi_profile_key_name("wifi_profile:ClubHomeMesh").unwrap();
        assert_eq!(prefixed, "wifi_profile:ClubHomeMesh");
        assert_eq!(ssid, "ClubHomeMesh");

        let masked_listing = vault.list_masked();
        assert_eq!(masked_listing.len(), 1);
        assert_eq!(masked_listing[0].provider, WIFI_PROVIDER);
        assert!(!format!("{:?}", masked_listing[0]).contains(psk));
        assert!(!serde_json::to_string(&masked_listing[0])
            .unwrap()
            .contains(psk));

        let profiles = vault.list_wifi_profiles();
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].ssid, "ClubHomeMesh");
        assert_eq!(profiles[0].psk, psk);
        assert_eq!(profiles[0].key_name, "wifi_profile:ClubHomeMesh");

        let debug = format!("{:?}", profiles[0]);
        assert!(
            debug.contains("<redacted>"),
            "WifiProfile Debug must redact PSK"
        );
        assert!(
            !debug.contains(psk),
            "WifiProfile Debug must never include raw PSK"
        );

        // Encrypted disk must not store the raw PSK in plaintext.
        let on_disk = std::fs::read_to_string(dir.join("cluster_vault.enc.json")).unwrap();
        assert!(!on_disk.contains(psk));

        assert!(normalize_wifi_profile_key_name("").is_err());
        assert!(normalize_wifi_profile_key_name("wifi_profile:").is_err());
        assert!(normalize_wifi_profile_key_name(&"x".repeat(33)).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_bt_trusted_mac_vault_and_allowlist_sidecar() {
        let dir = temp_dir("bt_trusted");
        let dir_str = dir.to_string_lossy().to_string();
        let vault = NetworkKeyVault::new(&dir_str, "test-node-bt");
        let vk = "ab".repeat(32);
        let value =
            format!(r#"{{"node_id":"triton","verifying_key_hex":"{vk}","enrolled_unix":42}}"#);

        let entry = vault
            .set_key(SetKeyRequest {
                provider: BT_PROVIDER.to_string(),
                key_name: "d8:3a:dd:6a:ca:c5".to_string(),
                api_key: value,
                description: None,
            })
            .expect("bt trust set should succeed");
        assert_eq!(entry.provider, BT_PROVIDER);
        assert_eq!(entry.key_name, "bt_trusted_mac:D8:3A:DD:6A:CA:C5");

        let listed = vault.list_trusted_bt_macs();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].mac, "D8:3A:DD:6A:CA:C5");
        assert_eq!(listed[0].node_id, "triton");
        assert_eq!(listed[0].verifying_key_hex, vk);

        let path = vault.write_bt_allowlist_sidecar().unwrap();
        assert!(path.ends_with(BT_ALLOWLIST_FILE));
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains(BT_ALLOWLIST_SCHEMA));
        assert!(text.contains("D8:3A:DD:6A:CA:C5"));
        assert!(!text.contains("\"psk\""));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
