//! Background vault peer autosync (OFF-166).
//!
//! Pushes encrypted vault bundles to reachable LAN/mesh peers and publishes
//! secret-free digests + peer-table advertisements for kuroshio-memory-band
//! 3-node convergence. Raw PSKs / API keys never appear in digests or logs.

use crate::network_vault::{
    is_lan_or_loopback_url, KeyExportBundle, NetworkKeyVault, WIFI_PROFILE_PREFIX, WIFI_PROVIDER,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::{info, warn};

/// Memory-band / peer-table schema version for vault digests.
pub const VAULT_PEER_DIGEST_SCHEMA: &str = "kuroshio.vault_peer_digest.v1";

/// Memory-band event kind used when recording digests.
pub const VAULT_PEER_DIGEST_KIND: &str = "vault_peer_digest";

/// Default autosync interval when `ATLANTIS_VAULT_AUTOSYNC_SECS` is unset.
pub const DEFAULT_AUTOSYNC_INTERVAL_SECS: u64 = 60;

/// On-disk peer table filename under the vault data directory.
pub const PEER_TABLE_FILE: &str = "vault_sync_peers.json";

/// Sidecar digest file written for memory-band pickup.
pub const DIGEST_SIDECAR_FILE: &str = "vault_peer_digest.json";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultPeerAdvert {
    pub node_id: String,
    /// Base URL of the peer home_node HTTP API (e.g. `http://10.0.0.60:8081`).
    pub base_url: String,
    /// `lan` or `mesh` (or other short role labels). Never contains secrets.
    pub role: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultPeerDigest {
    pub schema: String,
    pub node_id: String,
    /// SHA-256 hex over sorted `(key_name, updated_at, sha256(secret))` — no raw secrets.
    pub delta_digest: String,
    /// SHA-256 hex of the on-disk ChaCha20-Poly1305 ciphertext envelope, when present.
    pub ciphertext_digest: Option<String>,
    pub key_count: usize,
    pub wifi_profile_count: usize,
    pub peers: Vec<VaultPeerAdvert>,
    pub updated_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct VaultPeerTable {
    pub peers: Vec<VaultPeerAdvert>,
}

#[derive(Debug, Clone, Default)]
pub struct AutosyncReport {
    pub peers_attempted: usize,
    pub peers_succeeded: usize,
    pub peers_failed: usize,
    pub keys_pushed: usize,
    pub digest: Option<VaultPeerDigest>,
    pub errors: Vec<String>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn hex_digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// Secret-free content digest of vault entries (stable across process restarts).
pub fn compute_delta_digest(vault: &NetworkKeyVault) -> (String, usize, usize) {
    let cache_entries = vault.list_masked();
    let mut wifi_count = 0usize;
    let mut lines: Vec<String> = Vec::with_capacity(cache_entries.len());
    for entry in &cache_entries {
        if entry.provider == WIFI_PROVIDER || entry.key_name.starts_with(WIFI_PROFILE_PREFIX) {
            wifi_count += 1;
        }
        let secret_fp = vault
            .get_key(&entry.key_name)
            .map(|raw| hex_digest(raw.as_bytes()))
            .unwrap_or_default();
        lines.push(format!(
            "{}\0{}\0{}",
            entry.key_name, entry.updated_at, secret_fp
        ));
    }
    lines.sort();
    let mut hasher = Sha256::new();
    for line in &lines {
        hasher.update(line.as_bytes());
        hasher.update(b"\n");
    }
    (
        format!("{:x}", hasher.finalize()),
        cache_entries.len(),
        wifi_count,
    )
}

/// SHA-256 of the encrypted vault file bytes (ciphertext at rest).
pub fn compute_ciphertext_digest(vault: &NetworkKeyVault) -> Option<String> {
    let path = Path::new(vault.data_dir()).join("cluster_vault.enc.json");
    std::fs::read(path).ok().map(|bytes| hex_digest(&bytes))
}

pub fn peer_table_path(data_dir: &str) -> PathBuf {
    Path::new(data_dir).join(PEER_TABLE_FILE)
}

pub fn digest_sidecar_path(data_dir: &str) -> PathBuf {
    Path::new(data_dir).join(DIGEST_SIDECAR_FILE)
}

/// Load peer table from disk (missing file → empty).
pub fn load_peer_table(data_dir: &str) -> VaultPeerTable {
    let path = peer_table_path(data_dir);
    match std::fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
        Err(_) => VaultPeerTable::default(),
    }
}

/// Persist peer table (mode 0600 on Unix).
pub fn save_peer_table(data_dir: &str, table: &VaultPeerTable) -> Result<(), String> {
    let _ = std::fs::create_dir_all(data_dir);
    let path = peer_table_path(data_dir);
    let bytes = serde_json::to_vec_pretty(table).map_err(|e| e.to_string())?;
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
    Ok(())
}

/// Parse `ATLANTIS_VAULT_SYNC_PEERS` (comma-separated base URLs) into adverts.
pub fn peers_from_env(env_value: &str, default_role: &str) -> Vec<VaultPeerAdvert> {
    env_value
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter_map(|url| {
            if !is_lan_or_loopback_url(url) {
                warn!(peer_url = %url, "[vault-autosync] ignoring non-LAN peer URL from env");
                return None;
            }
            let host = url
                .trim_start_matches("http://")
                .trim_start_matches("https://")
                .split('/')
                .next()
                .unwrap_or("peer")
                .split(':')
                .next()
                .unwrap_or("peer");
            Some(VaultPeerAdvert {
                node_id: host.to_string(),
                base_url: url.trim_end_matches('/').to_string(),
                role: default_role.to_string(),
            })
        })
        .collect()
}

/// Merge peer advertisements by `base_url` (last write wins for node_id/role).
pub fn merge_peer_adverts(
    sources: impl IntoIterator<Item = VaultPeerAdvert>,
) -> Vec<VaultPeerAdvert> {
    let mut by_url: BTreeMap<String, VaultPeerAdvert> = BTreeMap::new();
    for advert in sources {
        if !is_lan_or_loopback_url(&advert.base_url) {
            continue;
        }
        let url = advert.base_url.trim_end_matches('/').to_string();
        by_url.insert(
            url.clone(),
            VaultPeerAdvert {
                node_id: advert.node_id,
                base_url: url,
                role: if advert.role.trim().is_empty() {
                    "lan".to_string()
                } else {
                    advert.role
                },
            },
        );
    }
    by_url.into_values().collect()
}

/// Build the current digest advertisement for this node.
pub fn build_vault_peer_digest(
    vault: &NetworkKeyVault,
    node_id: &str,
    peers: &[VaultPeerAdvert],
) -> VaultPeerDigest {
    let (delta_digest, key_count, wifi_profile_count) = compute_delta_digest(vault);
    VaultPeerDigest {
        schema: VAULT_PEER_DIGEST_SCHEMA.to_string(),
        node_id: node_id.to_string(),
        delta_digest,
        ciphertext_digest: compute_ciphertext_digest(vault),
        key_count,
        wifi_profile_count,
        peers: peers.to_vec(),
        updated_ms: now_ms(),
    }
}

/// Write digest sidecar (secret-free) for memory-band / operators.
pub fn write_digest_sidecar(data_dir: &str, digest: &VaultPeerDigest) -> Result<(), String> {
    let _ = std::fs::create_dir_all(data_dir);
    let path = digest_sidecar_path(data_dir);
    let bytes = serde_json::to_vec_pretty(digest).map_err(|e| e.to_string())?;
    // Assert no accidental secret fields in serialized form.
    let text = String::from_utf8_lossy(&bytes);
    if text.contains("\"psk\"") || text.contains("\"api_key\"") {
        return Err("digest sidecar must never contain secret fields".to_string());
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
    Ok(())
}

/// Append a memory-band JSONL event (kind `vault_peer_digest`) when a band dir is configured.
pub fn record_digest_to_memory_band(
    memory_dir: &Path,
    band_node: &str,
    ticket_id: &str,
    digest: &VaultPeerDigest,
) -> Result<(), String> {
    let content = serde_json::to_string(digest).map_err(|e| e.to_string())?;
    if content.contains("\"psk\"") || content.contains("\"api_key\"") {
        return Err("memory-band digest must never contain secret fields".to_string());
    }
    let stamp = now_ms();
    let nonce = (std::process::id() as u64) << 32 | (stamp & 0xffff_ffff);
    // Lightweight event shape matching kuroshio-venture-state::MemoryEvent without a crate dep.
    let id_material = serde_json::to_vec(&(
        band_node,
        ticket_id,
        VAULT_PEER_DIGEST_KIND,
        content.as_str(),
        stamp,
        nonce,
    ))
    .map_err(|e| e.to_string())?;
    let id = hex_digest(&id_material);
    let event = serde_json::json!({
        "id": id,
        "node": band_node,
        "ticket_id": ticket_id,
        "kind": VAULT_PEER_DIGEST_KIND,
        "content": content,
        "created_ms": stamp,
        "nonce": nonce,
    });
    let events_dir = memory_dir.join("events");
    std::fs::create_dir_all(&events_dir).map_err(|e| e.to_string())?;
    let path = events_dir.join(format!("{band_node}.jsonl"));
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    use std::io::Write;
    let mut file = opts.open(&path).map_err(|e| e.to_string())?;
    serde_json::to_writer(&mut file, &event).map_err(|e| e.to_string())?;
    file.write_all(b"\n").map_err(|e| e.to_string())?;
    file.sync_all().map_err(|e| e.to_string())?;
    Ok(())
}

/// HTTP push of a vault export bundle to `{peer}/api/vault/import`.
pub async fn http_push_vault_bundle(
    client: &reqwest::Client,
    peer_base_url: &str,
    cluster_token: &str,
    bundle: &KeyExportBundle,
) -> Result<usize, String> {
    if !is_lan_or_loopback_url(peer_base_url) {
        return Err("peer_url must target loopback or RFC1918 LAN subnet".to_string());
    }
    let target = format!("{}/api/vault/import", peer_base_url.trim_end_matches('/'));
    let response = client
        .post(&target)
        .header("Content-Type", "application/json")
        .header("X-Atlantis-Vault-Token", cluster_token)
        .json(bundle)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !response.status().is_success() {
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        return Err(format!("Peer sync failed: HTTP {status}: {body}"));
    }
    Ok(bundle.keys.len())
}

/// One autosync tick: merge peer sources, push vault to each peer via `push`, publish digest.
pub async fn run_autosync_tick<F, Fut>(
    vault: &NetworkKeyVault,
    node_id: &str,
    local_base_url: Option<&str>,
    env_peers: &str,
    memory_band_dir: Option<&Path>,
    memory_band_node: &str,
    push: F,
) -> AutosyncReport
where
    F: FnMut(String, KeyExportBundle) -> Fut,
    Fut: Future<Output = Result<usize, String>>,
{
    let mut report = AutosyncReport::default();
    let disk = load_peer_table(vault.data_dir());
    let from_env = peers_from_env(env_peers, "lan");
    let mut combined: Vec<VaultPeerAdvert> = disk.peers;
    combined.extend(from_env);

    // Advertise self when a local listen URL is known.
    if let Some(url) = local_base_url {
        if is_lan_or_loopback_url(url) {
            combined.push(VaultPeerAdvert {
                node_id: node_id.to_string(),
                base_url: url.trim_end_matches('/').to_string(),
                role: "local".to_string(),
            });
        }
    }

    let peers = merge_peer_adverts(combined);
    if let Err(e) = save_peer_table(
        vault.data_dir(),
        &VaultPeerTable {
            peers: peers.clone(),
        },
    ) {
        report.errors.push(format!("save peer table: {e}"));
    }

    let digest = build_vault_peer_digest(vault, node_id, &peers);
    if let Err(e) = write_digest_sidecar(vault.data_dir(), &digest) {
        report.errors.push(format!("write digest sidecar: {e}"));
    }
    if let Some(band_dir) = memory_band_dir {
        if let Err(e) = record_digest_to_memory_band(band_dir, memory_band_node, "OFF-166", &digest)
        {
            report.errors.push(format!("memory-band record: {e}"));
        }
    }
    report.digest = Some(digest);

    let bundle = vault.export_cluster_bundle(node_id);
    let mut push = push;
    for peer in &peers {
        // Never push to ourselves.
        if peer.node_id == node_id
            || local_base_url
                .map(|u| u.trim_end_matches('/') == peer.base_url.as_str())
                .unwrap_or(false)
        {
            continue;
        }
        report.peers_attempted += 1;
        match push(peer.base_url.clone(), bundle.clone()).await {
            Ok(n) => {
                report.peers_succeeded += 1;
                report.keys_pushed += n;
                info!(
                    peer = %peer.base_url,
                    keys = n,
                    "[vault-autosync] pushed vault bundle to peer"
                );
            }
            Err(e) => {
                report.peers_failed += 1;
                // Do not log tokens or bundle contents.
                warn!(
                    peer = %peer.base_url,
                    error = %e,
                    "[vault-autosync] peer push failed"
                );
                report.errors.push(format!("{}: {e}", peer.base_url));
            }
        }
    }
    report
}

/// Resolve autosync interval from env (seconds). `0` disables the loop.
pub fn autosync_interval_from_env() -> Option<Duration> {
    match std::env::var("ATLANTIS_VAULT_AUTOSYNC_SECS") {
        Ok(v) => {
            let trimmed = v.trim();
            if trimmed == "0" || trimmed.eq_ignore_ascii_case("off") {
                return None;
            }
            trimmed
                .parse::<u64>()
                .ok()
                .filter(|n| *n > 0)
                .map(Duration::from_secs)
        }
        Err(_) => Some(Duration::from_secs(DEFAULT_AUTOSYNC_INTERVAL_SECS)),
    }
}

/// Spawn the background autosync loop (no-op when interval disabled).
pub fn spawn_vault_autosync_loop(
    vault: Arc<NetworkKeyVault>,
    node_id: String,
    local_base_url: String,
) {
    let Some(interval) = autosync_interval_from_env() else {
        info!("[vault-autosync] disabled (ATLANTIS_VAULT_AUTOSYNC_SECS=0)");
        return;
    };
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            warn!(error = %e, "[vault-autosync] failed to build HTTP client; loop not started");
            return;
        }
    };
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        // Skip the immediate first tick burst so startup can finish.
        ticker.tick().await;
        loop {
            ticker.tick().await;
            let env_peers = std::env::var("ATLANTIS_VAULT_SYNC_PEERS").unwrap_or_default();
            let memory_dir = std::env::var_os("KUROSHIO_MEMORY_DIR").map(PathBuf::from);
            let band_node =
                std::env::var("KUROSHIO_MEMORY_NODE").unwrap_or_else(|_| "workstation".to_string());
            let token = vault.cluster_token().to_string();
            let client = client.clone();
            let report = run_autosync_tick(
                &vault,
                &node_id,
                Some(local_base_url.as_str()),
                &env_peers,
                memory_dir.as_deref(),
                &band_node,
                |peer_url, bundle| {
                    let client = client.clone();
                    let token = token.clone();
                    async move { http_push_vault_bundle(&client, &peer_url, &token, &bundle).await }
                },
            )
            .await;
            info!(
                attempted = report.peers_attempted,
                ok = report.peers_succeeded,
                fail = report.peers_failed,
                keys = report.keys_pushed,
                "[vault-autosync] tick complete"
            );
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network_vault::{SetKeyRequest, WIFI_PROVIDER};
    use std::sync::{Arc, Mutex};
    use uuid::Uuid;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "atlantis_vault_autosync_{}_{}",
            name,
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn delta_digest_stable_and_secret_free() {
        let dir = temp_dir("digest");
        let dir_str = dir.to_string_lossy().to_string();
        let vault = NetworkKeyVault::new(&dir_str, "node-a");
        let psk = "NeverAppearInDigest-psk-zz99";
        vault
            .set_key(SetKeyRequest {
                provider: WIFI_PROVIDER.to_string(),
                key_name: "ClubMesh".into(),
                api_key: psk.into(),
                description: None,
            })
            .unwrap();

        let (d1, keys, wifi) = compute_delta_digest(&vault);
        assert_eq!(keys, 1);
        assert_eq!(wifi, 1);
        assert!(!d1.is_empty());
        assert!(!d1.contains(psk));

        let digest = build_vault_peer_digest(
            &vault,
            "node-a",
            &[VaultPeerAdvert {
                node_id: "peer-b".into(),
                base_url: "http://10.0.0.60:8081".into(),
                role: "lan".into(),
            }],
        );
        let json = serde_json::to_string(&digest).unwrap();
        assert!(!json.contains(psk));
        assert_eq!(digest.schema, VAULT_PEER_DIGEST_SCHEMA);
        assert!(digest.ciphertext_digest.is_some());

        write_digest_sidecar(&dir_str, &digest).unwrap();
        let sidecar = std::fs::read_to_string(digest_sidecar_path(&dir_str)).unwrap();
        assert!(!sidecar.contains(psk));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn merge_peer_adverts_dedupes_and_filters_public() {
        let merged = merge_peer_adverts([
            VaultPeerAdvert {
                node_id: "a".into(),
                base_url: "http://10.0.0.60:8081/".into(),
                role: "lan".into(),
            },
            VaultPeerAdvert {
                node_id: "a-renamed".into(),
                base_url: "http://10.0.0.60:8081".into(),
                role: "mesh".into(),
            },
            VaultPeerAdvert {
                node_id: "evil".into(),
                base_url: "https://evil.example.com".into(),
                role: "lan".into(),
            },
            VaultPeerAdvert {
                node_id: "mesh-pi".into(),
                base_url: "http://10.77.0.147:8081".into(),
                role: "mesh".into(),
            },
        ]);
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].base_url, "http://10.0.0.60:8081");
        assert_eq!(merged[0].node_id, "a-renamed");
        assert_eq!(merged[0].role, "mesh");
        assert_eq!(merged[1].base_url, "http://10.77.0.147:8081");
    }

    #[tokio::test]
    async fn autosync_tick_pushes_to_mocked_peers_only() {
        let dir = temp_dir("tick");
        let dir_str = dir.to_string_lossy().to_string();
        let vault = NetworkKeyVault::new(&dir_str, "local-node");
        vault
            .set_key(SetKeyRequest {
                provider: "gemini".into(),
                key_name: "GEMINI_API_KEY".into(),
                api_key: "AIzaSyTestKeyForAutosyncOnly1234".into(),
                description: None,
            })
            .unwrap();

        save_peer_table(
            &dir_str,
            &VaultPeerTable {
                peers: vec![
                    VaultPeerAdvert {
                        node_id: "local-node".into(),
                        base_url: "http://127.0.0.1:8081".into(),
                        role: "local".into(),
                    },
                    VaultPeerAdvert {
                        node_id: "peer-ok".into(),
                        base_url: "http://10.0.0.60:8081".into(),
                        role: "lan".into(),
                    },
                    VaultPeerAdvert {
                        node_id: "peer-fail".into(),
                        base_url: "http://10.0.0.147:8081".into(),
                        role: "lan".into(),
                    },
                ],
            },
        )
        .unwrap();

        let pushed: Arc<Mutex<Vec<(String, usize)>>> = Arc::new(Mutex::new(Vec::new()));
        let pushed_clone = Arc::clone(&pushed);
        let band = temp_dir("band");

        let report = run_autosync_tick(
            &vault,
            "local-node",
            Some("http://127.0.0.1:8081"),
            "",
            Some(band.as_path()),
            "workstation",
            |url, bundle| {
                let pushed = Arc::clone(&pushed_clone);
                async move {
                    if url.contains("10.0.0.147") {
                        return Err("connection refused".into());
                    }
                    let n = bundle.keys.len();
                    pushed.lock().unwrap().push((url, n));
                    Ok(n)
                }
            },
        )
        .await;

        assert_eq!(report.peers_attempted, 2);
        assert_eq!(report.peers_succeeded, 1);
        assert_eq!(report.peers_failed, 1);
        assert_eq!(report.keys_pushed, 1);
        let got = pushed.lock().unwrap().clone();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, "http://10.0.0.60:8081");
        assert!(report.digest.is_some());
        assert!(digest_sidecar_path(&dir_str).exists());
        let band_log = std::fs::read_to_string(band.join("events/workstation.jsonl")).unwrap();
        assert!(band_log.contains(VAULT_PEER_DIGEST_KIND));
        assert!(!band_log.contains("AIzaSyTestKeyForAutosyncOnly1234"));

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&band);
    }

    #[test]
    fn peers_from_env_parses_lan_urls() {
        let peers = peers_from_env(
            "http://10.0.0.60:8081, https://evil.com, http://10.77.0.1:8081",
            "lan",
        );
        assert_eq!(peers.len(), 2);
        assert_eq!(peers[0].base_url, "http://10.0.0.60:8081");
        assert_eq!(peers[1].role, "lan");
    }
}
