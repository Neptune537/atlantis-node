//! # Persistent Binary `.nautpak` DRM Scene Cache & Ephemeral Decryption Pool (`solana_programs::nautpak_cache`)
//!
//! Handles persistent disk storage (with atomic manifest checkpoints), dual file-count + byte-quota
//! LRU eviction, compact binary `NAUTPAK2` serialization, and session-authenticated ephemeral RAM
//! unsealing for streamed 3D Gaussian Splats (`.splat`) and glTF (`.glb`) containers.
//!
//! Security invariant: assets remain ChaCha20-Poly1305 encrypted on disk at all times and decrypt
//! solely into ephemeral RAM for a verified `Pearl Enclave` DID session.

use crate::{NautpakAssetVault, NautpakEnvelope, NAUTPAK_MAGIC};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

pub const DEFAULT_NAUTPAK_CACHE_MAX_BYTES: u64 = 512 * 1024 * 1024;
const MANIFEST_FILENAME: &str = "nautpak_cache_manifest.json";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NautpakCacheMetadata {
    pub asset_uri: String,
    pub envelope_file: String,
    pub last_accessed_unix_ms: u64,
    pub last_accessed_tick: u64,
    pub on_disk_bytes: u64,
    pub ciphertext_bytes: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NautpakCacheStats {
    pub hits: u64,
    pub misses: u64,
    pub stores: u64,
    pub evictions: u64,
    pub bytes_on_disk: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedManifest {
    entries: Vec<NautpakCacheMetadata>,
}

/// Persistent `.nautpak` DRM cache manager with dual count & byte-budget LRU eviction.
pub struct StreamedNautpakCacheManager {
    pub vault: NautpakAssetVault,
    pub cache_dir: PathBuf,
    pub max_cached_files: usize,
    pub max_cache_bytes: u64,
    pub index: HashMap<String, NautpakCacheMetadata>,
    pub current_tick: u64,
    pub stats: NautpakCacheStats,
}

impl StreamedNautpakCacheManager {
    pub fn new(
        vault: NautpakAssetVault,
        cache_dir: impl AsRef<Path>,
        max_cached_files: usize,
    ) -> Self {
        Self::with_byte_budget(
            vault,
            cache_dir,
            max_cached_files,
            DEFAULT_NAUTPAK_CACHE_MAX_BYTES,
        )
    }

    pub fn with_byte_budget(
        vault: NautpakAssetVault,
        cache_dir: impl AsRef<Path>,
        max_cached_files: usize,
        max_cache_bytes: u64,
    ) -> Self {
        let dir = cache_dir.as_ref().to_path_buf();
        #[cfg(not(target_arch = "wasm32"))]
        let _ = std::fs::create_dir_all(&dir);

        let mut mgr = Self {
            vault,
            cache_dir: dir,
            max_cached_files: max_cached_files.max(2),
            max_cache_bytes: max_cache_bytes.max(1024),
            index: HashMap::new(),
            current_tick: 0,
            stats: NautpakCacheStats::default(),
        };
        #[cfg(not(target_arch = "wasm32"))]
        mgr.load_manifest_from_disk();
        mgr
    }

    fn now_unix_ms() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    fn sanitize_filename(asset_uri: &str) -> String {
        let mut out = String::with_capacity(asset_uri.len() + 8);
        for ch in asset_uri.chars() {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '.' {
                out.push(ch);
            } else {
                out.push('_');
            }
        }
        if !out.ends_with(".nautpak") {
            out.push_str(".nautpak");
        }
        out
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn load_manifest_from_disk(&mut self) {
        let manifest_path = self.cache_dir.join(MANIFEST_FILENAME);
        let Ok(bytes) = std::fs::read(&manifest_path) else {
            return;
        };
        let Ok(manifest) = serde_json::from_slice::<PersistedManifest>(&bytes) else {
            return;
        };

        let mut total_bytes = 0u64;
        let mut max_tick = 0u64;
        for mut meta in manifest.entries {
            let file_path = self.cache_dir.join(&meta.envelope_file);
            if let Ok(fs_meta) = std::fs::metadata(&file_path) {
                meta.on_disk_bytes = fs_meta.len();
                total_bytes = total_bytes.saturating_add(meta.on_disk_bytes);
                max_tick = max_tick.max(meta.last_accessed_tick);
                self.index.insert(meta.asset_uri.clone(), meta);
            }
        }
        self.stats.bytes_on_disk = total_bytes;
        self.current_tick = max_tick;
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn persist_manifest_atomic(&self) -> Result<(), String> {
        let manifest = PersistedManifest {
            entries: self.index.values().cloned().collect(),
        };
        let bytes = serde_json::to_vec(&manifest).map_err(|e| e.to_string())?;
        let tmp_path = self.cache_dir.join(format!("{}.tmp", MANIFEST_FILENAME));
        let final_path = self.cache_dir.join(MANIFEST_FILENAME);
        std::fs::write(&tmp_path, bytes).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp_path, &final_path).map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Stores a sealed `.nautpak` envelope to disk in compact `NAUTPAK2` binary format.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn store_sealed_envelope(
        &mut self,
        asset_uri: &str,
        envelope: &NautpakEnvelope,
    ) -> Result<PathBuf, String> {
        self.current_tick = self.current_tick.wrapping_add(1);
        let binary = envelope.to_binary_bytes();
        let incoming_bytes = binary.len() as u64;

        // If replacing an existing entry, subtract its current disk size before budget check.
        if let Some(prev) = self.index.get(asset_uri) {
            self.stats.bytes_on_disk = self.stats.bytes_on_disk.saturating_sub(prev.on_disk_bytes);
        }

        self.evict_until_within_budget(incoming_bytes, asset_uri);

        let clean_name = Self::sanitize_filename(asset_uri);
        let target_path = self.cache_dir.join(&clean_name);
        let tmp_target = self.cache_dir.join(format!("{}.tmp", clean_name));
        std::fs::write(&tmp_target, &binary).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp_target, &target_path).map_err(|e| e.to_string())?;

        self.stats.bytes_on_disk = self.stats.bytes_on_disk.saturating_add(incoming_bytes);
        self.stats.stores = self.stats.stores.saturating_add(1);

        self.index.insert(
            asset_uri.to_string(),
            NautpakCacheMetadata {
                asset_uri: asset_uri.to_string(),
                envelope_file: clean_name,
                last_accessed_unix_ms: Self::now_unix_ms(),
                last_accessed_tick: self.current_tick,
                on_disk_bytes: incoming_bytes,
                ciphertext_bytes: envelope.ciphertext.len(),
            },
        );
        self.persist_manifest_atomic()?;

        Ok(target_path)
    }

    /// Reads sealed `.nautpak` (compact binary `NAUTPAK2` or legacy JSON) from disk and unseals
    /// directly into ephemeral RAM for `device_did`.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn read_and_unseal(
        &mut self,
        asset_uri: &str,
        device_did: &str,
    ) -> Result<Vec<u8>, String> {
        self.current_tick = self.current_tick.wrapping_add(1);

        let envelope_file = self
            .index
            .get(asset_uri)
            .map(|m| m.envelope_file.clone())
            .unwrap_or_else(|| Self::sanitize_filename(asset_uri));
        let path = self.cache_dir.join(&envelope_file);
        if !path.exists() {
            self.stats.misses = self.stats.misses.saturating_add(1);
            return Err(format!(
                "Asset not present in local nautpak cache: {}",
                asset_uri
            ));
        }

        let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
        let envelope: NautpakEnvelope = if bytes.len() >= NAUTPAK_MAGIC.len()
            && bytes[..NAUTPAK_MAGIC.len()] == NAUTPAK_MAGIC
        {
            NautpakEnvelope::from_binary_bytes(&bytes)
                .map_err(|e| format!("Invalid binary .nautpak envelope: {}", e))?
        } else {
            serde_json::from_slice(&bytes).map_err(|e| e.to_string())?
        };

        let plaintext = self
            .vault
            .unseal_asset(&envelope, device_did)
            .map_err(|e| format!("Nautpak DRM unseal failed: {:?}", e))?;

        self.stats.hits = self.stats.hits.saturating_add(1);
        let on_disk_bytes = bytes.len() as u64;
        let entry = self.index.entry(asset_uri.to_string()).or_insert_with(|| {
            self.stats.bytes_on_disk = self.stats.bytes_on_disk.saturating_add(on_disk_bytes);
            NautpakCacheMetadata {
                asset_uri: asset_uri.to_string(),
                envelope_file,
                last_accessed_unix_ms: 0,
                last_accessed_tick: 0,
                on_disk_bytes,
                ciphertext_bytes: envelope.ciphertext.len(),
            }
        });
        entry.last_accessed_unix_ms = Self::now_unix_ms();
        entry.last_accessed_tick = self.current_tick;
        let _ = self.persist_manifest_atomic();

        Ok(plaintext)
    }

    pub fn contains(&self, asset_uri: &str) -> bool {
        self.index.contains_key(asset_uri)
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn evict_until_within_budget(&mut self, incoming_bytes: u64, replacing_uri: &str) {
        let mut order: Vec<(String, u64, u64)> = self
            .index
            .iter()
            .filter(|(uri, _)| uri.as_str() != replacing_uri)
            .map(|(k, v)| (k.clone(), v.last_accessed_unix_ms, v.last_accessed_tick))
            .collect();
        order.sort_by_key(|e| (e.1, e.2));

        let mut idx = 0;
        let existing_slots = self
            .index
            .len()
            .saturating_sub(usize::from(self.index.contains_key(replacing_uri)));
        let mut active_slots = existing_slots;

        while idx < order.len()
            && (active_slots >= self.max_cached_files
                || self.stats.bytes_on_disk.saturating_add(incoming_bytes) > self.max_cache_bytes)
        {
            let uri = &order[idx].0;
            if let Some(meta) = self.index.remove(uri) {
                let p = self.cache_dir.join(&meta.envelope_file);
                let _ = std::fs::remove_file(p);
                self.stats.bytes_on_disk =
                    self.stats.bytes_on_disk.saturating_sub(meta.on_disk_bytes);
                self.stats.evictions = self.stats.evictions.saturating_add(1);
                active_slots = active_slots.saturating_sub(1);
            }
            idx += 1;
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn evict_lru(&mut self, count: usize) {
        let mut entries: Vec<(String, u64, u64)> = self
            .index
            .iter()
            .map(|(k, v)| (k.clone(), v.last_accessed_unix_ms, v.last_accessed_tick))
            .collect();

        entries.sort_by_key(|e| (e.1, e.2));
        for (uri, _, _) in entries.into_iter().take(count) {
            if let Some(meta) = self.index.remove(&uri) {
                let p = self.cache_dir.join(&meta.envelope_file);
                let _ = std::fs::remove_file(p);
                self.stats.bytes_on_disk =
                    self.stats.bytes_on_disk.saturating_sub(meta.on_disk_bytes);
                self.stats.evictions = self.stats.evictions.saturating_add(1);
            }
        }
        let _ = self.persist_manifest_atomic();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SolanaProgramError;

    fn temp_cache_dir(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "{}_{}_{}",
            label,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[test]
    fn test_nautpak_binary_codec_roundtrip_and_corruption_rejection() {
        let vault = NautpakAssetVault::new(3, [0x42u8; 32]);
        let did = "did:atlantis:binary_test_01";
        let plaintext = b"NAUTILUS_BINARY_MESHLET_SPLAT_PAYLOAD";
        let env = vault
            .seal_asset("tokyo_tower_splat", did, [0x09; 12], plaintext)
            .unwrap();

        let bin = env.to_binary_bytes();
        assert_eq!(&bin[..8], &NAUTPAK_MAGIC);
        let decoded = NautpakEnvelope::from_binary_bytes(&bin).unwrap();
        assert_eq!(decoded, env);
        assert_eq!(vault.unseal_asset(&decoded, did).unwrap(), plaintext);

        // Truncated input rejected safely
        assert_eq!(
            NautpakEnvelope::from_binary_bytes(&bin[..bin.len() - 1]),
            Err(SolanaProgramError::InvalidNautpakHeader)
        );
        // Bad magic rejected
        let mut bad_magic = bin.clone();
        bad_magic[0] = b'X';
        assert_eq!(
            NautpakEnvelope::from_binary_bytes(&bad_magic),
            Err(SolanaProgramError::InvalidNautpakHeader)
        );
    }

    #[test]
    fn test_nautpak_cache_persistent_manifest_and_lru_across_restart() {
        let master_key = [0x5Au8; 32];
        let vault = NautpakAssetVault::new(1, master_key);
        let temp_dir = temp_cache_dir("nautpak_persist_test");

        let did = "did:atlantis:test_rig_01";
        let forged_did = "did:atlantis:attacker_99";
        let raw_splat_a = b"PLY_3D_GAUSSIAN_SPLAT_BYTES_VENUE_ALPHA_LONG_PAYLOAD";
        let raw_splat_b = b"PLY_3D_GAUSSIAN_SPLAT_BYTES_VENUE_BRAVO_LONG_PAYLOAD";
        let raw_splat_c = b"PLY_3D_GAUSSIAN_SPLAT_BYTES_VENUE_CHARLIE_PAYLOAD";

        {
            let mut mgr = StreamedNautpakCacheManager::new(vault.clone(), &temp_dir, 2);
            let env_a = vault
                .seal_asset("venue_a", did, [0x01; 12], raw_splat_a)
                .unwrap();
            let env_b = vault
                .seal_asset("venue_b", did, [0x02; 12], raw_splat_b)
                .unwrap();

            let path_a = mgr
                .store_sealed_envelope("nautpak://venues/alpha.splat", &env_a)
                .unwrap();
            let _path_b = mgr
                .store_sealed_envelope("nautpak://venues/bravo.splat", &env_b)
                .unwrap();

            // Verify binary magic & no plaintext leaked on disk
            let on_disk = std::fs::read(&path_a).unwrap();
            assert_eq!(&on_disk[..8], &NAUTPAK_MAGIC);
            assert!(!on_disk.windows(raw_splat_a.len()).any(|w| w == raw_splat_a));

            // Access alpha so bravo becomes the LRU entry
            std::thread::sleep(std::time::Duration::from_millis(2));
            let unsealed_a = mgr
                .read_and_unseal("nautpak://venues/alpha.splat", did)
                .unwrap();
            assert_eq!(unsealed_a, raw_splat_a);
        }

        // Simulate process restart: new manager pointing at same cache_dir
        {
            let mut restarted = StreamedNautpakCacheManager::new(vault.clone(), &temp_dir, 2);
            assert!(restarted.contains("nautpak://venues/alpha.splat"));
            assert!(restarted.contains("nautpak://venues/bravo.splat"));
            assert!(restarted.stats.bytes_on_disk > 0);

            // Forged DID must fail DRM unseal
            assert!(restarted
                .read_and_unseal("nautpak://venues/alpha.splat", forged_did)
                .is_err());

            // Storing charlie with max_cached_files=2 must evict bravo (LRU), keeping alpha!
            let env_c = vault
                .seal_asset("venue_c", did, [0x03; 12], raw_splat_c)
                .unwrap();
            restarted
                .store_sealed_envelope("nautpak://venues/charlie.splat", &env_c)
                .unwrap();

            assert!(restarted.contains("nautpak://venues/alpha.splat"));
            assert!(!restarted.contains("nautpak://venues/bravo.splat"));
            assert!(restarted.contains("nautpak://venues/charlie.splat"));
            assert_eq!(restarted.stats.evictions, 1);

            let unsealed_c = restarted
                .read_and_unseal("nautpak://venues/charlie.splat", did)
                .unwrap();
            assert_eq!(unsealed_c, raw_splat_c);
        }

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_nautpak_cache_byte_budget_eviction() {
        let vault = NautpakAssetVault::new(1, [0x77u8; 32]);
        let temp_dir = temp_cache_dir("nautpak_byte_budget");
        let did = "did:atlantis:budget_rig";

        let payload_1 = vec![0xABu8; 800];
        let payload_2 = vec![0xCDu8; 800];
        let env_1 = vault
            .seal_asset("asset_1", did, [0x11; 12], &payload_1)
            .unwrap();
        let env_2 = vault
            .seal_asset("asset_2", did, [0x22; 12], &payload_2)
            .unwrap();

        // Budget of 1024 bytes fits one 800B envelope, not two
        let mut mgr = StreamedNautpakCacheManager::with_byte_budget(vault, &temp_dir, 16, 1024);
        mgr.store_sealed_envelope("nautpak://a1.splat", &env_1)
            .unwrap();
        assert!(mgr.contains("nautpak://a1.splat"));

        mgr.store_sealed_envelope("nautpak://a2.splat", &env_2)
            .unwrap();
        assert!(!mgr.contains("nautpak://a1.splat"));
        assert!(mgr.contains("nautpak://a2.splat"));
        assert!(mgr.stats.bytes_on_disk <= 1024);
        assert_eq!(mgr.stats.evictions, 1);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
