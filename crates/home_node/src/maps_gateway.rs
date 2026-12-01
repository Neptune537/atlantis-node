//! # Pure-Rust Vault-Backed Google Maps 4-API Gateway & 3-Tier Lazy Cloudflare R2 Render Cache
//!
//! Reads `GOOGLE_MAPS_API_KEY` (and optional `CLOUDFLARE_API_TOKEN` / `R2_ACCESS_KEY_ID` +
//! `R2_SECRET_ACCESS_KEY`) strictly server-side from `NetworkKeyVault`. Never leaks keys to
//! clients or logs.
//!
//! ## Cache Hierarchy
//! 1. **L1 Local Disk Cache** (`<data_dir>/maps_cache/<category>/`) with `.meta.json` sidecars,
//!    SHA-256 ETag validation, and TTL expiry.
//! 2. **L2 Shared Cloudflare R2 Network Cache** (`renders.tr7n7t7.com` read-through + optional
//!    pure-Rust Cloudflare R2 write-through via REST API token or S3 SigV4 `ring::hmac`).
//! 3. **L3 Origin** (Google Maps Platform 3D Tiles, Elevation, 2D Map Tiles, Places New, Routes).

use crate::network_vault::NetworkKeyVault;
use ring::hmac;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;
use tracing::{debug, warn};

const NDEM_MAGIC: [u8; 8] = *b"NAUTDEM1";
pub const MAX_RENDER_ARTIFACT_BYTES: usize = 32 * 1024 * 1024;
const DEFAULT_3DTILES_TTL_SECS: u64 = 3_600;
const DEFAULT_2DTILES_TTL_SECS: u64 = 86_400;
const DEFAULT_DEM_TTL_SECS: u64 = 604_800;
const DEFAULT_PLACES_TTL_SECS: u64 = 86_400;
const DEFAULT_ROUTES_TTL_SECS: u64 = 3_600;
const DEFAULT_RENDER_TTL_SECS: u64 = 31_536_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheEntryMeta {
    pub cache_key: String,
    pub content_type: String,
    pub sha256: String,
    pub etag: String,
    pub cached_at_unix: u64,
    pub ttl_secs: u64,
    pub revision: u64,
    pub source_tier: String,
}

#[derive(Debug, Clone)]
pub struct CachedPayload {
    pub bytes: Vec<u8>,
    pub meta: CacheEntryMeta,
    pub cache_header: &'static str,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MapsCacheStats {
    pub l1_hits: u64,
    pub l2_cf_hits: u64,
    pub l3_origin_fetches: u64,
    pub r2_uploads: u64,
    pub render_puts: u64,
    pub cached_entries: u64,
    pub cached_bytes: u64,
    pub google_maps_key_loaded: bool,
    pub cloudflare_read_base: String,
    pub cloudflare_r2_bucket: String,
    pub cloudflare_write_enabled: bool,
    pub cache_root: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RenderPutReceipt {
    pub artifact_key: String,
    pub sha256: String,
    pub etag: String,
    pub bytes: usize,
    pub revision: u64,
    pub l1_saved: bool,
    pub r2_synced: bool,
    pub public_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElevationCoord {
    pub lat_deg: f64,
    pub lon_deg: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElevationBatchRequest {
    pub locations: Vec<ElevationCoord>,
    #[serde(default)]
    pub refresh: bool,
}

#[derive(Debug, Clone)]
pub enum GatewayError {
    BadRequest(String),
    NotFound(String),
    MissingKey(String),
    Upstream { status: u16, message: String },
    Internal(String),
}

impl GatewayError {
    pub fn status_and_json(&self) -> (axum::http::StatusCode, serde_json::Value) {
        use axum::http::StatusCode;
        match self {
            Self::BadRequest(msg) => (
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": "bad_request", "message": msg }),
            ),
            Self::NotFound(msg) => (
                StatusCode::NOT_FOUND,
                serde_json::json!({ "error": "not_found", "message": msg }),
            ),
            Self::MissingKey(msg) => (
                StatusCode::SERVICE_UNAVAILABLE,
                serde_json::json!({ "error": "missing_vault_key", "message": msg }),
            ),
            Self::Upstream { status, message } => {
                let code = StatusCode::from_u16(*status).unwrap_or(StatusCode::BAD_GATEWAY);
                (
                    code,
                    serde_json::json!({
                        "error": "upstream_google_maps_error",
                        "upstream_status": status,
                        "message": message
                    }),
                )
            }
            Self::Internal(msg) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                serde_json::json!({ "error": "internal_error", "message": msg }),
            ),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CubeFace {
    PosX,
    NegX,
    PosY,
    NegY,
    PosZ,
    NegZ,
}

impl CubeFace {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "PosX" => Some(Self::PosX),
            "NegX" => Some(Self::NegX),
            "PosY" => Some(Self::PosY),
            "NegY" => Some(Self::NegY),
            "PosZ" => Some(Self::PosZ),
            "NegZ" => Some(Self::NegZ),
            _ => None,
        }
    }

    /// Exact basis axes matching `nautilus_world::cubesphere::CubeFace::basis_axes`.
    fn basis_axes(&self) -> ([f64; 3], [f64; 3], [f64; 3]) {
        match self {
            Self::PosX => ([1.0, 0.0, 0.0], [0.0, 0.0, -1.0], [0.0, 1.0, 0.0]),
            Self::NegX => ([-1.0, 0.0, 0.0], [0.0, 0.0, 1.0], [0.0, 1.0, 0.0]),
            Self::PosY => ([0.0, 1.0, 0.0], [1.0, 0.0, 0.0], [0.0, 0.0, -1.0]),
            Self::NegY => ([0.0, -1.0, 0.0], [1.0, 0.0, 0.0], [0.0, 0.0, 1.0]),
            Self::PosZ => ([0.0, 0.0, 1.0], [1.0, 0.0, 0.0], [0.0, 1.0, 0.0]),
            Self::NegZ => ([0.0, 0.0, -1.0], [-1.0, 0.0, 0.0], [0.0, 1.0, 0.0]),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDemTileId {
    pub body_id: String,
    pub face: CubeFace,
    pub level: u8,
    pub quad_x: u32,
    pub quad_y: u32,
}

impl ParsedDemTileId {
    /// Parses `<body_id>_<Face>_l<level>_x<quad_x>_y<quad_y>.ndem` (matching `TileFetchKey::cache_id`).
    pub fn parse_filename(file_name: &str) -> Option<Self> {
        let stem = file_name.strip_suffix(".ndem").unwrap_or(file_name);
        let parts: Vec<&str> = stem.split('_').collect();
        if parts.len() < 5 {
            return None;
        }
        let n = parts.len();
        let quad_y = parts[n - 1].strip_prefix('y')?.parse::<u32>().ok()?;
        let quad_x = parts[n - 2].strip_prefix('x')?.parse::<u32>().ok()?;
        let level = parts[n - 3].strip_prefix('l')?.parse::<u8>().ok()?;
        if level > 20 {
            return None;
        }
        let max_coord = 1u32.checked_shl(level as u32).unwrap_or(1);
        if quad_x >= max_coord || quad_y >= max_coord {
            return None;
        }
        let face = CubeFace::from_name(parts[n - 4])?;
        let body_id = parts[..n - 4].join("_");
        if body_id.is_empty()
            || !body_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return None;
        }
        Some(Self {
            body_id,
            face,
            level,
            quad_x,
            quad_y,
        })
    }

    pub fn cube_uv_bounds(&self) -> (f64, f64, f64, f64) {
        let count = 1u32.checked_shl(self.level.min(20) as u32).unwrap_or(1) as f64;
        let span = 2.0 / count;
        let u_min = -1.0 + (self.quad_x as f64) * span;
        let v_min = -1.0 + (self.quad_y as f64) * span;
        (
            u_min,
            (u_min + span).min(1.0),
            v_min,
            (v_min + span).min(1.0),
        )
    }
}

/// Maps cube-face `(u, v) in [-1, 1]` onto an equal-area spherified unit ECEF vector,
/// identical to `nautilus_world::cubesphere::cube_uv_to_sphere_dir`.
pub fn cube_uv_to_sphere_dir(face: CubeFace, u: f64, v: f64) -> [f64; 3] {
    let (n, r, up) = face.basis_axes();
    let px = n[0] + r[0] * u + up[0] * v;
    let py = n[1] + r[1] * u + up[1] * v;
    let pz = n[2] + r[2] * u + up[2] * v;
    let x2 = px * px;
    let y2 = py * py;
    let z2 = pz * pz;
    let sx = px
        * (1.0 - y2 * 0.5 - z2 * 0.5 + (y2 * z2) / 3.0)
            .max(0.0)
            .sqrt();
    let sy = py
        * (1.0 - z2 * 0.5 - x2 * 0.5 + (z2 * x2) / 3.0)
            .max(0.0)
            .sqrt();
    let sz = pz
        * (1.0 - x2 * 0.5 - y2 * 0.5 + (x2 * y2) / 3.0)
            .max(0.0)
            .sqrt();
    let len = (sx * sx + sy * sy + sz * sz).sqrt();
    if len <= 1e-12 {
        [0.0, 0.0, 0.0]
    } else {
        [sx / len, sy / len, sz / len]
    }
}

/// Converts a unit ECEF direction vector (Z = North Pole) to WGS84 `(lat_deg, lon_deg)`.
pub fn sphere_dir_to_wgs84_deg(dir: [f64; 3]) -> (f64, f64) {
    let lat_deg = dir[2].clamp(-1.0, 1.0).asin().to_degrees();
    let lon_deg = dir[1].atan2(dir[0]).to_degrees();
    (lat_deg, lon_deg)
}

fn fnv1a_64(data: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &b in data {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// Encodes heights in exact `NAUTDEM1` format expected by `nautilus_world::decode_dem_binary`.
pub fn encode_dem_binary(grid_dim: usize, revision: u64, heights_m: &[f32]) -> Vec<u8> {
    let payload_bytes = heights_m.len() * 4;
    let mut buf = Vec::with_capacity(8 + 4 + 8 + payload_bytes + 8);
    buf.extend_from_slice(&NDEM_MAGIC);
    buf.extend_from_slice(&(grid_dim as u32).to_le_bytes());
    buf.extend_from_slice(&revision.to_le_bytes());
    for &h in heights_m {
        buf.extend_from_slice(&h.to_le_bytes());
    }
    let checksum = fnv1a_64(&buf);
    buf.extend_from_slice(&checksum.to_le_bytes());
    buf
}

/// Verifies and decodes a `NAUTDEM1` buffer.
pub fn decode_dem_binary(bytes: &[u8]) -> Option<(usize, u64, Vec<f32>)> {
    if bytes.len() < 28 || bytes[..8] != NDEM_MAGIC {
        return None;
    }
    let payload_end = bytes.len() - 8;
    let expected_ck = u64::from_le_bytes(bytes[payload_end..].try_into().ok()?);
    if fnv1a_64(&bytes[..payload_end]) != expected_ck {
        return None;
    }
    let grid_dim = u32::from_le_bytes(bytes[8..12].try_into().ok()?) as usize;
    let revision = u64::from_le_bytes(bytes[12..20].try_into().ok()?);
    let expected_len = 20 + grid_dim.checked_mul(grid_dim)?.checked_mul(4)? + 8;
    if bytes.len() != expected_len {
        return None;
    }
    let mut heights = Vec::with_capacity(grid_dim * grid_dim);
    for chunk in bytes[20..payload_end].chunks_exact(4) {
        heights.push(f32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
    }
    Some((grid_dim, revision, heights))
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex_encode(&hasher.finalize())
}

pub fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        let safe = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if safe {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Validates and normalizes an artifact key (no `..`, no leading `/`, safe path chars).
pub fn sanitize_artifact_key(raw: &str) -> Result<String, GatewayError> {
    let trimmed = raw.trim().trim_start_matches('/');
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err(GatewayError::BadRequest(
            "artifact_key must be between 1 and 256 characters".into(),
        ));
    }
    if trimmed.contains("..") || trimmed.contains('\\') || trimmed.contains('\0') {
        return Err(GatewayError::BadRequest(
            "artifact_key contains forbidden path traversal characters".into(),
        ));
    }
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(GatewayError::BadRequest(
                "artifact_key contains invalid path segment".into(),
            ));
        }
        if !seg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':' | '@'))
        {
            return Err(GatewayError::BadRequest(
                "artifact_key contains unsupported characters".into(),
            ));
        }
    }
    Ok(trimmed.to_string())
}

/// Strips any `key=...` query parameter from a URL or path.
pub fn strip_api_key_param(uri: &str) -> String {
    let Some((base, query)) = uri.split_once('?') else {
        return uri.to_string();
    };
    let kept: Vec<&str> = query
        .split('&')
        .filter(|pair| {
            let k = pair.split('=').next().unwrap_or("");
            !k.eq_ignore_ascii_case("key") && !pair.is_empty()
        })
        .collect();
    if kept.is_empty() {
        base.to_string()
    } else {
        format!("{}?{}", base, kept.join("&"))
    }
}

/// Enforces strict SSRF allowlist for Google 3D Tiles proxy URIs.
pub fn validate_3dtiles_uri(raw_uri: &str) -> Result<String, GatewayError> {
    let trimmed = raw_uri.trim();
    if trimmed.is_empty()
        || trimmed.contains("..")
        || trimmed.contains('@')
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(GatewayError::BadRequest("Invalid 3D Tiles URI".into()));
    }
    let clean = strip_api_key_param(trimmed);
    if clean.starts_with("/v1/3dtiles/") {
        Ok(format!("https://tile.googleapis.com{}", clean))
    } else if clean.starts_with("https://tile.googleapis.com/v1/3dtiles/") {
        Ok(clean)
    } else {
        Err(GatewayError::BadRequest(
            "3D Tiles URI must target https://tile.googleapis.com/v1/3dtiles/...".into(),
        ))
    }
}

/// Recursively rewrites Google 3D Tiles `uri` strings to point at local `/api/maps/3dtiles/tile`
/// without exposing any Google API key.
pub fn rewrite_3dtiles_json_uris(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            if let Some(serde_json::Value::String(uri)) = map.get_mut("uri") {
                let trimmed = uri.trim();
                if trimmed.starts_with("/v1/3dtiles/")
                    || trimmed.starts_with("https://tile.googleapis.com/v1/3dtiles/")
                {
                    let clean = strip_api_key_param(trimmed);
                    *uri = format!("/api/maps/3dtiles/tile?uri={}", percent_encode(&clean));
                }
            }
            for (_, v) in map.iter_mut() {
                rewrite_3dtiles_json_uris(v);
            }
        }
        serde_json::Value::Array(arr) => {
            for v in arr.iter_mut() {
                rewrite_3dtiles_json_uris(v);
            }
        }
        _ => {}
    }
}

/// Converts UNIX seconds to UTC `(YYYYMMDD, YYYYMMDDTHHMMSSZ)` for AWS SigV4.
fn unix_to_sigv4_timestamps(secs: u64) -> (String, String) {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    let date = format!("{:04}{:02}{:02}", year, m, d);
    let amz_date = format!("{}T{:02}{:02}{:02}Z", date, hour, minute, second);
    (date, amz_date)
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&k, msg).as_ref().to_vec()
}

pub struct MapsRenderGateway {
    cache_root: PathBuf,
    key_vault: Arc<NetworkKeyVault>,
    http: reqwest::Client,
    cf_read_http: reqwest::Client,
    cloudflare_read_base: String,
    cloudflare_account_id: String,
    cloudflare_r2_bucket: String,
    tile_2d_sessions: RwLock<HashMap<String, (String, u64)>>,
    l1_hits: AtomicU64,
    l2_cf_hits: AtomicU64,
    l3_origin_fetches: AtomicU64,
    r2_uploads: AtomicU64,
    render_puts: AtomicU64,
}

impl MapsRenderGateway {
    pub fn new(data_dir: &str, key_vault: Arc<NetworkKeyVault>) -> Self {
        let cache_root = Path::new(data_dir).join("maps_cache");
        for sub in [
            "3dtiles",
            "2dtiles",
            "dem",
            "elevation",
            "places",
            "routes",
            "renders",
        ] {
            let _ = std::fs::create_dir_all(cache_root.join(sub));
        }

        let cloudflare_read_base = std::env::var("KUROSHIO_CF_CACHE_URL")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "https://renders.tr7n7t7.com".to_string())
            .trim_end_matches('/')
            .to_string();
        let cloudflare_account_id = std::env::var("KUROSHIO_CF_ACCOUNT_ID")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "8978387b811550c772e112557529f09a".to_string());
        let cloudflare_r2_bucket = std::env::var("KUROSHIO_CF_R2_BUCKET")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "tr7n7t7-3d-assets".to_string());

        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .user_agent("kuroshio-home-node/0.2")
            .build()
            .expect("build reqwest client");
        let cf_read_http = reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .user_agent("kuroshio-home-node-cf-cache/0.2")
            .build()
            .expect("build cloudflare read client");

        Self {
            cache_root,
            key_vault,
            http,
            cf_read_http,
            cloudflare_read_base,
            cloudflare_account_id,
            cloudflare_r2_bucket,
            tile_2d_sessions: RwLock::new(HashMap::new()),
            l1_hits: AtomicU64::new(0),
            l2_cf_hits: AtomicU64::new(0),
            l3_origin_fetches: AtomicU64::new(0),
            r2_uploads: AtomicU64::new(0),
            render_puts: AtomicU64::new(0),
        }
    }

    fn google_maps_key(&self) -> Result<String, GatewayError> {
        self.key_vault
            .get_key("GOOGLE_MAPS_API_KEY")
            .filter(|k| !k.trim().is_empty())
            .ok_or_else(|| {
                GatewayError::MissingKey(
                    "GOOGLE_MAPS_API_KEY is not stored in Atlantis Cluster Key Vault".into(),
                )
            })
    }

    fn has_r2_write_creds(&self) -> bool {
        self.key_vault.get_key("CLOUDFLARE_API_TOKEN").is_some()
            || (self.key_vault.get_key("R2_ACCESS_KEY_ID").is_some()
                && self.key_vault.get_key("R2_SECRET_ACCESS_KEY").is_some())
    }

    fn cache_paths(&self, category: &str, key_file: &str) -> (PathBuf, PathBuf) {
        let base = self.cache_root.join(category).join(key_file);
        let meta = PathBuf::from(format!("{}.meta.json", base.display()));
        (base, meta)
    }

    fn read_l1(
        &self,
        category: &str,
        key_file: &str,
        force_refresh: bool,
    ) -> Option<CachedPayload> {
        if force_refresh {
            return None;
        }
        let (data_path, meta_path) = self.cache_paths(category, key_file);
        let meta_raw = std::fs::read(&meta_path).ok()?;
        let meta: CacheEntryMeta = serde_json::from_slice(&meta_raw).ok()?;
        let age = now_unix().saturating_sub(meta.cached_at_unix);
        if age >= meta.ttl_secs {
            return None;
        }
        let bytes = std::fs::read(&data_path).ok()?;
        self.l1_hits.fetch_add(1, Ordering::Relaxed);
        Some(CachedPayload {
            bytes,
            meta,
            cache_header: "HIT-LOCAL",
        })
    }

    fn read_l1_meta_only(&self, category: &str, key_file: &str) -> Option<CacheEntryMeta> {
        let (_data_path, meta_path) = self.cache_paths(category, key_file);
        let meta_raw = std::fs::read(&meta_path).ok()?;
        serde_json::from_slice(&meta_raw).ok()
    }

    fn write_l1(
        &self,
        category: &str,
        key_file: &str,
        bytes: &[u8],
        content_type: &str,
        ttl_secs: u64,
        source_tier: &str,
    ) -> Result<CacheEntryMeta, GatewayError> {
        let (data_path, meta_path) = self.cache_paths(category, key_file);
        if let Some(parent) = data_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| GatewayError::Internal(format!("create cache dir failed: {}", e)))?;
        }
        let prev_rev = self
            .read_l1_meta_only(category, key_file)
            .map(|m| m.revision)
            .unwrap_or(0);
        let digest = sha256_hex(bytes);
        let meta = CacheEntryMeta {
            cache_key: format!("{}/{}", category, key_file),
            content_type: content_type.to_string(),
            etag: format!("\"{}\"", digest),
            sha256: digest,
            cached_at_unix: now_unix(),
            ttl_secs,
            revision: prev_rev + 1,
            source_tier: source_tier.to_string(),
        };

        let tmp_data = PathBuf::from(format!("{}.tmp", data_path.display()));
        let tmp_meta = PathBuf::from(format!("{}.tmp", meta_path.display()));
        std::fs::write(&tmp_data, bytes)
            .map_err(|e| GatewayError::Internal(format!("write cache payload failed: {}", e)))?;
        let meta_json = serde_json::to_vec_pretty(&meta)
            .map_err(|e| GatewayError::Internal(format!("serialize meta failed: {}", e)))?;
        std::fs::write(&tmp_meta, meta_json)
            .map_err(|e| GatewayError::Internal(format!("write cache meta failed: {}", e)))?;
        std::fs::rename(&tmp_data, &data_path)
            .map_err(|e| GatewayError::Internal(format!("commit cache payload failed: {}", e)))?;
        std::fs::rename(&tmp_meta, &meta_path)
            .map_err(|e| GatewayError::Internal(format!("commit cache meta failed: {}", e)))?;
        Ok(meta)
    }

    async fn read_l2_cloudflare(
        &self,
        category: &str,
        key_file: &str,
        r2_object_key: &str,
        ttl_secs: u64,
        default_content_type: &str,
        force_refresh: bool,
    ) -> Option<CachedPayload> {
        if force_refresh || self.cloudflare_read_base.is_empty() {
            return None;
        }
        let url = format!(
            "{}/{}",
            self.cloudflare_read_base,
            r2_object_key.trim_start_matches('/')
        );
        let resp = match self.cf_read_http.get(&url).send().await {
            Ok(r) if r.status().is_success() => r,
            _ => return None,
        };
        let ct = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or(default_content_type)
            .to_string();
        let bytes = resp.bytes().await.ok()?.to_vec();
        if bytes.is_empty() {
            return None;
        }
        let meta = self
            .write_l1(category, key_file, &bytes, &ct, ttl_secs, "cloudflare_r2")
            .ok()?;
        self.l2_cf_hits.fetch_add(1, Ordering::Relaxed);
        Some(CachedPayload {
            bytes,
            meta,
            cache_header: "HIT-CLOUDFLARE",
        })
    }

    async fn write_l2_cloudflare(
        &self,
        r2_object_key: &str,
        bytes: &[u8],
        content_type: &str,
    ) -> bool {
        let clean_key = r2_object_key.trim_start_matches('/');
        if let Some(token) = self
            .key_vault
            .get_key("CLOUDFLARE_API_TOKEN")
            .filter(|v| !v.trim().is_empty())
        {
            let url = format!(
                "https://api.cloudflare.com/client/v4/accounts/{}/r2/buckets/{}/objects/{}",
                self.cloudflare_account_id, self.cloudflare_r2_bucket, clean_key
            );
            match self
                .http
                .put(&url)
                .header("Authorization", format!("Bearer {}", token.trim()))
                .header("Content-Type", content_type)
                .body(bytes.to_vec())
                .send()
                .await
            {
                Ok(r) if r.status().is_success() => {
                    self.r2_uploads.fetch_add(1, Ordering::Relaxed);
                    return true;
                }
                Ok(r) => {
                    warn!(
                        "[MapsGateway] R2 REST upload {} returned HTTP {}",
                        clean_key,
                        r.status()
                    );
                }
                Err(e) => {
                    warn!("[MapsGateway] R2 REST upload {} error: {}", clean_key, e);
                }
            }
        }

        if let (Some(access_key), Some(secret_key)) = (
            self.key_vault
                .get_key("R2_ACCESS_KEY_ID")
                .filter(|v| !v.trim().is_empty()),
            self.key_vault
                .get_key("R2_SECRET_ACCESS_KEY")
                .filter(|v| !v.trim().is_empty()),
        ) {
            let host = format!("{}.r2.cloudflarestorage.com", self.cloudflare_account_id);
            let canonical_uri = format!("/{}/{}", self.cloudflare_r2_bucket, clean_key);
            let payload_hash = sha256_hex(bytes);
            let (date_stamp, amz_date) = unix_to_sigv4_timestamps(now_unix());
            let region = "auto";
            let service = "s3";

            let canonical_headers = format!(
                "host:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\n",
                host, payload_hash, amz_date
            );
            let signed_headers = "host;x-amz-content-sha256;x-amz-date";
            let canonical_request = format!(
                "PUT\n{}\n\n{}\n{}\n{}",
                canonical_uri, canonical_headers, signed_headers, payload_hash
            );
            let scope = format!("{}/{}/{}/aws4_request", date_stamp, region, service);
            let string_to_sign = format!(
                "AWS4-HMAC-SHA256\n{}\n{}\n{}",
                amz_date,
                scope,
                sha256_hex(canonical_request.as_bytes())
            );
            let k_date = hmac_sha256(
                format!("AWS4{}", secret_key.trim()).as_bytes(),
                date_stamp.as_bytes(),
            );
            let k_region = hmac_sha256(&k_date, region.as_bytes());
            let k_service = hmac_sha256(&k_region, service.as_bytes());
            let k_signing = hmac_sha256(&k_service, b"aws4_request");
            let signature = hex_encode(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));
            let auth_header = format!(
                "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
                access_key.trim(),
                scope,
                signed_headers,
                signature
            );

            let url = format!("https://{}{}", host, canonical_uri);
            match self
                .http
                .put(&url)
                .header("Authorization", auth_header)
                .header("x-amz-date", amz_date)
                .header("x-amz-content-sha256", payload_hash)
                .header("Content-Type", content_type)
                .body(bytes.to_vec())
                .send()
                .await
            {
                Ok(r) if r.status().is_success() => {
                    self.r2_uploads.fetch_add(1, Ordering::Relaxed);
                    return true;
                }
                Ok(r) => {
                    warn!(
                        "[MapsGateway] R2 SigV4 upload {} returned HTTP {}",
                        clean_key,
                        r.status()
                    );
                }
                Err(e) => {
                    warn!("[MapsGateway] R2 SigV4 upload {} error: {}", clean_key, e);
                }
            }
        }
        false
    }

    fn spawn_r2_write_through(
        self: &Arc<Self>,
        r2_object_key: String,
        bytes: Vec<u8>,
        content_type: String,
    ) {
        if !self.has_r2_write_creds() {
            return;
        }
        let gw = Arc::clone(self);
        tokio::spawn(async move {
            let _ = gw
                .write_l2_cloudflare(&r2_object_key, &bytes, &content_type)
                .await;
        });
    }

    pub async fn fetch_3dtiles_root(
        self: &Arc<Self>,
        force_refresh: bool,
    ) -> Result<CachedPayload, GatewayError> {
        let key_file = "root.json";
        if let Some(hit) = self.read_l1("3dtiles", key_file, force_refresh) {
            return Ok(hit);
        }
        let api_key = self.google_maps_key()?;
        let url = format!(
            "https://tile.googleapis.com/v1/3dtiles/root.json?key={}",
            api_key
        );
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| GatewayError::Upstream {
                status: 502,
                message: format!("3D Tiles root fetch failed: {}", e),
            })?;
        let status = resp.status();
        let body = resp.bytes().await.map_err(|e| GatewayError::Upstream {
            status: 502,
            message: format!("3D Tiles root read failed: {}", e),
        })?;
        if !status.is_success() {
            let msg = String::from_utf8_lossy(&body).chars().take(400).collect();
            return Err(GatewayError::Upstream {
                status: status.as_u16(),
                message: msg,
            });
        }
        let mut json_val: serde_json::Value =
            serde_json::from_slice(&body).map_err(|e| GatewayError::Upstream {
                status: 502,
                message: format!("Invalid 3D Tiles root JSON: {}", e),
            })?;
        rewrite_3dtiles_json_uris(&mut json_val);
        let sanitized = serde_json::to_vec(&json_val).map_err(|e| {
            GatewayError::Internal(format!("serialize 3D Tiles root failed: {}", e))
        })?;

        self.l3_origin_fetches.fetch_add(1, Ordering::Relaxed);
        let meta = self.write_l1(
            "3dtiles",
            key_file,
            &sanitized,
            "application/json",
            DEFAULT_3DTILES_TTL_SECS,
            "google_origin",
        )?;
        Ok(CachedPayload {
            bytes: sanitized,
            meta,
            cache_header: "MISS-ORIGIN",
        })
    }

    pub async fn fetch_3dtiles_tile(
        self: &Arc<Self>,
        raw_uri: &str,
        force_refresh: bool,
    ) -> Result<CachedPayload, GatewayError> {
        let normalized = validate_3dtiles_uri(raw_uri)?;
        let hash = sha256_hex(normalized.as_bytes());
        let key_file = format!("{}.tile", hash);
        let r2_key = format!("renders/3dtiles/{}.tile", hash);

        if let Some(hit) = self.read_l1("3dtiles", &key_file, force_refresh) {
            return Ok(hit);
        }
        if let Some(hit) = self
            .read_l2_cloudflare(
                "3dtiles",
                &key_file,
                &r2_key,
                DEFAULT_3DTILES_TTL_SECS,
                "application/octet-stream",
                force_refresh,
            )
            .await
        {
            return Ok(hit);
        }

        let api_key = self.google_maps_key()?;
        let upstream_url = if normalized.contains('?') {
            format!("{}&key={}", normalized, api_key)
        } else {
            format!("{}?key={}", normalized, api_key)
        };
        let resp =
            self.http
                .get(&upstream_url)
                .send()
                .await
                .map_err(|e| GatewayError::Upstream {
                    status: 502,
                    message: format!("3D Tiles child fetch failed: {}", e),
                })?;
        let status = resp.status();
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_string();
        let raw_bytes = resp.bytes().await.map_err(|e| GatewayError::Upstream {
            status: 502,
            message: format!("3D Tiles child read failed: {}", e),
        })?;
        if !status.is_success() {
            let msg = String::from_utf8_lossy(&raw_bytes)
                .chars()
                .take(400)
                .collect();
            return Err(GatewayError::Upstream {
                status: status.as_u16(),
                message: msg,
            });
        }

        let final_bytes = if content_type.contains("json") {
            if let Ok(mut json_val) = serde_json::from_slice::<serde_json::Value>(&raw_bytes) {
                rewrite_3dtiles_json_uris(&mut json_val);
                serde_json::to_vec(&json_val).unwrap_or_else(|_| raw_bytes.to_vec())
            } else {
                raw_bytes.to_vec()
            }
        } else {
            raw_bytes.to_vec()
        };

        self.l3_origin_fetches.fetch_add(1, Ordering::Relaxed);
        let meta = self.write_l1(
            "3dtiles",
            &key_file,
            &final_bytes,
            &content_type,
            DEFAULT_3DTILES_TTL_SECS,
            "google_origin",
        )?;
        self.spawn_r2_write_through(r2_key, final_bytes.clone(), content_type);
        Ok(CachedPayload {
            bytes: final_bytes,
            meta,
            cache_header: "MISS-ORIGIN",
        })
    }

    pub async fn fetch_dem_tile(
        self: &Arc<Self>,
        tile_file: &str,
        force_refresh: bool,
    ) -> Result<CachedPayload, GatewayError> {
        let parsed = ParsedDemTileId::parse_filename(tile_file).ok_or_else(|| {
            GatewayError::BadRequest(format!(
                "Invalid DEM tile filename '{}'. Expected '<body_id>_<Face>_l<level>_x<qx>_y<qy>.ndem'",
                tile_file
            ))
        })?;
        let canonical_file = format!(
            "{}_{:?}_l{}_x{}_y{}.ndem",
            parsed.body_id, parsed.face, parsed.level, parsed.quad_x, parsed.quad_y
        );
        let r2_key = format!("renders/dem/{}", canonical_file);

        if let Some(hit) = self.read_l1("dem", &canonical_file, force_refresh) {
            return Ok(hit);
        }
        if let Some(hit) = self
            .read_l2_cloudflare(
                "dem",
                &canonical_file,
                &r2_key,
                DEFAULT_DEM_TTL_SECS,
                "application/octet-stream",
                force_refresh,
            )
            .await
        {
            return Ok(hit);
        }

        let api_key = self.google_maps_key()?;
        let dim = 17usize;
        let (u_min, u_max, v_min, v_max) = parsed.cube_uv_bounds();
        let mut locations = Vec::with_capacity(dim * dim);
        for r in 0..dim {
            let v_frac = r as f64 / (dim - 1) as f64;
            let v = v_min + v_frac * (v_max - v_min);
            for c in 0..dim {
                let u_frac = c as f64 / (dim - 1) as f64;
                let u = u_min + u_frac * (u_max - u_min);
                let dir = cube_uv_to_sphere_dir(parsed.face, u, v);
                let (lat, lon) = sphere_dir_to_wgs84_deg(dir);
                locations.push(format!("{:.5},{:.5}", lat, lon));
            }
        }

        let url = format!(
            "https://maps.googleapis.com/maps/api/elevation/json?locations={}&key={}",
            locations.join("|"),
            api_key
        );
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| GatewayError::Upstream {
                status: 502,
                message: format!("Google Elevation API request failed: {}", e),
            })?;
        let status = resp.status();
        let body = resp.bytes().await.map_err(|e| GatewayError::Upstream {
            status: 502,
            message: format!("Google Elevation API read failed: {}", e),
        })?;
        if !status.is_success() {
            let msg = String::from_utf8_lossy(&body).chars().take(400).collect();
            return Err(GatewayError::Upstream {
                status: status.as_u16(),
                message: msg,
            });
        }

        let parsed_json: serde_json::Value =
            serde_json::from_slice(&body).map_err(|e| GatewayError::Upstream {
                status: 502,
                message: format!("Invalid Elevation API JSON: {}", e),
            })?;
        let api_status = parsed_json
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("UNKNOWN");
        if api_status != "OK" {
            let err_msg = parsed_json
                .get("error_message")
                .and_then(|v| v.as_str())
                .unwrap_or(api_status);
            let http_code = if api_status == "REQUEST_DENIED" {
                403
            } else {
                502
            };
            return Err(GatewayError::Upstream {
                status: http_code,
                message: format!("Google Elevation API status={}: {}", api_status, err_msg),
            });
        }

        let results = parsed_json
            .get("results")
            .and_then(|v| v.as_array())
            .ok_or_else(|| GatewayError::Upstream {
                status: 502,
                message: "Google Elevation API missing results array".into(),
            })?;
        if results.len() != dim * dim {
            return Err(GatewayError::Upstream {
                status: 502,
                message: format!(
                    "Google Elevation API returned {} points, expected {}",
                    results.len(),
                    dim * dim
                ),
            });
        }
        let heights: Vec<f32> = results
            .iter()
            .map(|r| r.get("elevation").and_then(|v| v.as_f64()).unwrap_or(0.0) as f32)
            .collect();
        let ndem = encode_dem_binary(dim, 1, &heights);

        self.l3_origin_fetches.fetch_add(1, Ordering::Relaxed);
        let meta = self.write_l1(
            "dem",
            &canonical_file,
            &ndem,
            "application/octet-stream",
            DEFAULT_DEM_TTL_SECS,
            "google_origin",
        )?;
        self.spawn_r2_write_through(r2_key, ndem.clone(), "application/octet-stream".into());
        Ok(CachedPayload {
            bytes: ndem,
            meta,
            cache_header: "MISS-ORIGIN",
        })
    }

    pub async fn fetch_elevation_batch(
        self: &Arc<Self>,
        req: &ElevationBatchRequest,
    ) -> Result<CachedPayload, GatewayError> {
        if req.locations.is_empty() || req.locations.len() > 512 {
            return Err(GatewayError::BadRequest(
                "locations must contain between 1 and 512 coordinates".into(),
            ));
        }
        let loc_str = req
            .locations
            .iter()
            .map(|c| format!("{:.6},{:.6}", c.lat_deg, c.lon_deg))
            .collect::<Vec<_>>()
            .join("|");
        let hash = sha256_hex(loc_str.as_bytes());
        let key_file = format!("{}.json", hash);
        let r2_key = format!("renders/elevation/{}.json", hash);

        if let Some(hit) = self.read_l1("elevation", &key_file, req.refresh) {
            return Ok(hit);
        }
        if let Some(hit) = self
            .read_l2_cloudflare(
                "elevation",
                &key_file,
                &r2_key,
                DEFAULT_DEM_TTL_SECS,
                "application/json",
                req.refresh,
            )
            .await
        {
            return Ok(hit);
        }

        let api_key = self.google_maps_key()?;
        let url = format!(
            "https://maps.googleapis.com/maps/api/elevation/json?locations={}&key={}",
            loc_str, api_key
        );
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| GatewayError::Upstream {
                status: 502,
                message: format!("Elevation batch request failed: {}", e),
            })?;
        let status = resp.status();
        let body = resp.bytes().await.map_err(|e| GatewayError::Upstream {
            status: 502,
            message: format!("Elevation batch read failed: {}", e),
        })?;
        if !status.is_success() {
            return Err(GatewayError::Upstream {
                status: status.as_u16(),
                message: String::from_utf8_lossy(&body).chars().take(400).collect(),
            });
        }
        let val: serde_json::Value =
            serde_json::from_slice(&body).map_err(|e| GatewayError::Upstream {
                status: 502,
                message: format!("Invalid Elevation JSON: {}", e),
            })?;
        let api_status = val
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("UNKNOWN");
        if api_status != "OK" {
            let msg = val
                .get("error_message")
                .and_then(|v| v.as_str())
                .unwrap_or(api_status);
            return Err(GatewayError::Upstream {
                status: if api_status == "REQUEST_DENIED" {
                    403
                } else {
                    502
                },
                message: format!("Google Elevation API status={}: {}", api_status, msg),
            });
        }

        self.l3_origin_fetches.fetch_add(1, Ordering::Relaxed);
        let bytes = body.to_vec();
        let meta = self.write_l1(
            "elevation",
            &key_file,
            &bytes,
            "application/json",
            DEFAULT_DEM_TTL_SECS,
            "google_origin",
        )?;
        self.spawn_r2_write_through(r2_key, bytes.clone(), "application/json".into());
        Ok(CachedPayload {
            bytes,
            meta,
            cache_header: "MISS-ORIGIN",
        })
    }

    async fn get_or_create_2d_session(
        &self,
        map_type: &str,
        api_key: &str,
    ) -> Result<String, GatewayError> {
        let now = now_unix();
        {
            let guard = self.tile_2d_sessions.read().await;
            if let Some((token, expiry)) = guard.get(map_type) {
                if *expiry > now + 60 {
                    return Ok(token.clone());
                }
            }
        }
        let url = format!(
            "https://tile.googleapis.com/v1/createSession?key={}",
            api_key
        );
        let body_json = serde_json::json!({
            "mapType": map_type,
            "language": "en-US",
            "region": "US"
        });
        let resp = self
            .http
            .post(&url)
            .header("Content-Type", "application/json")
            .body(body_json.to_string())
            .send()
            .await
            .map_err(|e| GatewayError::Upstream {
                status: 502,
                message: format!("2D Tiles createSession failed: {}", e),
            })?;
        let status = resp.status();
        let raw = resp.bytes().await.map_err(|e| GatewayError::Upstream {
            status: 502,
            message: format!("2D Tiles createSession read failed: {}", e),
        })?;
        if !status.is_success() {
            return Err(GatewayError::Upstream {
                status: status.as_u16(),
                message: String::from_utf8_lossy(&raw).chars().take(400).collect(),
            });
        }
        let parsed: serde_json::Value =
            serde_json::from_slice(&raw).map_err(|e| GatewayError::Upstream {
                status: 502,
                message: format!("Invalid createSession JSON: {}", e),
            })?;
        let session = parsed
            .get("session")
            .and_then(|v| v.as_str())
            .ok_or_else(|| GatewayError::Upstream {
                status: 502,
                message: "createSession missing session token".into(),
            })?
            .to_string();
        let expiry = parsed
            .get("expiry")
            .and_then(|v| {
                v.as_str()
                    .and_then(|s| s.parse::<u64>().ok())
                    .or_else(|| v.as_u64())
            })
            .unwrap_or(now + 3_600);

        let mut guard = self.tile_2d_sessions.write().await;
        guard.insert(map_type.to_string(), (session.clone(), expiry));
        debug!(
            "[MapsGateway] Created Google 2D Tiles session for {}",
            map_type
        );
        Ok(session)
    }

    pub async fn fetch_2dtile(
        self: &Arc<Self>,
        map_type: &str,
        z: u8,
        x: u32,
        y: u32,
        force_refresh: bool,
    ) -> Result<CachedPayload, GatewayError> {
        if !matches!(map_type, "satellite" | "terrain" | "roadmap") {
            return Err(GatewayError::BadRequest(
                "map_type must be one of: satellite, terrain, roadmap".into(),
            ));
        }
        if z > 22 {
            return Err(GatewayError::BadRequest("zoom z must be <= 22".into()));
        }
        let key_file = format!("{}_{}_{}_{}.tile", map_type, z, x, y);
        let r2_key = format!("renders/2dtiles/{}/{}/{}/{}", map_type, z, x, y);

        if let Some(hit) = self.read_l1("2dtiles", &key_file, force_refresh) {
            return Ok(hit);
        }
        if let Some(hit) = self
            .read_l2_cloudflare(
                "2dtiles",
                &key_file,
                &r2_key,
                DEFAULT_2DTILES_TTL_SECS,
                "image/jpeg",
                force_refresh,
            )
            .await
        {
            return Ok(hit);
        }

        let api_key = self.google_maps_key()?;
        let session = self.get_or_create_2d_session(map_type, &api_key).await?;
        let url = format!(
            "https://tile.googleapis.com/v1/2dtiles/{}/{}/{}?session={}&key={}",
            z, x, y, session, api_key
        );
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| GatewayError::Upstream {
                status: 502,
                message: format!("2D Tile fetch failed: {}", e),
            })?;
        let status = resp.status();
        let ct = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("image/jpeg")
            .to_string();
        let bytes = resp.bytes().await.map_err(|e| GatewayError::Upstream {
            status: 502,
            message: format!("2D Tile read failed: {}", e),
        })?;
        if !status.is_success() {
            return Err(GatewayError::Upstream {
                status: status.as_u16(),
                message: String::from_utf8_lossy(&bytes).chars().take(400).collect(),
            });
        }

        self.l3_origin_fetches.fetch_add(1, Ordering::Relaxed);
        let vec = bytes.to_vec();
        let meta = self.write_l1(
            "2dtiles",
            &key_file,
            &vec,
            &ct,
            DEFAULT_2DTILES_TTL_SECS,
            "google_origin",
        )?;
        self.spawn_r2_write_through(r2_key, vec.clone(), ct);
        Ok(CachedPayload {
            bytes: vec,
            meta,
            cache_header: "MISS-ORIGIN",
        })
    }

    pub async fn proxy_google_post_json(
        self: &Arc<Self>,
        category: &str,
        endpoint_url: &str,
        default_field_mask: &str,
        caller_field_mask: Option<&str>,
        payload: &serde_json::Value,
        ttl_secs: u64,
        force_refresh: bool,
    ) -> Result<CachedPayload, GatewayError> {
        let field_mask = caller_field_mask
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .unwrap_or(default_field_mask);
        let canonical_body = serde_json::to_string(payload)
            .map_err(|e| GatewayError::BadRequest(format!("Invalid JSON payload: {}", e)))?;
        let hash =
            sha256_hex(format!("{}|{}|{}", endpoint_url, field_mask, canonical_body).as_bytes());
        let key_file = format!("{}.json", hash);
        let r2_key = format!("renders/{}/{}.json", category, hash);

        if let Some(hit) = self.read_l1(category, &key_file, force_refresh) {
            return Ok(hit);
        }
        if let Some(hit) = self
            .read_l2_cloudflare(
                category,
                &key_file,
                &r2_key,
                ttl_secs,
                "application/json",
                force_refresh,
            )
            .await
        {
            return Ok(hit);
        }

        let api_key = self.google_maps_key()?;
        let resp = self
            .http
            .post(endpoint_url)
            .header("Content-Type", "application/json")
            .header("X-Goog-Api-Key", api_key)
            .header("X-Goog-FieldMask", field_mask)
            .body(canonical_body)
            .send()
            .await
            .map_err(|e| GatewayError::Upstream {
                status: 502,
                message: format!("Google {} request failed: {}", category, e),
            })?;
        let status = resp.status();
        let body = resp.bytes().await.map_err(|e| GatewayError::Upstream {
            status: 502,
            message: format!("Google {} read failed: {}", category, e),
        })?;
        if !status.is_success() {
            return Err(GatewayError::Upstream {
                status: status.as_u16(),
                message: String::from_utf8_lossy(&body).chars().take(400).collect(),
            });
        }

        self.l3_origin_fetches.fetch_add(1, Ordering::Relaxed);
        let bytes = body.to_vec();
        let meta = self.write_l1(
            category,
            &key_file,
            &bytes,
            "application/json",
            ttl_secs,
            "google_origin",
        )?;
        self.spawn_r2_write_through(r2_key, bytes.clone(), "application/json".into());
        Ok(CachedPayload {
            bytes,
            meta,
            cache_header: "MISS-ORIGIN",
        })
    }

    pub async fn fetch_places_nearby(
        self: &Arc<Self>,
        payload: &serde_json::Value,
        field_mask: Option<&str>,
        force_refresh: bool,
    ) -> Result<CachedPayload, GatewayError> {
        self.proxy_google_post_json(
            "places",
            "https://places.googleapis.com/v1/places:searchNearby",
            "places.id,places.displayName,places.formattedAddress,places.location,places.types,places.rating",
            field_mask,
            payload,
            DEFAULT_PLACES_TTL_SECS,
            force_refresh,
        )
        .await
    }

    pub async fn fetch_places_text(
        self: &Arc<Self>,
        payload: &serde_json::Value,
        field_mask: Option<&str>,
        force_refresh: bool,
    ) -> Result<CachedPayload, GatewayError> {
        self.proxy_google_post_json(
            "places",
            "https://places.googleapis.com/v1/places:searchText",
            "places.id,places.displayName,places.formattedAddress,places.location,places.types,places.rating",
            field_mask,
            payload,
            DEFAULT_PLACES_TTL_SECS,
            force_refresh,
        )
        .await
    }

    pub async fn fetch_routes_compute(
        self: &Arc<Self>,
        payload: &serde_json::Value,
        field_mask: Option<&str>,
        force_refresh: bool,
    ) -> Result<CachedPayload, GatewayError> {
        self.proxy_google_post_json(
            "routes",
            "https://routes.googleapis.com/directions/v2:computeRoutes",
            "routes.duration,routes.distanceMeters,routes.polyline.encodedPolyline",
            field_mask,
            payload,
            DEFAULT_ROUTES_TTL_SECS,
            force_refresh,
        )
        .await
    }

    pub async fn get_render_artifact(
        self: &Arc<Self>,
        raw_key: &str,
        force_refresh: bool,
    ) -> Result<CachedPayload, GatewayError> {
        let key = sanitize_artifact_key(raw_key)?;
        let r2_key = format!("renders/{}", key);
        if let Some(hit) = self.read_l1("renders", &key, force_refresh) {
            return Ok(hit);
        }
        if let Some(hit) = self
            .read_l2_cloudflare(
                "renders",
                &key,
                &r2_key,
                DEFAULT_RENDER_TTL_SECS,
                "application/octet-stream",
                force_refresh,
            )
            .await
        {
            return Ok(hit);
        }
        Err(GatewayError::NotFound(format!(
            "Render artifact '{}' not found in local cache or Cloudflare R2",
            key
        )))
    }

    pub async fn head_render_artifact(
        self: &Arc<Self>,
        raw_key: &str,
    ) -> Result<CacheEntryMeta, GatewayError> {
        let key = sanitize_artifact_key(raw_key)?;
        if let Some(meta) = self.read_l1_meta_only("renders", &key) {
            return Ok(meta);
        }
        let payload = self.get_render_artifact(&key, false).await?;
        Ok(payload.meta)
    }

    pub async fn put_render_artifact(
        self: &Arc<Self>,
        raw_key: &str,
        bytes: &[u8],
        content_type: &str,
    ) -> Result<RenderPutReceipt, GatewayError> {
        let key = sanitize_artifact_key(raw_key)?;
        if bytes.is_empty() {
            return Err(GatewayError::BadRequest(
                "Render artifact body must not be empty".into(),
            ));
        }
        if bytes.len() > MAX_RENDER_ARTIFACT_BYTES {
            return Err(GatewayError::BadRequest(format!(
                "Render artifact exceeds max size of {} bytes",
                MAX_RENDER_ARTIFACT_BYTES
            )));
        }
        let ct = if content_type.trim().is_empty() {
            "application/octet-stream"
        } else {
            content_type.trim()
        };
        let meta = self.write_l1(
            "renders",
            &key,
            bytes,
            ct,
            DEFAULT_RENDER_TTL_SECS,
            "client_render",
        )?;
        self.render_puts.fetch_add(1, Ordering::Relaxed);
        let r2_key = format!("renders/{}", key);
        let r2_synced = self.write_l2_cloudflare(&r2_key, bytes, ct).await;
        Ok(RenderPutReceipt {
            artifact_key: key.clone(),
            sha256: meta.sha256,
            etag: meta.etag,
            bytes: bytes.len(),
            revision: meta.revision,
            l1_saved: true,
            r2_synced,
            public_url: format!("{}/renders/{}", self.cloudflare_read_base, key),
        })
    }

    pub fn stats(&self) -> MapsCacheStats {
        let (entries, bytes) = count_cache_dir(&self.cache_root);
        MapsCacheStats {
            l1_hits: self.l1_hits.load(Ordering::Relaxed),
            l2_cf_hits: self.l2_cf_hits.load(Ordering::Relaxed),
            l3_origin_fetches: self.l3_origin_fetches.load(Ordering::Relaxed),
            r2_uploads: self.r2_uploads.load(Ordering::Relaxed),
            render_puts: self.render_puts.load(Ordering::Relaxed),
            cached_entries: entries,
            cached_bytes: bytes,
            google_maps_key_loaded: self.key_vault.get_key("GOOGLE_MAPS_API_KEY").is_some(),
            cloudflare_read_base: self.cloudflare_read_base.clone(),
            cloudflare_r2_bucket: self.cloudflare_r2_bucket.clone(),
            cloudflare_write_enabled: self.has_r2_write_creds(),
            cache_root: self.cache_root.display().to_string(),
        }
    }
}

fn count_cache_dir(dir: &Path) -> (u64, u64) {
    let mut entries = 0u64;
    let mut bytes = 0u64;
    let Ok(rd) = std::fs::read_dir(dir) else {
        return (0, 0);
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            let (ce, cb) = count_cache_dir(&p);
            entries += ce;
            bytes += cb;
        } else if !p
            .file_name()
            .and_then(|s| s.to_str())
            .map(|s| s.ends_with(".meta.json") || s.ends_with(".tmp"))
            .unwrap_or(false)
        {
            entries += 1;
            bytes += entry.metadata().map(|m| m.len()).unwrap_or(0);
        }
    }
    (entries, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn temp_gateway(label: &str) -> (PathBuf, Arc<MapsRenderGateway>) {
        let dir =
            std::env::temp_dir().join(format!("kuroshio_maps_gw_{}_{}", label, Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let vault = Arc::new(NetworkKeyVault::new(dir.to_str().unwrap(), "test-node"));
        let gw = Arc::new(MapsRenderGateway::new(dir.to_str().unwrap(), vault));
        (dir, gw)
    }

    #[test]
    fn test_dem_binary_encode_decode_roundtrip_and_checksum() {
        let heights: Vec<f32> = (0..289).map(|i| (i as f32) * 1.5 - 50.0).collect();
        let bytes = encode_dem_binary(17, 42, &heights);
        assert_eq!(&bytes[..8], b"NAUTDEM1");
        let (dim, rev, decoded) = decode_dem_binary(&bytes).expect("valid ndem");
        assert_eq!(dim, 17);
        assert_eq!(rev, 42);
        assert_eq!(decoded.len(), 289);
        assert!((decoded[100] - heights[100]).abs() < 1e-6);

        let mut corrupted = bytes.clone();
        corrupted[30] ^= 0xff;
        assert!(decode_dem_binary(&corrupted).is_none());
    }

    #[test]
    fn test_dem_tile_parsing_and_cubesphere_wgs84() {
        let parsed = ParsedDemTileId::parse_filename("earth_PosX_l2_x1_y3.ndem").unwrap();
        assert_eq!(parsed.body_id, "earth");
        assert_eq!(parsed.face, CubeFace::PosX);
        assert_eq!(parsed.level, 2);
        assert_eq!(parsed.quad_x, 1);
        assert_eq!(parsed.quad_y, 3);
        assert!(ParsedDemTileId::parse_filename("../evil_PosX_l1_x0_y0.ndem").is_none());
        assert!(ParsedDemTileId::parse_filename("earth_PosX_l1_x99_y0.ndem").is_none());

        let north = cube_uv_to_sphere_dir(CubeFace::PosZ, 0.0, 0.0);
        let (lat, _lon) = sphere_dir_to_wgs84_deg(north);
        assert!((lat - 90.0).abs() < 1e-6);

        let eq = cube_uv_to_sphere_dir(CubeFace::PosX, 0.0, 0.0);
        let (lat_eq, lon_eq) = sphere_dir_to_wgs84_deg(eq);
        assert!(lat_eq.abs() < 1e-6);
        assert!(lon_eq.abs() < 1e-6);
    }

    #[test]
    fn test_3dtiles_uri_rewriting_strips_api_keys_and_blocks_ssrf() {
        let mut doc = serde_json::json!({
            "root": {
                "content": {
                    "uri": "/v1/3dtiles/datasets/root/files/child.json?session=abc123&key=SECRET_KEY_123"
                },
                "children": [
                    { "content": { "uri": "https://tile.googleapis.com/v1/3dtiles/tile1.glb?key=SECRET_KEY_123&session=abc123" } }
                ]
            }
        });
        rewrite_3dtiles_json_uris(&mut doc);
        let serialized = serde_json::to_string(&doc).unwrap();
        assert!(!serialized.contains("SECRET_KEY_123"));
        assert!(serialized.contains("/api/maps/3dtiles/tile?uri="));

        assert!(validate_3dtiles_uri("/v1/3dtiles/datasets/x/y.glb?session=1").is_ok());
        assert!(validate_3dtiles_uri(
            "https://tile.googleapis.com/v1/3dtiles/a.glb?key=SHOULD_STRIP"
        )
        .unwrap()
        .ends_with("/v1/3dtiles/a.glb"));
        assert!(validate_3dtiles_uri("http://169.254.169.254/latest/meta-data").is_err());
        assert!(validate_3dtiles_uri("https://evil.example/v1/3dtiles/a.glb").is_err());
        assert!(validate_3dtiles_uri("/v1/3dtiles/../../etc/passwd").is_err());
    }

    #[tokio::test]
    async fn test_render_artifact_put_get_head_and_l1_lazy_cache() {
        let (dir, gw) = temp_gateway("renders");
        let payload = br#"{"uri":"world://earth/35.6586,139.7454@250","vertices":512}"#;
        let receipt = gw
            .put_render_artifact(
                "worlds/tokyo_tower.render.json",
                payload,
                "application/json",
            )
            .await
            .expect("put render artifact");
        assert!(receipt.l1_saved);
        assert_eq!(receipt.bytes, payload.len());
        assert_eq!(receipt.revision, 1);

        let head = gw
            .head_render_artifact("worlds/tokyo_tower.render.json")
            .await
            .expect("head render artifact");
        assert_eq!(head.etag, receipt.etag);

        let fetched = gw
            .get_render_artifact("worlds/tokyo_tower.render.json", false)
            .await
            .expect("get render artifact");
        assert_eq!(fetched.cache_header, "HIT-LOCAL");
        assert_eq!(fetched.bytes, payload);

        assert!(gw
            .get_render_artifact("../escape.bin", false)
            .await
            .is_err());
        let stats = gw.stats();
        assert_eq!(stats.l1_hits, 1);
        assert_eq!(stats.render_puts, 1);
        assert!(stats.cached_entries >= 1);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
