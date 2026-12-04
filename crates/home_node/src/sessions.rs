//! Persistent opaque bearer sessions. Only token hashes are stored.
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use sha2::{Digest, Sha256};
use std::path::Path;

pub struct SessionStore { db: Connection }

/// Public room history is a bounded recent feed, not a permanent archive.
pub const CLUB_HISTORY_PER_SCENE: usize = 1000;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct ClubPresence { pub principal_did: String, pub scene: String, pub seen_at_s: u64 }

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct ClubMessage { pub id: i64, pub principal_did: String, pub scene: String, pub text: String, pub sent_at_s: u64 }

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct NodeScreenDescriptor {
    pub screen_id: String,
    pub display_label: String,
    pub width_px: u32,
    pub height_px: u32,
    pub refresh_hz: u32,
    pub is_primary: bool,
    pub stream_available: bool,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct AccountNodeRecord {
    pub node_id: String,
    pub principal_did: String,
    pub label: String,
    pub office_id: String,
    pub role: String,
    pub stream_signaling_url: Option<String>,
    pub status: String,
    pub cpu_usage_pct: f32,
    pub ram_usage_pct: f32,
    pub ecef_anchor: Option<[f64; 3]>,
    pub updated_at_s: u64,
    pub screens: Vec<NodeScreenDescriptor>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct RegisterAccountNodeInput {
    pub node_id: String,
    pub label: String,
    pub office_id: String,
    pub role: String,
    pub stream_signaling_url: Option<String>,
    pub status: String,
    pub cpu_usage_pct: f32,
    pub ram_usage_pct: f32,
    pub ecef_anchor: Option<[f64; 3]>,
    #[serde(default)]
    pub screens: Vec<NodeScreenDescriptor>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct NodeBrowserSession {
    pub session_id: String,
    pub principal_did: String,
    pub office_id: String,
    pub node_id: String,
    pub screen_id: String,
    pub signaling_endpoint: String,
    pub expires_at_s: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct OfficePrivateSession {
    pub session_id: String,
    pub owner_did: String,
    pub requested_agent: String,
    pub carousel_manager: String,
    pub status: String,
    pub created_at_s: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct OfficePrivateMessage {
    pub id: i64,
    pub session_id: String,
    pub sender: String,
    pub text: String,
    pub sent_at_s: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct NodeContactProof {
    pub node_id: String,
    pub node_pubkey_hex: String,
    pub nonce_hex: String,
    pub timestamp_s: u64,
    pub signature_hex: String,
}

impl NodeContactProof {
    pub fn signing_message(&self) -> String {
        format!("ATLANTIS-NODE-CONTACT-V1\n{}\n{}\n{}\n{}",
            self.node_id, self.node_pubkey_hex, self.nonce_hex, self.timestamp_s)
    }
    pub fn verify(&self, now: u64) -> Result<(), String> {
        if self.node_id.is_empty() || self.node_id.len() > 96
            || !self.node_id.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            || self.node_pubkey_hex.len() != 64 || self.nonce_hex.len() != 64
            || !self.nonce_hex.bytes().all(|b| b.is_ascii_hexdigit())
            || now.abs_diff(self.timestamp_s) > 120 {
            return Err("Invalid node contact fields or timestamp".into());
        }
        let did = format!("did:atlantis:{}", self.node_pubkey_hex);
        let key = atlantis_protocol::PearlEnclaveIdentity::verifying_key_from_did(&did)
            .map_err(|e| e.to_string())?;
        let raw = atlantis_protocol::hex_to_bytes(&self.signature_hex).map_err(|e| e.to_string())?;
        let sig = ed25519_dalek::Signature::from_slice(&raw).map_err(|e| e.to_string())?;
        use ed25519_dalek::Verifier;
        key.verify(self.signing_message().as_bytes(), &sig).map_err(|e| e.to_string())
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct PendingNodeContact {
    pub contact_id: String,
    pub pairing_code: String,
    pub expires_at_s: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ApprovedNodeUpdate {
    pub manifest: atlantis_protocol::NodeReleaseManifest,
    pub binary_url: String,
    pub approved_at_s: u64,
}

/// Stable manager ownership is independent of the current host node or guest placement.
pub fn office_carousel_manager(agent: &str) -> Option<&'static str> {
    match agent.to_ascii_lowercase().as_str() {
        "levi" => Some("levi"),
        "sebastian" => Some("sebastian"),
        "scuttle" => Some("scuttle"),
        "ursula" => Some("ursula"),
        "triton" => Some("triton"),
        _ => None,
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct CombatProgression {
    pub principal_did: String,
    pub water_seal: bool,
    pub fire_seal: bool,
    pub guardian_cleared: bool,
    pub sigil: Option<String>,
    pub updated_at_s: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiteVerification {
    Surveyed,
    Fictional,
    Unverified,
}

impl SiteVerification {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Surveyed => "surveyed",
            Self::Fictional => "fictional",
            Self::Unverified => "unverified",
        }
    }

    pub fn from_db(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "surveyed" => Ok(Self::Surveyed),
            "fictional" => Ok(Self::Fictional),
            "unverified" => Ok(Self::Unverified),
            other => Err(format!("Unsupported site verification: {other}")),
        }
    }
}

/// Converts WGS84 geodetic coordinates into Earth-Centered, Earth-Fixed (`ECEF`, `f64`, metres).
pub fn wgs84_to_ecef(lat_deg: f64, lon_deg: f64, alt_m: f64) -> Result<[f64; 3], String> {
    if !lat_deg.is_finite()
        || !lon_deg.is_finite()
        || !alt_m.is_finite()
        || !(-90.0..=90.0).contains(&lat_deg)
        || !(-180.0..=180.0).contains(&lon_deg)
        || !(-12_000.0..=500_000.0).contains(&alt_m)
    {
        return Err("Coordinates out of valid WGS84 planetary bounds".into());
    }
    const WGS84_A: f64 = 6_378_137.0;
    const WGS84_E2: f64 = 6.694_379_990_14e-3;
    let lat = lat_deg.to_radians();
    let lon = lon_deg.to_radians();
    let sin_lat = lat.sin();
    let cos_lat = lat.cos();
    let n = WGS84_A / (1.0 - WGS84_E2 * sin_lat * sin_lat).sqrt();
    let x = (n + alt_m) * cos_lat * lon.cos();
    let y = (n + alt_m) * cos_lat * lon.sin();
    let z = (n * (1.0 - WGS84_E2) + alt_m) * sin_lat;
    Ok([x, y, z])
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct WorldSiteAnchor {
    pub site_id: String,
    pub label: String,
    pub category: String,
    pub latitude_deg: f64,
    pub longitude_deg: f64,
    pub altitude_m: f64,
    pub ecef_anchor: [f64; 3],
    pub safe_landing_radius_m: f64,
    pub access_state: String,
    pub verification: SiteVerification,
    pub notes: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct SavedDestinationRecord {
    pub destination_id: String,
    pub label: String,
    pub category: String,
    pub latitude_deg: f64,
    pub longitude_deg: f64,
    pub altitude_m: f64,
    pub ecef_anchor: [f64; 3],
    pub verification: SiteVerification,
    pub notes: String,
    pub created_at_s: u64,
    pub updated_at_s: u64,
}

fn default_saved_dest_category() -> String {
    "custom".into()
}

fn default_saved_verification() -> SiteVerification {
    SiteVerification::Unverified
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct UpsertSavedDestinationInput {
    pub destination_id: String,
    pub label: String,
    #[serde(default = "default_saved_dest_category")]
    pub category: String,
    pub latitude_deg: f64,
    pub longitude_deg: f64,
    #[serde(default)]
    pub altitude_m: f64,
    #[serde(default = "default_saved_verification")]
    pub verification: SiteVerification,
    #[serde(default)]
    pub notes: String,
}

/// Authoritative world approach registry distinguishing surveyed real sites from fictional/unverified loci.
pub fn canonical_world_destinations() -> Vec<WorldSiteAnchor> {
    let entries = [
        (
            "atlantis_flight_pad",
            "Atlantis Dart Flight Pad",
            "flight_pad",
            31.2,
            -31.8,
            12.0,
            35.0,
            "open",
            SiteVerification::Fictional,
            "Primary Dart launch deck outside Kuroshio Fortress.",
        ),
        (
            "houston_recovery_hospital",
            "Houston Recovery Hospital (Texas Medical Center)",
            "hospital",
            29.7097,
            -95.3982,
            15.0,
            120.0,
            "open",
            SiteVerification::Surveyed,
            "Surveyed WGS84 anchor for the Texas Medical Center approach corridor.",
        ),
        (
            "castle_approach_north",
            "Sovereign Castle Approach",
            "castle",
            51.1789,
            -1.8262,
            105.0,
            60.0,
            "restricted_perimeter",
            SiteVerification::Fictional,
            "Highland castle keep approach ring; hold outside 60m perimeter.",
        ),
        (
            "atlantis_dungeon_floor_1",
            "Atlantis Dungeon Floor 1 Entrance",
            "dungeon",
            31.1996,
            -31.8004,
            -18.0,
            18.0,
            "keyed_seal",
            SiteVerification::Fictional,
            "Subsurface gate threshold requiring Water and Fire seal progression.",
        ),
    ];
    entries
        .into_iter()
        .map(
            |(site_id, label, category, lat, lon, alt, radius, access_state, verification, notes)| {
                WorldSiteAnchor {
                    site_id: site_id.to_string(),
                    label: label.to_string(),
                    category: category.to_string(),
                    latitude_deg: lat,
                    longitude_deg: lon,
                    altitude_m: alt,
                    ecef_anchor: wgs84_to_ecef(lat, lon, alt)
                        .expect("canonical world site coordinates must convert cleanly"),
                    safe_landing_radius_m: radius,
                    access_state: access_state.to_string(),
                    verification,
                    notes: notes.to_string(),
                }
            },
        )
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeBrowserError {
    Forbidden(String),
    Invalid(String),
    Unavailable(String),
    NotFound(String),
}

fn valid_club_scene(scene: &str) -> bool {
    matches!(scene, "Atlantis:surface" | "Atlantis:dungeon:1")
}

fn valid_node_identifier(raw: &str) -> bool {
    let s = raw.trim();
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn valid_display_text(raw: &str, max_chars: usize) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > max_chars || trimmed.chars().any(char::is_control) {
        return None;
    }
    Some(trimmed.to_string())
}

/// Validates that `raw` is a public `https://` or `wss://` signaling URL without credentials,
/// whitespace, control characters, or loopback/LAN-private hosts.
pub fn valid_https_or_wss_url(raw: &str) -> bool {
    let s = raw.trim();
    let rest = if let Some(r) = s.strip_prefix("wss://") {
        r
    } else if let Some(r) = s.strip_prefix("https://") {
        r
    } else {
        return false;
    };
    if s.chars().any(|c| c.is_whitespace() || c.is_control()) || s.contains('@') {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let host = if authority.starts_with('[') {
        authority.split(']').next().unwrap_or("").trim_start_matches('[')
    } else {
        authority.split(':').next().unwrap_or("")
    };
    let lower = host.to_ascii_lowercase();
    if lower.is_empty()
        || lower == "localhost"
        || lower.ends_with(".localhost")
        || lower == "::1"
        || lower.starts_with("127.")
        || lower.starts_with("10.")
        || lower.starts_with("192.168.")
        || lower.starts_with("169.254.")
        || lower.starts_with("0.")
    {
        return false;
    }
    if let Some(after_172) = lower.strip_prefix("172.") {
        if let Some(octet2) = after_172.split('.').next().and_then(|v| v.parse::<u8>().ok()) {
            if (16..=31).contains(&octet2) {
                return false;
            }
        }
    }
    true
}

const MAX_NODES_PER_ACCOUNT: usize = 16;
const MAX_SCREENS_PER_NODE: usize = 8;
const MAX_SAVED_DESTINATIONS_PER_ACCOUNT: usize = 64;

impl SessionStore {
    pub fn request_node_contact(&mut self, proof: &NodeContactProof, now: u64) -> Result<PendingNodeContact, String> {
        proof.verify(now)?;
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|e| e.to_string())?;
        let claimed: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM node_claims WHERE node_id=?1)",
            [&proof.node_id], |r| r.get(0)).map_err(|e| e.to_string())?;
        if claimed { return Err("Node is already claimed".into()); }
        tx.execute("DELETE FROM pending_node_contacts WHERE expires<=?1", [now]).map_err(|e| e.to_string())?;
        let pending_count: i64 = tx.query_row("SELECT COUNT(*) FROM pending_node_contacts WHERE approved_owner IS NULL",
            [], |r| r.get(0)).map_err(|e| e.to_string())?;
        if pending_count >= 1024 { return Err("Pending contact capacity reached".into()); }
        let mut random = [0u8; 8];
        SystemRandom::new().fill(&mut random).map_err(|_| "Random generator unavailable")?;
        let pairing_code = atlantis_protocol::bytes_to_hex(&random);
        let code_hash = format!("{:x}", Sha256::digest(pairing_code.as_bytes()));
        let contact_id = uuid::Uuid::new_v4().to_string();
        let expires = now + 600;
        tx.execute("INSERT INTO pending_node_contacts(contact_id,code_hash,node_id,pubkey,nonce,expires,approved_owner) VALUES (?1,?2,?3,?4,?5,?6,NULL)",
            params![contact_id, code_hash, proof.node_id, proof.node_pubkey_hex, proof.nonce_hex, expires])
            .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(PendingNodeContact { contact_id, pairing_code, expires_at_s: expires })
    }

    pub fn approve_node_contact(&mut self, principal: &str, code: &str, now: u64) -> Result<AccountNodeRecord, String> {
        let clean = code.trim().to_ascii_lowercase();
        if clean.len() != 16 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("Invalid pairing code".into());
        }
        let code_hash = format!("{:x}", Sha256::digest(clean.as_bytes()));
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|e| e.to_string())?;
        let contact: Option<(String, String, String)> = tx.query_row(
            "SELECT contact_id,node_id,pubkey FROM pending_node_contacts WHERE code_hash=?1 AND expires>?2 AND approved_owner IS NULL",
            params![code_hash, now], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional().map_err(|e| e.to_string())?;
        let (contact_id, node_id, pubkey) = contact.ok_or("Unknown, expired, or consumed pairing code")?;
        let claimed: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM node_claims WHERE node_id=?1)",
            [&node_id], |r| r.get(0)).map_err(|e| e.to_string())?;
        if claimed { return Err("Node already claimed".into()); }
        let count: i64 = tx.query_row("SELECT COUNT(*) FROM account_nodes WHERE principal=?1",
            [principal], |r| r.get(0)).map_err(|e| e.to_string())?;
        if count >= MAX_NODES_PER_ACCOUNT as i64 { return Err("Account node limit reached".into()); }
        tx.execute("INSERT INTO node_claims(node_id,principal,pubkey,claimed_at) VALUES (?1,?2,?3,?4)",
            params![node_id, principal, pubkey, now]).map_err(|e| e.to_string())?;
        tx.execute("INSERT INTO account_nodes(principal,node_id,label,office_id,role,stream_signaling_url,status,cpu_usage_pct,ram_usage_pct,ecef_x,ecef_y,ecef_z,updated_at) VALUES (?1,?2,?3,'kuroshio_hq','Node',NULL,'CLAIMED',0,0,NULL,NULL,NULL,?4)",
            params![principal, node_id, node_id, now]).map_err(|e| e.to_string())?;
        tx.execute("UPDATE pending_node_contacts SET approved_owner=?1 WHERE contact_id=?2",
            params![principal, contact_id]).map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        self.list_account_nodes(principal)?.into_iter().find(|n| n.node_id == node_id)
            .ok_or("Approved node record unavailable".into())
    }

    pub fn node_contact_approved(&self, contact_id: &str, now: u64) -> Result<bool, String> {
        let result: Option<Option<String>> = self.db.query_row(
            "SELECT approved_owner FROM pending_node_contacts WHERE contact_id=?1 AND expires>?2",
            params![contact_id, now], |r| r.get(0)).optional().map_err(|e| e.to_string())?;
        result.map(|owner| owner.is_some()).ok_or("Unknown or expired contact".into())
    }

    pub fn approve_node_update(&mut self, principal: &str, node_id: &str,
        manifest: &atlantis_protocol::NodeReleaseManifest, binary_url: &str,
        trusted_issuer: &str, now: u64) -> Result<ApprovedNodeUpdate, String> {
        let pubkey = self.claimed_node_pubkey(principal, node_id)?
            .ok_or("Node is not claimed by this account")?;
        manifest.verify(trusted_issuer, principal, node_id, &pubkey,
            &manifest.target_arch, now)?;
        let url = reqwest::Url::parse(binary_url).map_err(|e| e.to_string())?;
        if url.scheme() != "https" || url.host_str() != Some("tr7n7t7.com")
            || url.port().is_some() || !url.path().starts_with("/releases/")
            || url.query().is_some() || url.fragment().is_some()
            || !url.username().is_empty() || url.password().is_some() {
            return Err("Update URL must be a direct HTTPS release on tr7n7t7.com".into());
        }
        let json = serde_json::to_string(manifest).map_err(|e| e.to_string())?;
        self.db.execute("INSERT INTO approved_node_updates(node_id,principal,manifest_json,binary_url,approved_at) VALUES (?1,?2,?3,?4,?5) \
            ON CONFLICT(node_id) DO UPDATE SET principal=excluded.principal,manifest_json=excluded.manifest_json,binary_url=excluded.binary_url,approved_at=excluded.approved_at",
            params![node_id, principal, json, binary_url, now]).map_err(|e| e.to_string())?;
        Ok(ApprovedNodeUpdate { manifest: manifest.clone(), binary_url: binary_url.into(), approved_at_s: now })
    }

    pub fn poll_node_update(&mut self, proof: &NodeContactProof, now: u64) -> Result<Option<ApprovedNodeUpdate>, String> {
        proof.verify(now)?;
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|e| e.to_string())?;
        let key: Option<String> = tx.query_row("SELECT pubkey FROM node_claims WHERE node_id=?1",
            [&proof.node_id], |r| r.get(0)).optional().map_err(|e| e.to_string())?;
        if key.as_deref() != Some(proof.node_pubkey_hex.as_str()) { return Err("Node key is not claimed".into()); }
        tx.execute("DELETE FROM node_update_polls WHERE seen_at<?1", [now.saturating_sub(600)])
            .map_err(|e| e.to_string())?;
        tx.execute("INSERT INTO node_update_polls(nonce,node_id,seen_at) VALUES (?1,?2,?3)",
            params![proof.nonce_hex, proof.node_id, now]).map_err(|_| "Update poll nonce already used")?;
        let row: Option<(String, String, u64)> = tx.query_row(
            "SELECT manifest_json,binary_url,approved_at FROM approved_node_updates WHERE node_id=?1",
            [&proof.node_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional().map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        let Some((json, binary_url, approved_at_s)) = row else { return Ok(None); };
        let manifest: atlantis_protocol::NodeReleaseManifest = serde_json::from_str(&json).map_err(|e| e.to_string())?;
        if now >= manifest.expires_at_s { return Ok(None); }
        Ok(Some(ApprovedNodeUpdate { manifest, binary_url, approved_at_s }))
    }
    /// Called only after account authentication and an explicit enrollment action.
    pub fn node_ownership_status(&mut self, proof: &NodeContactProof, now: u64) -> Result<Option<String>, String> {
        proof.verify(now)?;
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|e| e.to_string())?;
        tx.execute("DELETE FROM node_ownership_polls WHERE seen_at<?1", [now.saturating_sub(600)])
            .map_err(|e| e.to_string())?;
        tx.execute("INSERT INTO node_ownership_polls(nonce,node_id,seen_at) VALUES (?1,?2,?3)",
            params![proof.nonce_hex, proof.node_id, now]).map_err(|_| "Ownership poll nonce already used")?;
        let claim: Option<(String, String)> = tx.query_row("SELECT principal,pubkey FROM node_claims WHERE node_id=?1",
            [&proof.node_id], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional().map_err(|e| e.to_string())?;
        if claim.as_ref().is_some_and(|(_, key)| key != &proof.node_pubkey_hex) {
            return Err("Node ID belongs to a different key".into());
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(claim.map(|(owner, _)| owner))
    }

    pub fn enroll_owner_ble_key(&mut self, principal: &str, pubkey_hex: &str, now: u64) -> Result<(), String> {
        let did = format!("did:atlantis:{pubkey_hex}");
        atlantis_protocol::PearlEnclaveIdentity::verifying_key_from_did(&did)
            .map_err(|e| e.to_string())?;
        self.db.execute("INSERT INTO owner_ble_keys(principal,pubkey,enrolled_at) VALUES (?1,?2,?3) \
            ON CONFLICT(principal) DO UPDATE SET pubkey=excluded.pubkey,enrolled_at=excluded.enrolled_at",
            params![principal, pubkey_hex, now]).map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn issue_owner_ble_challenge(&mut self, principal: &str, node_id: &str,
        action_digest_hex: &str, now: u64) -> Result<atlantis_protocol::BleOwnerChallenge, String> {
        if self.claimed_node_pubkey(principal, node_id)?.is_none() {
            return Err("Node is not claimed by this account".into());
        }
        let enrolled: bool = self.db.query_row("SELECT EXISTS(SELECT 1 FROM owner_ble_keys WHERE principal=?1)",
            [principal], |r| r.get(0)).map_err(|e| e.to_string())?;
        if !enrolled { return Err("No enrolled owner Bluetooth key".into()); }
        let mut nonce = [0u8; 32];
        SystemRandom::new().fill(&mut nonce).map_err(|_| "Random generator unavailable")?;
        let challenge = atlantis_protocol::BleOwnerChallenge {
            owner_did: principal.into(), node_id: node_id.into(),
            action_digest_hex: action_digest_hex.into(),
            nonce_hex: atlantis_protocol::bytes_to_hex(&nonce), expires_at_s: now + 120,
        };
        challenge.validate(now)?;
        let payload = serde_json::to_string(&challenge).map_err(|e| e.to_string())?;
        self.db.execute("INSERT INTO owner_ble_challenges(nonce,principal,node_id,expires,payload) VALUES (?1,?2,?3,?4,?5)",
            params![challenge.nonce_hex, principal, node_id, challenge.expires_at_s, payload])
            .map_err(|e| e.to_string())?;
        Ok(challenge)
    }

    /// Internal local-BLE adapter path. Never expose `observed_authenticated_ble`
    /// as a user-controlled HTTP request field.
    pub fn consume_owner_ble_approval(&mut self, approval: &atlantis_protocol::BleOwnerApproval,
        expected_action_digest: &str, observed_authenticated_ble: bool, now: u64) -> Result<(), String> {
        let challenge = &approval.challenge;
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|e| e.to_string())?;
        let enrolled: Option<String> = tx.query_row("SELECT pubkey FROM owner_ble_keys WHERE principal=?1",
            [&challenge.owner_did], |r| r.get(0)).optional().map_err(|e| e.to_string())?;
        let enrolled = enrolled.ok_or("No enrolled owner Bluetooth key")?;
        let stored: Option<String> = tx.query_row(
            "SELECT payload FROM owner_ble_challenges WHERE nonce=?1 AND principal=?2 AND node_id=?3 AND expires>?4",
            params![challenge.nonce_hex, challenge.owner_did, challenge.node_id, now], |r| r.get(0))
            .optional().map_err(|e| e.to_string())?;
        if stored.as_deref() != Some(serde_json::to_string(challenge).map_err(|e| e.to_string())?.as_str()) {
            return Err("Unknown, expired, or consumed Bluetooth challenge".into());
        }
        approval.verify(&enrolled, &challenge.owner_did, &challenge.node_id,
            expected_action_digest, &challenge.nonce_hex, observed_authenticated_ble, now)?;
        tx.execute("DELETE FROM owner_ble_challenges WHERE nonce=?1", [&challenge.nonce_hex])
            .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(())
    }
    pub fn open_office_private_session(&mut self, owner: &str, agent: &str,
        first_message: &str, now: u64) -> Result<OfficePrivateSession, String> {
        let manager = office_carousel_manager(agent).ok_or("Unknown office representative")?;
        let text = first_message.trim();
        if text.is_empty() || text.chars().count() > 2000 { return Err("Message must contain 1-2000 characters".into()); }
        let id = uuid::Uuid::new_v4().to_string();
        let session = OfficePrivateSession { session_id: id.clone(), owner_did: owner.into(),
            requested_agent: manager.into(), carousel_manager: manager.into(),
            status: "requested".into(), created_at_s: now };
        let tx = self.db.transaction().map_err(|e| e.to_string())?;
        tx.execute("INSERT INTO office_private_sessions VALUES (?1,?2,?3,?4,?5,?6)",
            params![id, owner, manager, manager, "requested", now]).map_err(|e| e.to_string())?;
        tx.execute("INSERT INTO office_private_messages(session_id,sender,text,sent_at) VALUES (?1,?2,?3,?4)",
            params![id, "owner", text, now]).map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(session)
    }

    pub fn list_office_private_sessions(&self, owner: &str) -> Result<Vec<OfficePrivateSession>, String> {
        let mut stmt = self.db.prepare("SELECT session_id,owner,requested_agent,carousel_manager,status,created_at FROM office_private_sessions WHERE owner=?1 ORDER BY created_at DESC LIMIT 100")
            .map_err(|e| e.to_string())?;
        let rows = stmt.query_map([owner], |r| Ok(OfficePrivateSession {
            session_id: r.get(0)?, owner_did: r.get(1)?, requested_agent: r.get(2)?,
            carousel_manager: r.get(3)?, status: r.get(4)?, created_at_s: r.get(5)?,
        })).map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
    }

    pub fn list_office_private_messages(&self, owner: &str, session_id: &str) -> Result<Vec<OfficePrivateMessage>, String> {
        let belongs: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM office_private_sessions WHERE session_id=?1 AND owner=?2)",
            params![session_id, owner], |r| r.get(0)).map_err(|e| e.to_string())?;
        if !belongs { return Err("Session unavailable".into()); }
        let mut stmt = self.db.prepare("SELECT id,session_id,sender,text,sent_at FROM office_private_messages WHERE session_id=?1 ORDER BY id LIMIT 500")
            .map_err(|e| e.to_string())?;
        let rows = stmt.query_map([session_id], |r| Ok(OfficePrivateMessage {
            id: r.get(0)?, session_id: r.get(1)?, sender: r.get(2)?, text: r.get(3)?, sent_at_s: r.get(4)?,
        })).map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
    }

    pub fn post_office_private_message(&mut self, owner: &str, session_id: &str,
        text: &str, now: u64) -> Result<OfficePrivateMessage, String> {
        let clean = text.trim();
        if clean.is_empty() || clean.chars().count() > 2000 { return Err("Message must contain 1-2000 characters".into()); }
        let tx = self.db.transaction().map_err(|e| e.to_string())?;
        let belongs: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM office_private_sessions WHERE session_id=?1 AND owner=?2)",
            params![session_id, owner], |r| r.get(0)).map_err(|e| e.to_string())?;
        if !belongs { return Err("Session unavailable".into()); }
        tx.execute("INSERT INTO office_private_messages(session_id,sender,text,sent_at) VALUES (?1,?2,?3,?4)",
            params![session_id, "owner", clean, now]).map_err(|e| e.to_string())?;
        let id = tx.last_insert_rowid();
        tx.commit().map_err(|e| e.to_string())?;
        Ok(OfficePrivateMessage { id, session_id: session_id.into(), sender: "owner".into(), text: clean.into(), sent_at_s: now })
    }
    /// Returns only a node key proven by the single-use claim flow, never an unverified inventory row.
    pub fn claimed_node_pubkey(&self, principal: &str, node_id: &str) -> Result<Option<String>, String> {
        self.db.query_row(
            "SELECT pubkey FROM node_claims WHERE principal=?1 AND node_id=?2",
            params![principal, node_id], |row| row.get(0),
        ).optional().map_err(|e| e.to_string())
    }
    pub fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref();
        #[cfg(unix)]
        if path != Path::new(":memory:") {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let file = std::fs::OpenOptions::new().read(true).write(true).create(true)
                .truncate(false).mode(0o600).open(path).map_err(|e| e.to_string())?;
            file.set_permissions(std::fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
        }
        let db = Connection::open(path).map_err(|e| e.to_string())?;
        db.busy_timeout(std::time::Duration::from_secs(3)).map_err(|e| e.to_string())?;
        db.execute_batch("PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS auth_sessions (
                token_hash TEXT PRIMARY KEY, principal TEXT NOT NULL,
                expires INTEGER NOT NULL, last_seen INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS auth_accounts (
                principal TEXT PRIMARY KEY, created INTEGER NOT NULL, last_login INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS office_private_sessions (
                session_id TEXT PRIMARY KEY, owner TEXT NOT NULL,
                requested_agent TEXT NOT NULL, carousel_manager TEXT NOT NULL,
                status TEXT NOT NULL, created_at INTEGER NOT NULL);
            CREATE INDEX IF NOT EXISTS office_private_owner ON office_private_sessions(owner, created_at);
            CREATE TABLE IF NOT EXISTS office_private_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL,
                sender TEXT NOT NULL, text TEXT NOT NULL, sent_at INTEGER NOT NULL);
            CREATE INDEX IF NOT EXISTS office_private_message_session ON office_private_messages(session_id, id);
            CREATE TABLE IF NOT EXISTS account_planets (
                principal TEXT PRIMARY KEY, planet_id TEXT NOT NULL UNIQUE, name TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS wallet_links (
                principal TEXT PRIMARY KEY, wallet TEXT NOT NULL UNIQUE);
            CREATE TABLE IF NOT EXISTS wallet_challenges (
                nonce TEXT PRIMARY KEY, principal TEXT NOT NULL, expires INTEGER NOT NULL, payload TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS node_claims (
                node_id TEXT PRIMARY KEY, principal TEXT NOT NULL, pubkey TEXT NOT NULL, claimed_at INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS node_claim_challenges (
                nonce TEXT PRIMARY KEY, principal TEXT NOT NULL, node_id TEXT NOT NULL, expires INTEGER NOT NULL, payload TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS pending_node_contacts (
                contact_id TEXT PRIMARY KEY, code_hash TEXT NOT NULL UNIQUE,
                node_id TEXT NOT NULL, pubkey TEXT NOT NULL, nonce TEXT NOT NULL UNIQUE,
                expires INTEGER NOT NULL, approved_owner TEXT);
            CREATE TABLE IF NOT EXISTS approved_node_updates (
                node_id TEXT PRIMARY KEY, principal TEXT NOT NULL,
                manifest_json TEXT NOT NULL, binary_url TEXT NOT NULL,
                approved_at INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS node_update_polls (
                nonce TEXT PRIMARY KEY, node_id TEXT NOT NULL, seen_at INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS node_ownership_polls (
                nonce TEXT PRIMARY KEY, node_id TEXT NOT NULL, seen_at INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS owner_ble_keys (
                principal TEXT PRIMARY KEY, pubkey TEXT NOT NULL, enrolled_at INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS owner_ble_challenges (
                nonce TEXT PRIMARY KEY, principal TEXT NOT NULL, node_id TEXT NOT NULL,
                expires INTEGER NOT NULL, payload TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS club_presence (
                principal TEXT PRIMARY KEY, scene TEXT NOT NULL, seen_at INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS club_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT, principal TEXT NOT NULL,
                scene TEXT NOT NULL, text TEXT NOT NULL, sent_at INTEGER NOT NULL);
            CREATE INDEX IF NOT EXISTS club_messages_scene_id ON club_messages(scene, id);
            CREATE INDEX IF NOT EXISTS club_messages_principal_id ON club_messages(principal, id);
            CREATE TABLE IF NOT EXISTS club_message_rates (
                principal TEXT PRIMARY KEY, sent_at INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS node_browser_sessions (
                session_id TEXT PRIMARY KEY, principal TEXT NOT NULL,
                office_id TEXT NOT NULL, node_id TEXT NOT NULL,
                screen_id TEXT NOT NULL DEFAULT 'display-0',
                signaling_url TEXT NOT NULL, expires INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS account_nodes (
                principal TEXT NOT NULL,
                node_id TEXT NOT NULL,
                label TEXT NOT NULL,
                office_id TEXT NOT NULL,
                role TEXT NOT NULL,
                stream_signaling_url TEXT,
                status TEXT NOT NULL,
                cpu_usage_pct REAL NOT NULL DEFAULT 0.0,
                ram_usage_pct REAL NOT NULL DEFAULT 0.0,
                ecef_x REAL,
                ecef_y REAL,
                ecef_z REAL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (principal, node_id));
            CREATE TABLE IF NOT EXISTS node_screens (
                principal TEXT NOT NULL,
                node_id TEXT NOT NULL,
                screen_id TEXT NOT NULL,
                display_label TEXT NOT NULL,
                width_px INTEGER NOT NULL,
                height_px INTEGER NOT NULL,
                refresh_hz INTEGER NOT NULL,
                is_primary INTEGER NOT NULL DEFAULT 0,
                stream_available INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (principal, node_id, screen_id));
            CREATE TABLE IF NOT EXISTS combat_progression (
                principal TEXT PRIMARY KEY,
                water_seal INTEGER NOT NULL DEFAULT 0,
                fire_seal INTEGER NOT NULL DEFAULT 0,
                guardian_cleared INTEGER NOT NULL DEFAULT 0,
                sigil TEXT,
                updated_at INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS account_saved_destinations (
                principal TEXT NOT NULL,
                destination_id TEXT NOT NULL,
                label TEXT NOT NULL,
                category TEXT NOT NULL,
                latitude_deg REAL NOT NULL,
                longitude_deg REAL NOT NULL,
                altitude_m REAL NOT NULL,
                ecef_x REAL NOT NULL,
                ecef_y REAL NOT NULL,
                ecef_z REAL NOT NULL,
                verification TEXT NOT NULL,
                notes TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (principal, destination_id));").map_err(|e| e.to_string())?;
        let _ = db.execute(
            "ALTER TABLE node_browser_sessions ADD COLUMN screen_id TEXT NOT NULL DEFAULT 'display-0'",
            [],
        );
        Ok(Self { db })
    }
    fn hash(token: &str) -> Result<String, String> {
        if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("Invalid session".into());
        }
        Ok(atlantis_protocol::bytes_to_hex(&Sha256::digest(token.as_bytes())))
    }
    pub fn issue(&mut self, principal: &str, now: u64, identity_expiry: u64) -> Result<(String, u64), String> {
        if now >= identity_expiry || !principal.starts_with("did:atlantis:") { return Err("Invalid identity".into()); }
        let expires = identity_expiry.min(now.saturating_add(3600));
        let mut secret = [0u8; 32];
        SystemRandom::new().fill(&mut secret).map_err(|_| "Session randomness unavailable")?;
        let token = atlantis_protocol::bytes_to_hex(&secret);
        let tx = self.db.transaction().map_err(|e| e.to_string())?;
        tx.execute("DELETE FROM auth_sessions WHERE expires <= ?1 OR last_seen <= ?2", params![now, now.saturating_sub(900)])
            .map_err(|e| e.to_string())?;
        tx.execute("INSERT INTO auth_accounts VALUES (?1, ?2, ?2) ON CONFLICT(principal) DO UPDATE SET last_login=excluded.last_login", params![principal, now]).map_err(|e| e.to_string())?;
        tx.execute("INSERT INTO auth_sessions VALUES (?1, ?2, ?3, ?4)", params![Self::hash(&token)?, principal, expires, now])
            .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok((token, expires))
    }
    pub fn authenticate(&mut self, token: &str, now: u64) -> Result<String, String> {
        let hash = Self::hash(token)?;
        let tx = self.db.transaction().map_err(|e| e.to_string())?;
        let row: Option<(String, u64, u64)> = tx.query_row(
            "SELECT principal, expires, last_seen FROM auth_sessions WHERE token_hash=?1", [&hash],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?))).optional().map_err(|e| e.to_string())?;
        let (principal, expires, last_seen) = row.ok_or("Unknown or revoked session")?;
        if now >= expires || now >= last_seen.saturating_add(900) || now < last_seen {
            return Err("Expired session".into());
        }
        tx.execute("UPDATE auth_sessions SET last_seen=?1 WHERE token_hash=?2", params![now, hash]).map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(principal)
    }
    pub fn personal_planet(&self, principal: &str) -> Result<Option<(String, String)>, String> {
        self.db.query_row(
            "SELECT planet_id, name FROM account_planets WHERE principal = ?1",
            [principal],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ).optional().map_err(|e| e.to_string())
    }

    pub fn set_personal_planet(&self, principal: &str, name: &str) -> Result<(), String> {
        self.db.execute(
            "INSERT INTO account_planets (principal, planet_id, name) VALUES (?1, ?2, ?3)
             ON CONFLICT(principal) DO UPDATE SET name = excluded.name",
            rusqlite::params![principal, uuid::Uuid::new_v4().to_string(), name],
        ).map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn wallet(&self, principal: &str) -> Result<Option<String>, String> {
        self.db.query_row("SELECT wallet FROM wallet_links WHERE principal=?1", [principal], |r| r.get(0))
            .optional().map_err(|e| e.to_string())
    }
    pub fn set_club_presence(&mut self, principal: &str, scene: &str, now: u64) -> Result<(), String> {
        if !valid_club_scene(scene) { return Err("Unknown public scene".into()); }
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|e| e.to_string())?;
        tx.execute("DELETE FROM club_presence WHERE seen_at<=?1 OR seen_at>?2",
            params![now.saturating_sub(45), now]).map_err(|e| e.to_string())?;
        tx.execute("INSERT INTO club_presence(principal,scene,seen_at) VALUES (?1,?2,?3)
            ON CONFLICT(principal) DO UPDATE SET scene=excluded.scene,seen_at=excluded.seen_at",
            params![principal, scene, now]).map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(())
    }
    pub fn clear_club_presence(&mut self, principal: &str) -> Result<(), String> {
        self.db.execute("DELETE FROM club_presence WHERE principal=?1", [principal]).map_err(|e| e.to_string())?;
        Ok(())
    }
    pub fn club_presence(&self, scene: &str, now: u64) -> Result<Vec<ClubPresence>, String> {
        if !valid_club_scene(scene) { return Err("Unknown public scene".into()); }
        let mut query = self.db.prepare("SELECT principal,scene,seen_at FROM club_presence
            WHERE scene=?1 AND seen_at>?2 AND seen_at<=?3 ORDER BY principal LIMIT 100").map_err(|e| e.to_string())?;
        let rows = query.query_map(params![scene, now.saturating_sub(45), now], |row| Ok(ClubPresence {
            principal_did: row.get(0)?, scene: row.get(1)?, seen_at_s: row.get(2)?,
        })).map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>,_>>().map_err(|e| e.to_string())
    }
    pub fn post_club_message(&mut self, principal: &str, scene: &str, text: &str, now: u64) -> Result<ClubMessage, String> {
        if !valid_club_scene(scene) { return Err("Unknown public scene".into()); }
        let body = text.trim();
        if body.is_empty() || body.chars().count() > 500 || body.chars().any(char::is_control) {
            return Err("Message must contain 1-500 printable characters".into());
        }
        // The write reservation covers presence, throttle, insertion and pruning,
        // including independent processes using the same database.
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|e| e.to_string())?;
        let present: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM club_presence
            WHERE principal=?1 AND scene=?2 AND seen_at>?3 AND seen_at<=?4)",
            params![principal,scene,now.saturating_sub(45),now], |row| row.get(0)).map_err(|e| e.to_string())?;
        if !present { return Err("Join this scene before messaging".into()); }
        let last: Option<u64> = tx.query_row("SELECT MAX(sent_at) FROM (
            SELECT sent_at FROM club_message_rates WHERE principal=?1 UNION ALL
            SELECT sent_at FROM club_messages WHERE principal=?1 ORDER BY sent_at DESC LIMIT 1)",
            [principal], |row| row.get(0)).map_err(|e| e.to_string())?;
        if last.is_some_and(|sent| now < sent.saturating_add(2)) { return Err("Send messages at least two seconds apart".into()); }
        tx.execute("INSERT INTO club_messages(principal,scene,text,sent_at) VALUES (?1,?2,?3,?4)",
            params![principal,scene,body,now]).map_err(|e| e.to_string())?;
        let message = ClubMessage { id: tx.last_insert_rowid(), principal_did: principal.into(),
            scene: scene.into(), text: body.into(), sent_at_s: now };
        tx.execute("DELETE FROM club_message_rates WHERE sent_at<=?1", [now.saturating_sub(2)]).map_err(|e| e.to_string())?;
        tx.execute("INSERT INTO club_message_rates VALUES (?1,?2) ON CONFLICT(principal)
            DO UPDATE SET sent_at=excluded.sent_at", params![principal,now]).map_err(|e| e.to_string())?;
        tx.execute("DELETE FROM club_messages WHERE scene=?1 AND id NOT IN
            (SELECT id FROM club_messages WHERE scene=?1 ORDER BY id DESC LIMIT ?2)",
            params![scene,CLUB_HISTORY_PER_SCENE as i64]).map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(message)
    }
    pub fn club_messages(&self, scene: &str, after: i64) -> Result<Vec<ClubMessage>, String> {
        if !valid_club_scene(scene) { return Err("Unknown public scene".into()); }
        let mut query = self.db.prepare("SELECT id,principal,scene,text,sent_at FROM club_messages
            WHERE scene=?1 AND id>?2 ORDER BY id DESC LIMIT 100").map_err(|e| e.to_string())?;
        let rows = query.query_map(params![scene,after.max(0)], |row| Ok(ClubMessage {
            id: row.get(0)?, principal_did: row.get(1)?, scene: row.get(2)?,
            text: row.get(3)?, sent_at_s: row.get(4)?,
        })).map_err(|e| e.to_string())?;
        let mut messages = rows.collect::<Result<Vec<_>,_>>().map_err(|e| e.to_string())?;
        messages.reverse();
        Ok(messages)
    }
    pub fn issue_wallet_challenge(&mut self, principal: &str, wallet: &str, now: u64, ttl: u64)
        -> Result<crate::SolanaWalletLinkChallenge, String> {
        atlantis_protocol::PearlEnclaveIdentity::verifying_key_from_did(&format!("did:atlantis:{}", wallet))
            .map_err(|e| e.to_string())?;
        let challenge = crate::SolanaWalletLinkChallenge {
            principal_did: principal.into(), wallet_pubkey_hex: wallet.to_ascii_lowercase(),
            nonce: uuid::Uuid::new_v4().simple().to_string(), issued_at_s: now,
            expires_at_s: now.saturating_add(ttl.clamp(30, 300)),
        };
        let tx = self.db.transaction().map_err(|e| e.to_string())?;
        let registered: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM auth_accounts WHERE principal=?1)", [principal], |r| r.get(0)).map_err(|e| e.to_string())?;
        if !registered { return Err("Unknown account".into()); }
        tx.execute("DELETE FROM wallet_challenges WHERE expires<=?1", [now]).map_err(|e| e.to_string())?;
        // One active challenge per account; replacing it invalidates the older request.
        tx.execute("DELETE FROM wallet_challenges WHERE principal=?1", [principal]).map_err(|e| e.to_string())?;
        tx.execute("INSERT INTO wallet_challenges VALUES (?1, ?2, ?3, ?4)",
            params![challenge.nonce, principal, challenge.expires_at_s, serde_json::to_string(&challenge).map_err(|e| e.to_string())?]).map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(challenge)
    }
    pub fn link_wallet(&mut self, principal: &str, challenge: &crate::SolanaWalletLinkChallenge, signature: &str, now: u64)
        -> Result<String, String> {
        if principal != challenge.principal_did { return Err("Challenge owner mismatch".into()); }
        challenge.verify_wallet_signature(signature, now)?;
        let tx = self.db.transaction().map_err(|e| e.to_string())?;
        let payload: Option<String> = tx.query_row("SELECT payload FROM wallet_challenges WHERE nonce=?1 AND principal=?2 AND expires>?3",
            params![challenge.nonce, principal, now], |r| r.get(0)).optional().map_err(|e| e.to_string())?;
        if payload.as_deref() != Some(serde_json::to_string(challenge).map_err(|e| e.to_string())?.as_str()) {
            return Err("Unknown, expired or consumed wallet challenge".into());
        }
        let existing: Option<String> = tx.query_row("SELECT wallet FROM wallet_links WHERE principal=?1", [principal], |r| r.get(0)).optional().map_err(|e| e.to_string())?;
        if existing.as_deref().is_some_and(|w| w != challenge.wallet_pubkey_hex) {
            return Err("Wallet replacement requires a separate recovery flow".into());
        }
        tx.execute("INSERT INTO wallet_links VALUES (?1, ?2) ON CONFLICT(principal) DO NOTHING", params![principal, challenge.wallet_pubkey_hex])
            .map_err(|_| "Wallet already belongs to another account".to_string())?;
        tx.execute("DELETE FROM wallet_challenges WHERE nonce=?1", [&challenge.nonce]).map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(challenge.wallet_pubkey_hex.clone())
    }

    pub fn issue_node_claim_challenge(
        &mut self,
        principal: &str,
        node_id: &str,
        node_pubkey_hex: &str,
        now: u64,
        ttl: u64,
    ) -> Result<crate::NodeClaimChallenge, String> {
        let clean_node = node_id.trim();
        if !valid_node_identifier(clean_node) {
            return Err("node_id must be a safe ASCII identifier".into());
        }
        atlantis_protocol::PearlEnclaveIdentity::verifying_key_from_did(&format!("did:atlantis:{}", node_pubkey_hex.trim()))
            .map_err(|e| e.to_string())?;

        let challenge = crate::NodeClaimChallenge {
            principal_did: principal.into(),
            node_id: clean_node.into(),
            node_pubkey_hex: node_pubkey_hex.trim().to_ascii_lowercase(),
            nonce: uuid::Uuid::new_v4().simple().to_string(),
            issued_at_s: now,
            expires_at_s: now.saturating_add(ttl.clamp(30, 300)),
        };

        let tx = self.db.transaction().map_err(|e| e.to_string())?;
        let registered: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM auth_accounts WHERE principal=?1)",
                [principal],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        if !registered {
            return Err("Unknown account".into());
        }

        // Check if node is already claimed by someone else
        let current_owner: Option<String> = tx
            .query_row(
                "SELECT principal FROM node_claims WHERE node_id=?1",
                [clean_node],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if let Some(owner) = current_owner {
            if owner != principal {
                return Err("Node is already claimed by another account".into());
            }
        }

        tx.execute("DELETE FROM node_claim_challenges WHERE expires<=?1", [now])
            .map_err(|e| e.to_string())?;
        tx.execute(
            "DELETE FROM node_claim_challenges WHERE principal=?1 AND node_id=?2",
            [principal, clean_node],
        )
        .map_err(|e| e.to_string())?;
        tx.execute(
            "INSERT INTO node_claim_challenges VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                challenge.nonce,
                principal,
                clean_node,
                challenge.expires_at_s,
                serde_json::to_string(&challenge).map_err(|e| e.to_string())?
            ],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(challenge)
    }

    pub fn commit_node_claim(
        &mut self,
        principal: &str,
        challenge: &crate::NodeClaimChallenge,
        signature: &str,
        label: Option<&str>,
        office_id: Option<&str>,
        role: Option<&str>,
        now: u64,
    ) -> Result<AccountNodeRecord, NodeBrowserError> {
        if principal != challenge.principal_did {
            return Err(NodeBrowserError::Forbidden("Challenge owner mismatch".into()));
        }
        challenge
            .verify_node_signature(signature, now)
            .map_err(NodeBrowserError::Invalid)?;

        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;

        let payload: Option<String> = tx
            .query_row(
                "SELECT payload FROM node_claim_challenges WHERE nonce=?1 AND principal=?2 AND expires>?3",
                params![challenge.nonce, principal, now],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;

        if payload.as_deref()
            != Some(
                serde_json::to_string(challenge)
                    .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?
                    .as_str(),
            )
        {
            return Err(NodeBrowserError::Invalid(
                "Unknown, expired or consumed node claim challenge".into(),
            ));
        }

        let existing_owner: Option<String> = tx
            .query_row(
                "SELECT principal FROM node_claims WHERE node_id=?1",
                [&challenge.node_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;

        if let Some(owner) = existing_owner {
            if owner != principal {
                return Err(NodeBrowserError::Forbidden(
                    "Node is already bound to a different Atlantis account".into(),
                ));
            }
        }

        tx.execute(
            "INSERT INTO node_claims (node_id, principal, pubkey, claimed_at) VALUES (?1, ?2, ?3, ?4) \
             ON CONFLICT(node_id) DO UPDATE SET principal=excluded.principal, pubkey=excluded.pubkey, claimed_at=excluded.claimed_at",
            params![
                challenge.node_id,
                principal,
                challenge.node_pubkey_hex,
                now
            ],
        )
        .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;

        tx.execute(
            "DELETE FROM node_claim_challenges WHERE nonce=?1",
            [&challenge.nonce],
        )
        .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;

        tx.commit()
            .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;

        // Automatically upsert into account_nodes
        let input = RegisterAccountNodeInput {
            node_id: challenge.node_id.clone(),
            label: label.unwrap_or(&challenge.node_id).to_string(),
            office_id: office_id.unwrap_or("kuroshio_hq").to_string(),
            role: role.unwrap_or("Sovereign Node").to_string(),
            stream_signaling_url: None,
            status: "CLAIMED".to_string(),
            cpu_usage_pct: 0.0,
            ram_usage_pct: 0.0,
            ecef_anchor: None,
            screens: Vec::new(),
        };
        self.upsert_account_node(principal, &input, now)
    }
    pub fn revoke(&mut self, token: &str) -> Result<(), String> {
        let hash = Self::hash(token)?;
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|e| e.to_string())?;
        // Logout withdraws this account's public opt-in and tears down any owner Node browser session.
        let principal: Option<String> = tx.query_row(
            "SELECT principal FROM auth_sessions WHERE token_hash=?1", [&hash],
            |r| r.get(0)).optional().map_err(|e| e.to_string())?;
        if let Some(ref did) = principal {
            tx.execute("DELETE FROM club_presence WHERE principal=?1", [did]).map_err(|e| e.to_string())?;
            tx.execute("DELETE FROM node_browser_sessions WHERE principal=?1", [did]).map_err(|e| e.to_string())?;
        }
        tx.execute("DELETE FROM auth_sessions WHERE token_hash=?1", [&hash]).map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(())
    }
    pub fn revoke_all(&mut self, principal: &str) -> Result<(), String> {
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|e| e.to_string())?;
        tx.execute("DELETE FROM club_presence WHERE principal=?1", [principal]).map_err(|e| e.to_string())?;
        tx.execute("DELETE FROM node_browser_sessions WHERE principal=?1", [principal]).map_err(|e| e.to_string())?;
        tx.execute("DELETE FROM wallet_challenges WHERE principal=?1", [principal]).map_err(|e| e.to_string())?;
        tx.execute("DELETE FROM node_claim_challenges WHERE principal=?1", [principal]).map_err(|e| e.to_string())?;
        tx.execute("DELETE FROM auth_sessions WHERE principal=?1", [principal]).map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn upsert_account_node(
        &mut self,
        principal: &str,
        input: &RegisterAccountNodeInput,
        now: u64,
    ) -> Result<AccountNodeRecord, NodeBrowserError> {
        let clean_node = input.node_id.trim();
        let clean_office = input.office_id.trim();
        if !valid_node_identifier(clean_node) || !valid_node_identifier(clean_office) {
            return Err(NodeBrowserError::Invalid("node_id and office_id must be safe ASCII identifiers".into()));
        }
        let clean_label = valid_display_text(&input.label, 80)
            .ok_or_else(|| NodeBrowserError::Invalid("label must contain 1-80 printable characters".into()))?;
        let clean_role = valid_display_text(&input.role, 80)
            .ok_or_else(|| NodeBrowserError::Invalid("role must contain 1-80 printable characters".into()))?;
        let clean_status = valid_display_text(&input.status, 32)
            .ok_or_else(|| NodeBrowserError::Invalid("status must contain 1-32 printable characters".into()))?;
        let clean_sig = match input.stream_signaling_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(url) => {
                if !valid_https_or_wss_url(url) {
                    return Err(NodeBrowserError::Invalid(
                        "stream_signaling_url must be a public https:// or wss:// URL without LAN/loopback hosts".into(),
                    ));
                }
                Some(url.to_string())
            }
            None => None,
        };
        if !input.cpu_usage_pct.is_finite() || !input.ram_usage_pct.is_finite() {
            return Err(NodeBrowserError::Invalid("CPU and RAM usage percentages must be finite".into()));
        }
        let cpu_pct = input.cpu_usage_pct.clamp(0.0, 100.0);
        let ram_pct = input.ram_usage_pct.clamp(0.0, 100.0);
        let ecef = match input.ecef_anchor {
            Some(coords) => {
                if !coords.iter().all(|v| v.is_finite()) {
                    return Err(NodeBrowserError::Invalid("ecef_anchor coordinates must be finite".into()));
                }
                Some(coords)
            }
            None => None,
        };

        let raw_screens = if input.screens.is_empty() {
            vec![NodeScreenDescriptor {
                screen_id: "display-0".into(),
                display_label: format!("{clean_label} Display 0"),
                width_px: 1920,
                height_px: 1080,
                refresh_hz: 60,
                is_primary: true,
                stream_available: clean_sig.is_some(),
            }]
        } else {
            if input.screens.len() > MAX_SCREENS_PER_NODE {
                return Err(NodeBrowserError::Invalid(format!(
                    "At most {MAX_SCREENS_PER_NODE} screens per node are supported"
                )));
            }
            input.screens.clone()
        };

        let mut validated_screens = Vec::with_capacity(raw_screens.len());
        let mut seen_screens = std::collections::HashSet::new();
        for s in raw_screens {
            let sid = s.screen_id.trim();
            if !valid_node_identifier(sid) {
                return Err(NodeBrowserError::Invalid("screen_id must be a safe ASCII identifier".into()));
            }
            if !seen_screens.insert(sid.to_string()) {
                return Err(NodeBrowserError::Invalid("Duplicate screen_id on node".into()));
            }
            let dlabel = valid_display_text(&s.display_label, 64)
                .ok_or_else(|| NodeBrowserError::Invalid("display_label must contain 1-64 printable characters".into()))?;
            if !(64..=16384).contains(&s.width_px) || !(64..=16384).contains(&s.height_px) {
                return Err(NodeBrowserError::Invalid("Screen resolution out of valid bounds (64..=16384)".into()));
            }
            let hz = s.refresh_hz.clamp(1, 240);
            validated_screens.push(NodeScreenDescriptor {
                screen_id: sid.to_string(),
                display_label: dlabel,
                width_px: s.width_px,
                height_px: s.height_px,
                refresh_hz: hz,
                is_primary: s.is_primary,
                stream_available: s.stream_available && clean_sig.is_some(),
            });
        }

        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM account_nodes WHERE principal=?1 AND node_id=?2)",
            params![principal, clean_node],
            |r| r.get(0),
        ).map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
        if !exists {
            let node_count: i64 = tx.query_row(
                "SELECT COUNT(*) FROM account_nodes WHERE principal=?1",
                [principal],
                |r| r.get(0),
            ).map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
            if node_count >= MAX_NODES_PER_ACCOUNT as i64 {
                return Err(NodeBrowserError::Invalid(format!(
                    "At most {MAX_NODES_PER_ACCOUNT} nodes can be bound to one account"
                )));
            }
        }

        let (ex, ey, ez) = match ecef {
            Some([x, y, z]) => (Some(x), Some(y), Some(z)),
            None => (None, None, None),
        };
        tx.execute(
            "INSERT INTO account_nodes(principal, node_id, label, office_id, role, stream_signaling_url, status, cpu_usage_pct, ram_usage_pct, ecef_x, ecef_y, ecef_z, updated_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)
             ON CONFLICT(principal, node_id) DO UPDATE SET
               label=excluded.label, office_id=excluded.office_id, role=excluded.role,
               stream_signaling_url=excluded.stream_signaling_url, status=excluded.status,
               cpu_usage_pct=excluded.cpu_usage_pct, ram_usage_pct=excluded.ram_usage_pct,
               ecef_x=excluded.ecef_x, ecef_y=excluded.ecef_y, ecef_z=excluded.ecef_z,
               updated_at=excluded.updated_at",
            params![
                principal, clean_node, clean_label, clean_office, clean_role,
                clean_sig, clean_status, cpu_pct as f64, ram_pct as f64,
                ex, ey, ez, now
            ],
        ).map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;

        tx.execute(
            "DELETE FROM node_screens WHERE principal=?1 AND node_id=?2",
            params![principal, clean_node],
        ).map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
        for s in &validated_screens {
            tx.execute(
                "INSERT INTO node_screens(principal, node_id, screen_id, display_label, width_px, height_px, refresh_hz, is_primary, stream_available)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                params![
                    principal, clean_node, s.screen_id, s.display_label,
                    s.width_px as i64, s.height_px as i64, s.refresh_hz as i64,
                    i64::from(s.is_primary), i64::from(s.stream_available)
                ],
            ).map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
        }
        tx.commit().map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;

        Ok(AccountNodeRecord {
            node_id: clean_node.into(),
            principal_did: principal.into(),
            label: clean_label,
            office_id: clean_office.into(),
            role: clean_role,
            stream_signaling_url: clean_sig,
            status: clean_status,
            cpu_usage_pct: cpu_pct,
            ram_usage_pct: ram_pct,
            ecef_anchor: ecef,
            updated_at_s: now,
            screens: validated_screens,
        })
    }

    pub fn list_account_nodes(&self, principal: &str) -> Result<Vec<AccountNodeRecord>, String> {
        let mut node_stmt = self.db.prepare(
            "SELECT node_id, label, office_id, role, stream_signaling_url, status, cpu_usage_pct, ram_usage_pct, ecef_x, ecef_y, ecef_z, updated_at
             FROM account_nodes WHERE principal=?1 ORDER BY node_id LIMIT 16"
        ).map_err(|e| e.to_string())?;
        let mut screen_stmt = self.db.prepare(
            "SELECT screen_id, display_label, width_px, height_px, refresh_hz, is_primary, stream_available
             FROM node_screens WHERE principal=?1 AND node_id=?2 ORDER BY is_primary DESC, screen_id LIMIT 8"
        ).map_err(|e| e.to_string())?;

        let rows = node_stmt.query_map([principal], |row| {
            let ex: Option<f64> = row.get(8)?;
            let ey: Option<f64> = row.get(9)?;
            let ez: Option<f64> = row.get(10)?;
            let ecef_anchor = match (ex, ey, ez) {
                (Some(x), Some(y), Some(z)) => Some([x, y, z]),
                _ => None,
            };
            Ok(AccountNodeRecord {
                node_id: row.get(0)?,
                principal_did: principal.into(),
                label: row.get(1)?,
                office_id: row.get(2)?,
                role: row.get(3)?,
                stream_signaling_url: row.get(4)?,
                status: row.get(5)?,
                cpu_usage_pct: row.get::<_, f64>(6)? as f32,
                ram_usage_pct: row.get::<_, f64>(7)? as f32,
                ecef_anchor,
                updated_at_s: row.get(11)?,
                screens: Vec::new(),
            })
        }).map_err(|e| e.to_string())?;

        let mut nodes = rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
        for node in &mut nodes {
            let srows = screen_stmt.query_map(params![principal, &node.node_id], |row| {
                Ok(NodeScreenDescriptor {
                    screen_id: row.get(0)?,
                    display_label: row.get(1)?,
                    width_px: row.get::<_, i64>(2)? as u32,
                    height_px: row.get::<_, i64>(3)? as u32,
                    refresh_hz: row.get::<_, i64>(4)? as u32,
                    is_primary: row.get::<_, i64>(5)? != 0,
                    stream_available: row.get::<_, i64>(6)? != 0,
                })
            }).map_err(|e| e.to_string())?;
            node.screens = srows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
        }
        Ok(nodes)
    }

    pub fn delete_account_node(&mut self, principal: &str, node_id: &str) -> Result<(), NodeBrowserError> {
        let clean_node = node_id.trim();
        if !valid_node_identifier(clean_node) {
            return Err(NodeBrowserError::Invalid("node_id must be a safe ASCII identifier".into()));
        }
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM account_nodes WHERE principal=?1 AND node_id=?2)",
            params![principal, clean_node],
            |r| r.get(0),
        ).map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
        if !exists {
            let owned_by_other: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM account_nodes WHERE node_id=?1)",
                [clean_node],
                |r| r.get(0),
            ).map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
            if owned_by_other {
                return Err(NodeBrowserError::Forbidden("Caller does not own this node".into()));
            }
            return Err(NodeBrowserError::NotFound("Unknown node".into()));
        }
        tx.execute("DELETE FROM node_screens WHERE principal=?1 AND node_id=?2", params![principal, clean_node])
            .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
        tx.execute("DELETE FROM node_browser_sessions WHERE principal=?1 AND node_id=?2", params![principal, clean_node])
            .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
        tx.execute("DELETE FROM account_nodes WHERE principal=?1 AND node_id=?2", params![principal, clean_node])
            .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
        tx.commit().map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
        Ok(())
    }

    pub fn create_node_browser_session(
        &mut self,
        principal: &str,
        owner_did: Option<&str>,
        signaling_base: Option<&str>,
        office_id: &str,
        node_id: &str,
        now: u64,
    ) -> Result<NodeBrowserSession, NodeBrowserError> {
        self.create_node_screen_session(
            principal,
            owner_did,
            signaling_base,
            office_id,
            node_id,
            "display-0",
            now,
        )
    }

    pub fn create_node_screen_session(
        &mut self,
        principal: &str,
        owner_did: Option<&str>,
        signaling_base: Option<&str>,
        office_id: &str,
        node_id: &str,
        screen_id: &str,
        now: u64,
    ) -> Result<NodeBrowserSession, NodeBrowserError> {
        let clean_office = office_id.trim();
        let clean_node = node_id.trim();
        let clean_screen = screen_id.trim();
        if !valid_node_identifier(clean_office) || !valid_node_identifier(clean_node) || !valid_node_identifier(clean_screen) {
            return Err(NodeBrowserError::Invalid("office_id, node_id, and screen_id must be safe ASCII identifiers".into()));
        }

        let tx = self.db.transaction().map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
        let registered_sig: Option<Option<String>> = tx.query_row(
            "SELECT stream_signaling_url FROM account_nodes WHERE principal=?1 AND node_id=?2",
            params![principal, clean_node],
            |r| r.get(0),
        ).optional().map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;

        let is_registered_owner = registered_sig.is_some();
        if !is_registered_owner && owner_did != Some(principal) {
            return Err(NodeBrowserError::Forbidden("Caller is not authorized as the Node owner".into()));
        }

        if is_registered_owner {
            let screen_count: i64 = tx.query_row(
                "SELECT COUNT(*) FROM node_screens WHERE principal=?1 AND node_id=?2",
                params![principal, clean_node],
                |r| r.get(0),
            ).map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
            if screen_count > 0 {
                let has_screen: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM node_screens WHERE principal=?1 AND node_id=?2 AND screen_id=?3)",
                    params![principal, clean_node, clean_screen],
                    |r| r.get(0),
                ).map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
                if !has_screen {
                    return Err(NodeBrowserError::NotFound("Unknown screen on bound node".into()));
                }
            }
        }

        let node_sig_owned = registered_sig.flatten();
        let effective_sig = node_sig_owned.as_deref().or(signaling_base);
        let base = effective_sig
            .map(str::trim)
            .filter(|s| !s.is_empty() && valid_https_or_wss_url(s))
            .ok_or_else(|| NodeBrowserError::Unavailable("Browser worker and private stream are not deployed".into()))?;

        let mut secret = [0u8; 16];
        SystemRandom::new().fill(&mut secret)
            .map_err(|_| NodeBrowserError::Unavailable("Session randomness unavailable".into()))?;
        let session_id = atlantis_protocol::bytes_to_hex(&secret);
        let signaling_endpoint = format!("{}/{}", base.trim_end_matches('/'), session_id);
        let expires = now.saturating_add(300);

        tx.execute("DELETE FROM node_browser_sessions WHERE expires <= ?1", [now])
            .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
        tx.execute(
            "INSERT INTO node_browser_sessions(session_id, principal, office_id, node_id, screen_id, signaling_url, expires) VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![session_id, principal, clean_office, clean_node, clean_screen, signaling_endpoint, expires],
        ).map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
        tx.commit().map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;

        Ok(NodeBrowserSession {
            session_id,
            principal_did: principal.into(),
            office_id: clean_office.into(),
            node_id: clean_node.into(),
            screen_id: clean_screen.into(),
            signaling_endpoint,
            expires_at_s: expires,
        })
    }

    pub fn list_node_browser_sessions(&self, principal: &str, now: u64) -> Result<Vec<NodeBrowserSession>, String> {
        let mut stmt = self.db.prepare(
            "SELECT session_id, office_id, node_id, screen_id, signaling_url, expires
             FROM node_browser_sessions WHERE principal=?1 AND expires>?2 ORDER BY expires DESC LIMIT 64"
        ).map_err(|e| e.to_string())?;
        let rows = stmt.query_map(params![principal, now], |row| {
            Ok(NodeBrowserSession {
                session_id: row.get(0)?,
                principal_did: principal.into(),
                office_id: row.get(1)?,
                node_id: row.get(2)?,
                screen_id: row.get(3)?,
                signaling_endpoint: row.get(4)?,
                expires_at_s: row.get(5)?,
            })
        }).map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
    }

    pub fn delete_node_browser_session(&mut self, principal: &str, session_id: &str) -> Result<(), NodeBrowserError> {
        let clean_id = session_id.trim();
        if !valid_node_identifier(clean_id) {
            return Err(NodeBrowserError::Invalid("Invalid browser session identifier".into()));
        }
        let tx = self.db.transaction().map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
        let owner: Option<String> = tx.query_row(
            "SELECT principal FROM node_browser_sessions WHERE session_id=?1", [clean_id],
            |r| r.get(0)).optional().map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
        match owner {
            None => return Err(NodeBrowserError::NotFound("Unknown node browser session".into())),
            Some(owner_did) if owner_did != principal => {
                return Err(NodeBrowserError::Forbidden("Caller does not own this browser session".into()));
            }
            Some(_) => {}
        }
        tx.execute("DELETE FROM node_browser_sessions WHERE session_id=?1", [clean_id])
            .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
        tx.commit().map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
        Ok(())
    }

    pub fn count_node_browser_sessions(&self, principal: &str, now: u64) -> Result<i64, String> {
        self.db.query_row(
            "SELECT COUNT(*) FROM node_browser_sessions WHERE principal=?1 AND expires>?2",
            params![principal, now],
            |r| r.get(0),
        ).map_err(|e| e.to_string())
    }

    pub fn record_combat_intent(
        &mut self,
        principal: &str,
        element: &str,
        skill: &str,
        target: &str,
        pos_x: f64,
        pos_z: f64,
        now: u64,
    ) -> Result<CombatProgression, String> {
        let elem = element.trim().to_ascii_lowercase();
        if !matches!(elem.as_str(), "water" | "fire" | "earth" | "air") {
            return Err("Unknown elemental discipline".into());
        }
        let sk = skill.trim().to_ascii_lowercase();
        if !matches!(sk.as_str(), "stance" | "strike" | "guard" | "counter" | "burst" | "seal") {
            return Err("Unknown combat skill".into());
        }
        if !pos_x.is_finite() || !pos_z.is_finite() || pos_x.abs() > 10_000.0 || pos_z.abs() > 10_000.0 {
            return Err("Coordinates out of bounds".into());
        }
        let tgt = target.trim();
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|e| e.to_string())?;
        let existing: Option<(i64, i64, i64, Option<String>)> = tx.query_row(
            "SELECT water_seal, fire_seal, guardian_cleared, sigil FROM combat_progression WHERE principal=?1",
            [principal],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        ).optional().map_err(|e| e.to_string())?;

        let (mut w, mut f, g, sig) = existing.unwrap_or((0, 0, 0, None));
        if tgt == "water_seal" && elem == "water" {
            w = 1;
        }
        if tgt == "fire_seal" && elem == "fire" {
            f = 1;
        }
        tx.execute(
            "INSERT INTO combat_progression(principal, water_seal, fire_seal, guardian_cleared, sigil, updated_at)
             VALUES (?1,?2,?3,?4,?5,?6)
             ON CONFLICT(principal) DO UPDATE SET water_seal=excluded.water_seal, fire_seal=excluded.fire_seal, updated_at=excluded.updated_at",
            params![principal, w, f, g, sig, now],
        ).map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;

        Ok(CombatProgression {
            principal_did: principal.into(),
            water_seal: w != 0,
            fire_seal: f != 0,
            guardian_cleared: g != 0,
            sigil: sig,
            updated_at_s: now,
        })
    }

    pub fn record_dungeon_clear(
        &mut self,
        principal: &str,
        floor: u32,
        sigil: &str,
        now: u64,
    ) -> Result<CombatProgression, String> {
        if floor != 1 {
            return Err("Unsupported dungeon floor".into());
        }
        let clean_sigil = sigil.trim();
        if clean_sigil.is_empty() || clean_sigil.len() > 96 || !clean_sigil.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
            return Err("Invalid sigil identifier".into());
        }
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|e| e.to_string())?;
        let existing: Option<(i64, i64)> = tx.query_row(
            "SELECT water_seal, fire_seal FROM combat_progression WHERE principal=?1",
            [principal],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).optional().map_err(|e| e.to_string())?;
        let (w, f) = existing.unwrap_or((0, 0));
        if w == 0 || f == 0 {
            return Err("Both Water and Fire seals must be unlocked before clearing the guardian".into());
        }
        tx.execute(
            "UPDATE combat_progression SET guardian_cleared=1, sigil=?2, updated_at=?3 WHERE principal=?1",
            params![principal, clean_sigil, now],
        ).map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;

        Ok(CombatProgression {
            principal_did: principal.into(),
            water_seal: true,
            fire_seal: true,
            guardian_cleared: true,
            sigil: Some(clean_sigil.into()),
            updated_at_s: now,
        })
    }

    pub fn list_saved_destinations(&self, principal: &str) -> Result<Vec<SavedDestinationRecord>, String> {
        let mut stmt = self.db.prepare(
            "SELECT destination_id, label, category, latitude_deg, longitude_deg, altitude_m,
                    ecef_x, ecef_y, ecef_z, verification, notes, created_at, updated_at
             FROM account_saved_destinations WHERE principal=?1 ORDER BY updated_at DESC, destination_id ASC",
        ).map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([principal], |row| {
                let ver_raw: String = row.get(9)?;
                Ok(SavedDestinationRecord {
                    destination_id: row.get(0)?,
                    label: row.get(1)?,
                    category: row.get(2)?,
                    latitude_deg: row.get(3)?,
                    longitude_deg: row.get(4)?,
                    altitude_m: row.get(5)?,
                    ecef_anchor: [row.get(6)?, row.get(7)?, row.get(8)?],
                    verification: SiteVerification::from_db(&ver_raw).unwrap_or(SiteVerification::Unverified),
                    notes: row.get(10)?,
                    created_at_s: row.get::<_, i64>(11)?.max(0) as u64,
                    updated_at_s: row.get::<_, i64>(12)?.max(0) as u64,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
    }

    fn validate_and_insert_destination(
        tx: &rusqlite::Transaction<'_>,
        principal: &str,
        input: &UpsertSavedDestinationInput,
        now: u64,
    ) -> Result<SavedDestinationRecord, NodeBrowserError> {
        let dest_id = input.destination_id.trim();
        if !valid_node_identifier(dest_id) {
            return Err(NodeBrowserError::Invalid(
                "destination_id must be a safe ASCII identifier (1-64 chars)".into(),
            ));
        }
        let label = valid_display_text(&input.label, 80)
            .ok_or_else(|| NodeBrowserError::Invalid("label must be 1-80 printable characters".into()))?;
        let category = valid_display_text(&input.category, 40)
            .ok_or_else(|| NodeBrowserError::Invalid("category must be 1-40 printable characters".into()))?;
        let notes_trimmed = input.notes.trim();
        if notes_trimmed.chars().count() > 240 || notes_trimmed.chars().any(char::is_control) {
            return Err(NodeBrowserError::Invalid("notes must be <= 240 printable characters".into()));
        }
        let ecef = wgs84_to_ecef(input.latitude_deg, input.longitude_deg, input.altitude_m)
            .map_err(NodeBrowserError::Invalid)?;

        let existing_created: Option<i64> = tx
            .query_row(
                "SELECT created_at FROM account_saved_destinations WHERE principal=?1 AND destination_id=?2",
                params![principal, dest_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;

        if existing_created.is_none() {
            let total: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM account_saved_destinations WHERE principal=?1",
                    [principal],
                    |r| r.get(0),
                )
                .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
            if total as usize >= MAX_SAVED_DESTINATIONS_PER_ACCOUNT {
                return Err(NodeBrowserError::Invalid(format!(
                    "Account saved destination limit ({MAX_SAVED_DESTINATIONS_PER_ACCOUNT}) reached"
                )));
            }
        }
        let created_at = existing_created.unwrap_or(now as i64).max(0) as u64;
        tx.execute(
            "INSERT INTO account_saved_destinations
             (principal, destination_id, label, category, latitude_deg, longitude_deg, altitude_m,
              ecef_x, ecef_y, ecef_z, verification, notes, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
             ON CONFLICT(principal, destination_id) DO UPDATE SET
               label=excluded.label,
               category=excluded.category,
               latitude_deg=excluded.latitude_deg,
               longitude_deg=excluded.longitude_deg,
               altitude_m=excluded.altitude_m,
               ecef_x=excluded.ecef_x,
               ecef_y=excluded.ecef_y,
               ecef_z=excluded.ecef_z,
               verification=excluded.verification,
               notes=excluded.notes,
               updated_at=excluded.updated_at",
            params![
                principal,
                dest_id,
                label,
                category,
                input.latitude_deg,
                input.longitude_deg,
                input.altitude_m,
                ecef[0],
                ecef[1],
                ecef[2],
                input.verification.as_str(),
                notes_trimmed,
                created_at as i64,
                now as i64,
            ],
        )
        .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;

        Ok(SavedDestinationRecord {
            destination_id: dest_id.to_string(),
            label,
            category,
            latitude_deg: input.latitude_deg,
            longitude_deg: input.longitude_deg,
            altitude_m: input.altitude_m,
            ecef_anchor: ecef,
            verification: input.verification,
            notes: notes_trimmed.to_string(),
            created_at_s: created_at,
            updated_at_s: now,
        })
    }

    pub fn upsert_saved_destination(
        &mut self,
        principal: &str,
        input: &UpsertSavedDestinationInput,
        now: u64,
    ) -> Result<SavedDestinationRecord, NodeBrowserError> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
        let record = Self::validate_and_insert_destination(&tx, principal, input, now)?;
        tx.commit().map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
        Ok(record)
    }

    pub fn import_saved_destinations(
        &mut self,
        principal: &str,
        items: &[UpsertSavedDestinationInput],
        now: u64,
    ) -> Result<Vec<SavedDestinationRecord>, NodeBrowserError> {
        if items.len() > MAX_SAVED_DESTINATIONS_PER_ACCOUNT {
            return Err(NodeBrowserError::Invalid(format!(
                "Cannot import more than {MAX_SAVED_DESTINATIONS_PER_ACCOUNT} destinations at once"
            )));
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            out.push(Self::validate_and_insert_destination(&tx, principal, item, now)?);
        }
        tx.commit().map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
        Ok(out)
    }

    pub fn delete_saved_destination(
        &mut self,
        principal: &str,
        destination_id: &str,
    ) -> Result<bool, NodeBrowserError> {
        let clean = destination_id.trim();
        if !valid_node_identifier(clean) {
            return Err(NodeBrowserError::Invalid("Invalid destination_id".into()));
        }
        let changed = self
            .db
            .execute(
                "DELETE FROM account_saved_destinations WHERE principal=?1 AND destination_id=?2",
                params![principal, clean],
            )
            .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
        if changed == 0 {
            return Err(NodeBrowserError::NotFound("Saved destination not found".into()));
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn future_presence_is_hidden_and_cannot_authorize_messages() {
        let mut store = SessionStore::open(":memory:").unwrap();
        store.set_club_presence("did:atlantis:alice", "Atlantis:surface", 1000).unwrap();
        assert!(store.club_presence("Atlantis:surface", 900).unwrap().is_empty());
        assert!(store.post_club_message("did:atlantis:alice", "Atlantis:surface", "future", 900).is_err());
        store.set_club_presence("did:atlantis:bob", "Atlantis:surface", 900).unwrap();
        assert_eq!(store.club_presence("Atlantis:surface", 900).unwrap().len(), 1);
        assert!(store.post_club_message("did:atlantis:bob", "Atlantis:dungeon:1", "wrong scene", 900).is_err());
    }

    #[test]
    fn logout_withdraws_only_callers_presence_and_revoke_all_cancels_challenges() {
        let mut store = SessionStore::open(":memory:").unwrap();
        let (alice, _) = store.issue("did:atlantis:alice", 100, 5000).unwrap();
        let (bob, _) = store.issue("did:atlantis:bob", 100, 5000).unwrap();
        store.set_club_presence("did:atlantis:alice", "Atlantis:surface", 100).unwrap();
        store.set_club_presence("did:atlantis:bob", "Atlantis:surface", 100).unwrap();
        store.revoke(&alice).unwrap();
        let peers = store.club_presence("Atlantis:surface", 101).unwrap();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].principal_did, "did:atlantis:bob");
        assert!(store.authenticate(&bob, 101).is_ok());
        let wallet = "11".repeat(32);
        store.issue_wallet_challenge("did:atlantis:bob", &wallet, 101, 300).unwrap();
        store.revoke_all("did:atlantis:bob").unwrap();
        assert!(store.club_presence("Atlantis:surface", 102).unwrap().is_empty());
        let count: i64 = store.db.query_row("SELECT COUNT(*) FROM wallet_challenges", [], |r| r.get(0)).unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn concurrent_connections_cannot_bypass_message_throttle() {
        let path = std::env::temp_dir().join(format!("club-race-{}.sqlite", uuid::Uuid::new_v4()));
        let mut store = SessionStore::open(&path).unwrap();
        store.set_club_presence("did:atlantis:alice", "Atlantis:surface", 100).unwrap();
        let other = SessionStore::open(&path).unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let joins: Vec<_> = [store, other].into_iter().map(|mut store| {
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                store.post_club_message("did:atlantis:alice", "Atlantis:surface", "race", 100).is_ok()
            })
        }).collect();
        let accepted = joins.into_iter().map(|join| usize::from(join.join().unwrap())).sum::<usize>();
        assert_eq!(accepted, 1);
        let store = SessionStore::open(&path).unwrap();
        assert_eq!(store.club_messages("Atlantis:surface", 0).unwrap().len(), 1);
        drop(store);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn history_is_bounded_without_resetting_throttle_and_failures_are_atomic() {
        let mut store = SessionStore::open(":memory:").unwrap();
        store.set_club_presence("did:atlantis:alice", "Atlantis:surface", 100).unwrap();
        // Model a busy room without expensive repeated setup. Pruning must not
        // allow a sender to post again when other accounts evict their history.
        store.post_club_message("did:atlantis:alice", "Atlantis:surface", "original", 100).unwrap();
        for _ in 0..CLUB_HISTORY_PER_SCENE {
            store.db.execute("INSERT INTO club_messages(principal,scene,text,sent_at)
                VALUES ('did:atlantis:other','Atlantis:surface','fixture',100)", []).unwrap();
        }
        store.set_club_presence("did:atlantis:bob", "Atlantis:surface", 100).unwrap();
        store.post_club_message("did:atlantis:bob", "Atlantis:surface", "prune", 100).unwrap();
        let count: i64 = store.db.query_row("SELECT COUNT(*) FROM club_messages", [], |r| r.get(0)).unwrap();
        assert_eq!(count, CLUB_HISTORY_PER_SCENE as i64);
        assert!(store.post_club_message("did:atlantis:alice", "Atlantis:surface", "too soon", 101).is_err());
        store.db.execute_batch("CREATE TRIGGER fail_rate BEFORE INSERT ON club_message_rates
            BEGIN SELECT RAISE(ABORT, 'synthetic rate write failure'); END;").unwrap();
        assert!(store.post_club_message("did:atlantis:alice", "Atlantis:surface", "must roll back", 102).is_err());
        let count: i64 = store.db.query_row("SELECT COUNT(*) FROM club_messages WHERE text='must roll back'", [], |r| r.get(0)).unwrap();
        assert_eq!(count, 0);
        store.db.execute_batch("DROP TRIGGER fail_rate").unwrap();
        assert!(store.post_club_message("did:atlantis:alice", "Atlantis:surface", "retry", 102).is_ok());
    }
    #[test]
    fn club_room_requires_real_scene_and_expires_presence_without_inventing_peers() {
        let path = std::env::temp_dir().join(format!("club-{}.sqlite", uuid::Uuid::new_v4()));
        let mut store = SessionStore::open(&path).unwrap();
        let alice = "did:atlantis:alice";
        let bob = "did:atlantis:bob";
        assert!(store.set_club_presence(alice, "private:home", 100).is_err());
        assert!(store.club_presence("Atlantis:surface", 100).unwrap().is_empty());
        store.set_club_presence(alice, "Atlantis:surface", 100).unwrap();
        store.set_club_presence(bob, "Atlantis:surface", 101).unwrap();
        assert_eq!(store.club_presence("Atlantis:surface", 102).unwrap().len(), 2);
        assert_eq!(store.club_presence("Atlantis:surface", 147).unwrap().len(), 0);
        assert!(store.post_club_message(alice, "Atlantis:surface", "too late", 200).is_err());
        store.set_club_presence(alice, "Atlantis:surface", 200).unwrap();
        store.set_club_presence(bob, "Atlantis:surface", 200).unwrap();
        assert!(store.post_club_message(alice, "Atlantis:surface", "hello", 200).is_ok());
        assert!(store.post_club_message(alice, "Atlantis:surface", "spam", 201).is_err());
        assert!(store.post_club_message(bob, "Atlantis:surface", "hi", 202).is_ok());
        assert!(store.post_club_message(bob, "Atlantis:surface", "\u{0}", 204).is_err());
        let messages = store.club_messages("Atlantis:surface", 0).unwrap();
        assert_eq!(messages.iter().map(|message| message.text.as_str()).collect::<Vec<_>>(), vec!["hello", "hi"]);
        assert!(store.club_messages("Atlantis:dungeon:1", 0).unwrap().is_empty());
        drop(store);
        let store = SessionStore::open(&path).unwrap();
        assert_eq!(store.club_messages("Atlantis:surface", messages[0].id).unwrap().len(), 1);
        drop(store);
        std::fs::remove_file(path).unwrap();
    }
    #[test]
    fn wallet_challenge_and_link_survive_restart_without_replay_or_theft() {
        use ed25519_dalek::Signer;
        let path = std::env::temp_dir().join(format!("wallets-{}.sqlite", uuid::Uuid::new_v4()));
        let mut store = SessionStore::open(&path).unwrap();
        store.issue("did:atlantis:alice", 100, 5000).unwrap();
        store.issue("did:atlantis:bob", 100, 5000).unwrap();
        let key = atlantis_protocol::PearlEnclaveIdentity::from_label("persistent-wallet");
        let wallet = key.did().strip_prefix("did:atlantis:").unwrap().to_string();
        let challenge = store.issue_wallet_challenge("did:atlantis:alice", &wallet, 100, 300).unwrap();
        let signature = atlantis_protocol::bytes_to_hex(&key.signing_key().sign(challenge.signing_message().as_bytes()).to_bytes());
        drop(store);
        let mut store = SessionStore::open(&path).unwrap();
        assert!(store.link_wallet("did:atlantis:bob", &challenge, &signature, 101).is_err());
        assert!(store.link_wallet("did:atlantis:alice", &challenge, &signature, 101).is_ok());
        drop(store);
        let mut store = SessionStore::open(&path).unwrap();
        assert_eq!(store.wallet("did:atlantis:alice").unwrap(), Some(wallet.clone()));
        assert!(store.link_wallet("did:atlantis:alice", &challenge, &signature, 102).is_err());
        let theft = store.issue_wallet_challenge("did:atlantis:bob", &wallet, 102, 300).unwrap();
        let sig = atlantis_protocol::bytes_to_hex(&key.signing_key().sign(theft.signing_message().as_bytes()).to_bytes());
        assert!(store.link_wallet("did:atlantis:bob", &theft, &sig, 103).is_err());
        assert!(store.wallet("did:atlantis:bob").unwrap().is_none());
        let expired = store.issue_wallet_challenge("did:atlantis:bob", &wallet, 103, 30).unwrap();
        let sig = atlantis_protocol::bytes_to_hex(&key.signing_key().sign(expired.signing_message().as_bytes()).to_bytes());
        assert!(store.link_wallet("did:atlantis:bob", &expired, &sig, 133).is_err());
        drop(store);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn two_accounts_restart_expiry_and_revocation() {
        let path = std::env::temp_dir().join(format!("sessions-{}.sqlite", uuid::Uuid::new_v4()));
        let mut store = SessionStore::open(&path).unwrap();
        let (alice, _) = store.issue("did:atlantis:alice", 100, 5000).unwrap();
        let (alice2, _) = store.issue("did:atlantis:alice", 100, 5000).unwrap();
        let (bob, _) = store.issue("did:atlantis:bob", 100, 5000).unwrap();
        assert_ne!(alice, alice2);
        assert_eq!(store.authenticate(&alice, 101).unwrap(), "did:atlantis:alice");
        assert_eq!(store.authenticate(&bob, 101).unwrap(), "did:atlantis:bob");
        let raw: String = store.db.query_row("SELECT token_hash FROM auth_sessions WHERE principal='did:atlantis:bob'", [], |r| r.get(0)).unwrap();
        assert_ne!(raw, bob);
        drop(store);
        let mut store = SessionStore::open(&path).unwrap();
        assert!(store.authenticate(&alice, 102).is_ok());
        store.revoke(&alice).unwrap();
        assert!(store.authenticate(&alice, 103).is_err());
        assert!(store.authenticate(&alice2, 103).is_ok());
        store.revoke_all("did:atlantis:alice").unwrap();
        assert!(store.authenticate(&alice2, 104).is_err());
        assert!(store.authenticate(&bob, 104).is_ok());
        assert!(store.authenticate(&bob, 1004).is_err());
        let (short, _) = store.issue("did:atlantis:bob", 1100, 1102).unwrap();
        assert!(store.authenticate(&short, 1102).is_err());
        drop(store);
        let mut store = SessionStore::open(&path).unwrap();
        assert!(store.authenticate(&alice, 105).is_err());
        drop(store);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn node_browser_session_enforces_owner_teardown_and_combat_seals() {
        let mut store = SessionStore::open(":memory:").unwrap();
        let (alice_tok, _) = store.issue("did:atlantis:alice", 100, 5000).unwrap();
        let owner = Some("did:atlantis:alice");
        let sig = Some("wss://node.example/rtc");

        assert!(matches!(
            store.create_node_browser_session("did:atlantis:bob", owner, sig, "kuroshio_hq", "seed_pi_58", 100),
            Err(NodeBrowserError::Forbidden(_))
        ));
        assert!(matches!(
            store.create_node_browser_session("did:atlantis:alice", owner, sig, "http://10.0.0.58", "seed_pi_58", 100),
            Err(NodeBrowserError::Invalid(_))
        ));
        assert!(matches!(
            store.create_node_browser_session("did:atlantis:alice", owner, sig, "kuroshio_hq", "../etc", 100),
            Err(NodeBrowserError::Invalid(_))
        ));
        assert!(matches!(
            store.create_node_browser_session("did:atlantis:alice", owner, None, "kuroshio_hq", "seed_pi_58", 100),
            Err(NodeBrowserError::Unavailable(_))
        ));

        let sess = store
            .create_node_browser_session("did:atlantis:alice", owner, sig, "kuroshio_hq", "seed_pi_58", 100)
            .unwrap();
        assert_eq!(sess.principal_did, "did:atlantis:alice");
        assert_eq!(sess.signaling_endpoint, format!("wss://node.example/rtc/{}", sess.session_id));
        assert_eq!(store.count_node_browser_sessions("did:atlantis:alice", 101).unwrap(), 1);
        assert!(matches!(
            store.delete_node_browser_session("did:atlantis:bob", &sess.session_id),
            Err(NodeBrowserError::Forbidden(_))
        ));

        store.revoke(&alice_tok).unwrap();
        assert_eq!(store.count_node_browser_sessions("did:atlantis:alice", 102).unwrap(), 0);
        assert!(matches!(
            store.delete_node_browser_session("did:atlantis:alice", &sess.session_id),
            Err(NodeBrowserError::NotFound(_))
        ));

        let _sess2 = store
            .create_node_browser_session("did:atlantis:alice", owner, sig, "kuroshio_hq", "seed_pi_58", 110)
            .unwrap();
        assert_eq!(store.count_node_browser_sessions("did:atlantis:alice", 111).unwrap(), 1);
        store.revoke_all("did:atlantis:alice").unwrap();
        assert_eq!(store.count_node_browser_sessions("did:atlantis:alice", 112).unwrap(), 0);

        assert!(store.record_dungeon_clear("did:atlantis:alice", 1, "SIGIL_ATLANTIS_WATER_FIRE_V1", 120).is_err());
        let p1 = store.record_combat_intent("did:atlantis:alice", "water", "strike", "water_seal", 12.0, -4.0, 121).unwrap();
        assert!(p1.water_seal && !p1.fire_seal && !p1.guardian_cleared);
        assert!(store.record_dungeon_clear("did:atlantis:alice", 1, "SIGIL_ATLANTIS_WATER_FIRE_V1", 122).is_err());
        let p2 = store.record_combat_intent("did:atlantis:alice", "fire", "strike", "fire_seal", -12.0, -4.0, 123).unwrap();
        assert!(p2.water_seal && p2.fire_seal && !p2.guardian_cleared);
        let cleared = store.record_dungeon_clear("did:atlantis:alice", 1, "SIGIL_ATLANTIS_WATER_FIRE_V1", 124).unwrap();
        assert!(cleared.guardian_cleared);
        assert_eq!(cleared.sigil.as_deref(), Some("SIGIL_ATLANTIS_WATER_FIRE_V1"));
    }

    #[test]
    fn account_nodes_support_multiple_screens_and_reject_lan_urls() {
        let mut store = SessionStore::open(":memory:").unwrap();
        let bad_lan = RegisterAccountNodeInput {
            node_id: "seed_pi_58".into(),
            label: "Seed Pi".into(),
            office_id: "kuroshio_hq".into(),
            role: "Consensus Leader".into(),
            stream_signaling_url: Some("https://10.0.0.58:8081/rtc".into()),
            status: "ONLINE".into(),
            cpu_usage_pct: 12.0,
            ram_usage_pct: 33.0,
            ecef_anchor: None,
            screens: vec![],
        };
        assert!(matches!(
            store.upsert_account_node("did:atlantis:alice", &bad_lan, 200),
            Err(NodeBrowserError::Invalid(_))
        ));

        let workstation = RegisterAccountNodeInput {
            node_id: "workstation_main".into(),
            label: "Workstation Main".into(),
            office_id: "kuroshio_hq".into(),
            role: "Primary Compute".into(),
            stream_signaling_url: Some("wss://stream.tr7n7t7.example/rtc".into()),
            status: "ONLINE".into(),
            cpu_usage_pct: 28.5,
            ram_usage_pct: 54.0,
            ecef_anchor: Some([-499_844.0, -5_519_000.0, 3_133_000.0]),
            screens: vec![
                NodeScreenDescriptor {
                    screen_id: "DP-1".into(),
                    display_label: "Left Ultrawide".into(),
                    width_px: 2560,
                    height_px: 1440,
                    refresh_hz: 120,
                    is_primary: true,
                    stream_available: true,
                },
                NodeScreenDescriptor {
                    screen_id: "HDMI-1".into(),
                    display_label: "Right Terminal".into(),
                    width_px: 1920,
                    height_px: 1080,
                    refresh_hz: 60,
                    is_primary: false,
                    stream_available: true,
                },
            ],
        };
        let saved = store.upsert_account_node("did:atlantis:alice", &workstation, 200).unwrap();
        assert_eq!(saved.screens.len(), 2);

        let seed_pi = RegisterAccountNodeInput {
            node_id: "seed_pi_58".into(),
            label: "Seed Pi".into(),
            office_id: "kuroshio_hq".into(),
            role: "Consensus Leader".into(),
            stream_signaling_url: None,
            status: "ONLINE".into(),
            cpu_usage_pct: 9.0,
            ram_usage_pct: 41.0,
            ecef_anchor: Some([-499_840.0, -5_519_010.0, 3_133_005.0]),
            screens: vec![NodeScreenDescriptor {
                screen_id: "HDMI-0".into(),
                display_label: "Pi Console".into(),
                width_px: 1920,
                height_px: 1080,
                refresh_hz: 60,
                is_primary: true,
                stream_available: false,
            }],
        };
        store.upsert_account_node("did:atlantis:alice", &seed_pi, 201).unwrap();

        let alice_nodes = store.list_account_nodes("did:atlantis:alice").unwrap();
        assert_eq!(alice_nodes.len(), 2);
        assert_eq!(alice_nodes.iter().map(|n| n.screens.len()).sum::<usize>(), 3);
        assert!(store.list_account_nodes("did:atlantis:bob").unwrap().is_empty());

        let s_dp = store.create_node_screen_session("did:atlantis:alice", None, None, "kuroshio_hq", "workstation_main", "DP-1", 210).unwrap();
        let s_hdmi = store.create_node_screen_session("did:atlantis:alice", None, None, "kuroshio_hq", "workstation_main", "HDMI-1", 210).unwrap();
        assert_ne!(s_dp.session_id, s_hdmi.session_id);
        assert_eq!(s_dp.screen_id, "DP-1");
        assert_eq!(s_hdmi.screen_id, "HDMI-1");
        assert_eq!(store.list_node_browser_sessions("did:atlantis:alice", 211).unwrap().len(), 2);

        assert!(matches!(
            store.create_node_screen_session("did:atlantis:alice", None, None, "kuroshio_hq", "workstation_main", "VGA-9", 212),
            Err(NodeBrowserError::NotFound(_))
        ));
        assert!(matches!(
            store.create_node_screen_session("did:atlantis:bob", None, None, "kuroshio_hq", "workstation_main", "DP-1", 212),
            Err(NodeBrowserError::Forbidden(_))
        ));
        assert!(matches!(
            store.delete_account_node("did:atlantis:bob", "workstation_main"),
            Err(NodeBrowserError::Forbidden(_))
        ));
        store.delete_account_node("did:atlantis:alice", "workstation_main").unwrap();
        assert_eq!(store.list_node_browser_sessions("did:atlantis:alice", 213).unwrap().len(), 0);
        assert_eq!(store.list_account_nodes("did:atlantis:alice").unwrap().len(), 1);
    }

    #[test]
    fn node_claim_challenge_and_commit_survive_restart_and_reject_replay() {
        use ed25519_dalek::Signer;
        let path = std::env::temp_dir().join(format!("node-claim-{}.sqlite", uuid::Uuid::new_v4()));
        let mut store = SessionStore::open(&path).unwrap();
        let (alice, _) = store.issue("did:atlantis:alice", 100, 5000).unwrap();
        let (_bob, _) = store.issue("did:atlantis:bob", 100, 5000).unwrap();
        assert!(!alice.is_empty());

        let node_key = atlantis_protocol::PearlEnclaveIdentity::from_label("edge-node-rpi");
        let node_pubkey = node_key.did().strip_prefix("did:atlantis:").unwrap().to_string();

        let challenge = store
            .issue_node_claim_challenge("did:atlantis:alice", "screen_pi_60", &node_pubkey, 100, 300)
            .unwrap();
        let signature = atlantis_protocol::bytes_to_hex(
            &node_key
                .signing_key()
                .sign(challenge.signing_message().as_bytes())
                .to_bytes(),
        );

        drop(store);
        let mut store = SessionStore::open(&path).unwrap();

        // Cross-account claim attempt fails
        assert!(matches!(
            store.commit_node_claim(
                "did:atlantis:bob",
                &challenge,
                &signature,
                Some("Screen Pi"),
                Some("kuroshio_hq"),
                Some("Display Console"),
                101
            ),
            Err(NodeBrowserError::Forbidden(_))
        ));

        // Legitimate owner claim succeeds
        let claimed = store
            .commit_node_claim(
                "did:atlantis:alice",
                &challenge,
                &signature,
                Some("Screen Pi"),
                Some("kuroshio_hq"),
                Some("Display Console"),
                101,
            )
            .unwrap();
        assert_eq!(claimed.node_id, "screen_pi_60");
        assert_eq!(claimed.principal_did, "did:atlantis:alice");
        assert_eq!(claimed.status, "CLAIMED");
        assert_eq!(store.claimed_node_pubkey("did:atlantis:alice", "screen_pi_60").unwrap(), Some(node_pubkey.clone()));
        assert!(store.claimed_node_pubkey("did:atlantis:bob", "screen_pi_60").unwrap().is_none());

        // Replay attempt fails
        assert!(matches!(
            store.commit_node_claim(
                "did:atlantis:alice",
                &challenge,
                &signature,
                None,
                None,
                None,
                102
            ),
            Err(NodeBrowserError::Invalid(_))
        ));

        // Node already claimed by alice cannot be claimed by bob even with fresh challenge
        let bob_challenge = store.issue_node_claim_challenge("did:atlantis:bob", "screen_pi_60", &node_pubkey, 103, 300);
        assert!(bob_challenge.is_err());

        drop(store);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn office_private_sessions_keep_requested_manager_and_owner_boundary() {
        let mut store = SessionStore::open(":memory:").unwrap();
        let session = store.open_office_private_session("owner", "Levi", "Please meet privately", 100).unwrap();
        assert_eq!(session.requested_agent, "levi");
        assert_eq!(session.carousel_manager, "levi");
        assert_eq!(session.status, "requested");
        assert!(store.list_office_private_messages("guest", &session.session_id).is_err());
        assert!(store.post_office_private_message("guest", &session.session_id, "intrude", 101).is_err());
        assert_eq!(store.list_office_private_messages("owner", &session.session_id).unwrap().len(), 1);
        store.post_office_private_message("owner", &session.session_id, "Following up", 102).unwrap();
        assert_eq!(store.list_office_private_messages("owner", &session.session_id).unwrap().len(), 2);
    }

    #[test]
    fn bluetooth_owner_approval_is_single_use_and_requires_local_transport() {
        let mut store = SessionStore::open(":memory:").unwrap();
        store.db.execute("INSERT INTO node_claims(node_id,principal,pubkey,claimed_at) VALUES (?1,?2,?3,?4)",
            params!["pi-1", "owner", "a".repeat(64), 100]).unwrap();
        let phone = atlantis_protocol::PearlEnclaveIdentity::from_seed([4; 32]);
        let phone_pubkey = phone.did().trim_start_matches("did:atlantis:");
        store.enroll_owner_ble_key("owner", phone_pubkey, 100).unwrap();
        let challenge = store.issue_owner_ble_challenge("owner", "pi-1", &"b".repeat(64), 101).unwrap();
        let approval = atlantis_protocol::BleOwnerApproval::sign(challenge, &phone);
        assert!(store.consume_owner_ble_approval(&approval, &"b".repeat(64), false, 102).is_err());
        store.consume_owner_ble_approval(&approval, &"b".repeat(64), true, 102).unwrap();
        assert!(store.consume_owner_ble_approval(&approval, &"b".repeat(64), true, 102).is_err());
    }

    #[test]
    fn inbound_contact_requires_node_signature_and_owner_code_approval() {
        use ed25519_dalek::Signer;
        let mut store = SessionStore::open(":memory:").unwrap();
        let device = atlantis_protocol::PearlEnclaveIdentity::from_seed([5; 32]);
        let mut proof = NodeContactProof { node_id: "new-pi".into(),
            node_pubkey_hex: device.did().trim_start_matches("did:atlantis:").into(),
            nonce_hex: "a".repeat(64), timestamp_s: 100, signature_hex: String::new() };
        proof.signature_hex = atlantis_protocol::bytes_to_hex(
            &device.signing_key().sign(proof.signing_message().as_bytes()).to_bytes());
        let mut tampered = proof.clone();
        tampered.node_id = "other-pi".into();
        assert!(store.request_node_contact(&tampered, 100).is_err());
        let pending = store.request_node_contact(&proof, 100).unwrap();
        assert!(!store.node_contact_approved(&pending.contact_id, 101).unwrap());
        let record = store.approve_node_contact("owner", &pending.pairing_code, 101).unwrap();
        assert_eq!(record.principal_did, "owner");
        assert_eq!(record.status, "CLAIMED");
        assert!(store.node_contact_approved(&pending.contact_id, 101).unwrap());
        assert!(store.approve_node_contact("other", &pending.pairing_code, 102).is_err());
        assert_eq!(store.claimed_node_pubkey("owner", "new-pi").unwrap(), Some(proof.node_pubkey_hex.clone()));
        let mut status_proof = proof.clone();
        status_proof.nonce_hex = "c".repeat(64);
        status_proof.signature_hex = atlantis_protocol::bytes_to_hex(
            &device.signing_key().sign(status_proof.signing_message().as_bytes()).to_bytes());
        assert_eq!(store.node_ownership_status(&status_proof, 102).unwrap().as_deref(), Some("owner"));
        assert!(store.node_ownership_status(&status_proof, 102).is_err());
    }

    #[test]
    fn approved_update_is_scoped_to_owner_and_signed_node_poll() {
        use ed25519_dalek::Signer;
        let mut store = SessionStore::open(":memory:").unwrap();
        let issuer = atlantis_protocol::PearlEnclaveIdentity::from_seed([6; 32]);
        let node = atlantis_protocol::PearlEnclaveIdentity::from_seed([7; 32]);
        let pubkey = node.did().trim_start_matches("did:atlantis:");
        store.db.execute("INSERT INTO node_claims(node_id,principal,pubkey,claimed_at) VALUES ('pi-1','owner',?1,100)",
            [pubkey]).unwrap();
        let manifest = atlantis_protocol::NodeReleaseManifest::issue(&issuer, "owner".into(),
            "pi-1".into(), pubkey.into(), "aarch64".into(), "1.0".into(), "a".repeat(64), 300).unwrap();
        assert!(store.approve_node_update("other", "pi-1", &manifest,
            "https://tr7n7t7.com/releases/one", issuer.did(), 100).is_err());
        assert!(store.approve_node_update("owner", "pi-1", &manifest,
            "https://evil.example/releases/one", issuer.did(), 100).is_err());
        store.approve_node_update("owner", "pi-1", &manifest,
            "https://tr7n7t7.com/releases/one", issuer.did(), 100).unwrap();
        let mut proof = NodeContactProof { node_id: "pi-1".into(), node_pubkey_hex: pubkey.into(),
            nonce_hex: "f".repeat(64), timestamp_s: 101, signature_hex: String::new() };
        proof.signature_hex = atlantis_protocol::bytes_to_hex(
            &node.signing_key().sign(proof.signing_message().as_bytes()).to_bytes());
        let update = store.poll_node_update(&proof, 101).unwrap().unwrap();
        assert_eq!(update.manifest.node_id, "pi-1");
        assert!(store.poll_node_update(&proof, 101).is_err());
    }
}
