//! Persistent opaque bearer sessions. Only token hashes are stored.
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use sha2::{Digest, Sha256};
use std::path::Path;

pub struct SessionStore {
    db: Connection,
}

/// Public room history is a bounded recent feed, not a permanent archive.
pub const CLUB_HISTORY_PER_SCENE: usize = 1000;
/// Club social feed posts retained per club (Home Node, not Firebase).
pub const CLUB_SOCIAL_POSTS_PER_CLUB: usize = 1000;
/// Direct-message history retained per club conversation pair.
pub const CLUB_DM_HISTORY_PER_THREAD: usize = 1000;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct ClubPresence {
    pub principal_did: String,
    pub scene: String,
    pub seen_at_s: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct ClubMessage {
    pub id: i64,
    pub principal_did: String,
    pub scene: String,
    pub text: String,
    pub sent_at_s: u64,
}

/// Durable club social-feed post (replaces Fluoridian/Firebase club posts).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct ClubSocialPost {
    pub id: i64,
    pub club_id: String,
    pub author_did: String,
    pub body: String,
    pub created_at_s: u64,
}

/// Direct message between two club principals on the Home Node.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct ClubDirectMessage {
    pub id: i64,
    pub club_id: String,
    pub from_did: String,
    pub to_did: String,
    pub body: String,
    pub created_at_s: u64,
}

/// Latest DM thread summary for the authenticated principal in one club.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct ClubDmThread {
    pub club_id: String,
    pub peer_did: String,
    pub last_message_at_s: u64,
    pub last_preview: String,
}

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
            |(
                site_id,
                label,
                category,
                lat,
                lon,
                alt,
                radius,
                access_state,
                verification,
                notes,
            )| {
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

fn valid_club_id(raw: &str) -> bool {
    uuid::Uuid::parse_str(raw.trim()).is_ok()
}

fn valid_club_principal(did: &str) -> bool {
    let trimmed = did.trim();
    trimmed.starts_with("did:atlantis:")
        && trimmed.len() > "did:atlantis:".len()
        && trimmed.len() <= 128
        && !trimmed.chars().any(char::is_control)
}

fn valid_social_body(text: &str, max_chars: usize) -> Result<&str, String> {
    let body = text.trim();
    if body.is_empty() || body.chars().count() > max_chars || body.chars().any(char::is_control) {
        return Err(format!(
            "Body must contain 1-{max_chars} printable characters"
        ));
    }
    Ok(body)
}

fn valid_node_identifier(raw: &str) -> bool {
    let s = raw.trim();
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn valid_display_text(raw: &str, max_chars: usize) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > max_chars
        || trimmed.chars().any(char::is_control)
    {
        return None;
    }
    Some(trimmed.to_string())
}

fn valid_https_or_wss_url(raw: &str) -> bool {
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
        authority
            .split(']')
            .next()
            .unwrap_or("")
            .trim_start_matches('[')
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
        if let Some(octet2) = after_172
            .split('.')
            .next()
            .and_then(|v| v.parse::<u8>().ok())
        {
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
    pub fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref();
        #[cfg(unix)]
        if path != Path::new(":memory:") {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(path)
                .map_err(|e| e.to_string())?;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| e.to_string())?;
        }
        let db = Connection::open(path).map_err(|e| e.to_string())?;
        db.busy_timeout(std::time::Duration::from_secs(3))
            .map_err(|e| e.to_string())?;
        db.execute_batch("PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS auth_sessions (
                token_hash TEXT PRIMARY KEY, principal TEXT NOT NULL,
                expires INTEGER NOT NULL, last_seen INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS auth_accounts (
                principal TEXT PRIMARY KEY, created INTEGER NOT NULL, last_login INTEGER NOT NULL);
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
            CREATE TABLE IF NOT EXISTS club_presence (
                principal TEXT PRIMARY KEY, scene TEXT NOT NULL, seen_at INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS club_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT, principal TEXT NOT NULL,
                scene TEXT NOT NULL, text TEXT NOT NULL, sent_at INTEGER NOT NULL);
            CREATE INDEX IF NOT EXISTS club_messages_scene_id ON club_messages(scene, id);
            CREATE INDEX IF NOT EXISTS club_messages_principal_id ON club_messages(principal, id);
            CREATE TABLE IF NOT EXISTS club_message_rates (
                principal TEXT PRIMARY KEY, sent_at INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS club_social_posts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                club_id TEXT NOT NULL,
                author TEXT NOT NULL,
                body TEXT NOT NULL,
                created_at INTEGER NOT NULL);
            CREATE INDEX IF NOT EXISTS club_social_posts_club_id
                ON club_social_posts(club_id, id);
            CREATE INDEX IF NOT EXISTS club_social_posts_author_id
                ON club_social_posts(author, id);
            CREATE TABLE IF NOT EXISTS club_social_post_rates (
                principal TEXT PRIMARY KEY, sent_at INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS club_direct_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                club_id TEXT NOT NULL,
                from_did TEXT NOT NULL,
                to_did TEXT NOT NULL,
                body TEXT NOT NULL,
                created_at INTEGER NOT NULL);
            CREATE INDEX IF NOT EXISTS club_dms_thread_id
                ON club_direct_messages(club_id, from_did, to_did, id);
            CREATE INDEX IF NOT EXISTS club_dms_peer_id
                ON club_direct_messages(club_id, to_did, from_did, id);
            CREATE TABLE IF NOT EXISTS club_dm_rates (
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
        Ok(atlantis_protocol::bytes_to_hex(&Sha256::digest(
            token.as_bytes(),
        )))
    }
    pub fn issue(
        &mut self,
        principal: &str,
        now: u64,
        identity_expiry: u64,
    ) -> Result<(String, u64), String> {
        if now >= identity_expiry || !principal.starts_with("did:atlantis:") {
            return Err("Invalid identity".into());
        }
        let expires = identity_expiry.min(now.saturating_add(3600));
        let mut secret = [0u8; 32];
        SystemRandom::new()
            .fill(&mut secret)
            .map_err(|_| "Session randomness unavailable")?;
        let token = atlantis_protocol::bytes_to_hex(&secret);
        let tx = self.db.transaction().map_err(|e| e.to_string())?;
        tx.execute(
            "DELETE FROM auth_sessions WHERE expires <= ?1 OR last_seen <= ?2",
            params![now, now.saturating_sub(900)],
        )
        .map_err(|e| e.to_string())?;
        tx.execute("INSERT INTO auth_accounts VALUES (?1, ?2, ?2) ON CONFLICT(principal) DO UPDATE SET last_login=excluded.last_login", params![principal, now]).map_err(|e| e.to_string())?;
        tx.execute(
            "INSERT INTO auth_sessions VALUES (?1, ?2, ?3, ?4)",
            params![Self::hash(&token)?, principal, expires, now],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok((token, expires))
    }
    pub fn authenticate(&mut self, token: &str, now: u64) -> Result<String, String> {
        let hash = Self::hash(token)?;
        let tx = self.db.transaction().map_err(|e| e.to_string())?;
        let row: Option<(String, u64, u64)> = tx
            .query_row(
                "SELECT principal, expires, last_seen FROM auth_sessions WHERE token_hash=?1",
                [&hash],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let (principal, expires, last_seen) = row.ok_or("Unknown or revoked session")?;
        if now >= expires || now >= last_seen.saturating_add(900) || now < last_seen {
            return Err("Expired session".into());
        }
        tx.execute(
            "UPDATE auth_sessions SET last_seen=?1 WHERE token_hash=?2",
            params![now, hash],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(principal)
    }
    pub fn personal_planet(&self, principal: &str) -> Result<Option<(String, String)>, String> {
        self.db
            .query_row(
                "SELECT planet_id, name FROM account_planets WHERE principal = ?1",
                [principal],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| e.to_string())
    }

    pub fn set_personal_planet(&self, principal: &str, name: &str) -> Result<(), String> {
        self.db
            .execute(
                "INSERT INTO account_planets (principal, planet_id, name) VALUES (?1, ?2, ?3)
             ON CONFLICT(principal) DO UPDATE SET name = excluded.name",
                rusqlite::params![principal, uuid::Uuid::new_v4().to_string(), name],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn wallet(&self, principal: &str) -> Result<Option<String>, String> {
        self.db
            .query_row(
                "SELECT wallet FROM wallet_links WHERE principal=?1",
                [principal],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())
    }
    pub fn set_club_presence(
        &mut self,
        principal: &str,
        scene: &str,
        now: u64,
    ) -> Result<(), String> {
        if !valid_club_scene(scene) {
            return Err("Unknown public scene".into());
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        tx.execute(
            "DELETE FROM club_presence WHERE seen_at<=?1 OR seen_at>?2",
            params![now.saturating_sub(45), now],
        )
        .map_err(|e| e.to_string())?;
        tx.execute(
            "INSERT INTO club_presence(principal,scene,seen_at) VALUES (?1,?2,?3)
            ON CONFLICT(principal) DO UPDATE SET scene=excluded.scene,seen_at=excluded.seen_at",
            params![principal, scene, now],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(())
    }
    pub fn clear_club_presence(&mut self, principal: &str) -> Result<(), String> {
        self.db
            .execute("DELETE FROM club_presence WHERE principal=?1", [principal])
            .map_err(|e| e.to_string())?;
        Ok(())
    }
    pub fn club_presence(&self, scene: &str, now: u64) -> Result<Vec<ClubPresence>, String> {
        if !valid_club_scene(scene) {
            return Err("Unknown public scene".into());
        }
        let mut query = self
            .db
            .prepare(
                "SELECT principal,scene,seen_at FROM club_presence
            WHERE scene=?1 AND seen_at>?2 AND seen_at<=?3 ORDER BY principal LIMIT 100",
            )
            .map_err(|e| e.to_string())?;
        let rows = query
            .query_map(params![scene, now.saturating_sub(45), now], |row| {
                Ok(ClubPresence {
                    principal_did: row.get(0)?,
                    scene: row.get(1)?,
                    seen_at_s: row.get(2)?,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())
    }
    pub fn post_club_message(
        &mut self,
        principal: &str,
        scene: &str,
        text: &str,
        now: u64,
    ) -> Result<ClubMessage, String> {
        if !valid_club_scene(scene) {
            return Err("Unknown public scene".into());
        }
        let body = text.trim();
        if body.is_empty() || body.chars().count() > 500 || body.chars().any(char::is_control) {
            return Err("Message must contain 1-500 printable characters".into());
        }
        // The write reservation covers presence, throttle, insertion and pruning,
        // including independent processes using the same database.
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let present: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM club_presence
            WHERE principal=?1 AND scene=?2 AND seen_at>?3 AND seen_at<=?4)",
                params![principal, scene, now.saturating_sub(45), now],
                |row| row.get(0),
            )
            .map_err(|e| e.to_string())?;
        if !present {
            return Err("Join this scene before messaging".into());
        }
        let last: Option<u64> = tx
            .query_row(
                "SELECT MAX(sent_at) FROM (
            SELECT sent_at FROM club_message_rates WHERE principal=?1 UNION ALL
            SELECT sent_at FROM club_messages WHERE principal=?1 ORDER BY sent_at DESC LIMIT 1)",
                [principal],
                |row| row.get(0),
            )
            .map_err(|e| e.to_string())?;
        if last.is_some_and(|sent| now < sent.saturating_add(2)) {
            return Err("Send messages at least two seconds apart".into());
        }
        tx.execute(
            "INSERT INTO club_messages(principal,scene,text,sent_at) VALUES (?1,?2,?3,?4)",
            params![principal, scene, body, now],
        )
        .map_err(|e| e.to_string())?;
        let message = ClubMessage {
            id: tx.last_insert_rowid(),
            principal_did: principal.into(),
            scene: scene.into(),
            text: body.into(),
            sent_at_s: now,
        };
        tx.execute(
            "DELETE FROM club_message_rates WHERE sent_at<=?1",
            [now.saturating_sub(2)],
        )
        .map_err(|e| e.to_string())?;
        tx.execute(
            "INSERT INTO club_message_rates VALUES (?1,?2) ON CONFLICT(principal)
            DO UPDATE SET sent_at=excluded.sent_at",
            params![principal, now],
        )
        .map_err(|e| e.to_string())?;
        tx.execute(
            "DELETE FROM club_messages WHERE scene=?1 AND id NOT IN
            (SELECT id FROM club_messages WHERE scene=?1 ORDER BY id DESC LIMIT ?2)",
            params![scene, CLUB_HISTORY_PER_SCENE as i64],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(message)
    }
    pub fn club_messages(&self, scene: &str, after: i64) -> Result<Vec<ClubMessage>, String> {
        if !valid_club_scene(scene) {
            return Err("Unknown public scene".into());
        }
        let mut query = self
            .db
            .prepare(
                "SELECT id,principal,scene,text,sent_at FROM club_messages
            WHERE scene=?1 AND id>?2 ORDER BY id DESC LIMIT 100",
            )
            .map_err(|e| e.to_string())?;
        let rows = query
            .query_map(params![scene, after.max(0)], |row| {
                Ok(ClubMessage {
                    id: row.get(0)?,
                    principal_did: row.get(1)?,
                    scene: row.get(2)?,
                    text: row.get(3)?,
                    sent_at_s: row.get(4)?,
                })
            })
            .map_err(|e| e.to_string())?;
        let mut messages = rows
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        messages.reverse();
        Ok(messages)
    }

    pub fn create_club_social_post(
        &mut self,
        author_did: &str,
        club_id: &str,
        body: &str,
        now: u64,
    ) -> Result<ClubSocialPost, String> {
        if !valid_club_id(club_id) {
            return Err("club_id must be a UUID".into());
        }
        if !valid_club_principal(author_did) {
            return Err("Invalid author DID".into());
        }
        let body = valid_social_body(body, 2000)?;
        let club_id = club_id.trim();
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let last: Option<u64> = tx
            .query_row(
                "SELECT sent_at FROM club_social_post_rates WHERE principal=?1",
                [author_did],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if last.is_some_and(|sent| now < sent.saturating_add(2)) {
            return Err("Publish posts at least two seconds apart".into());
        }
        tx.execute(
            "INSERT INTO club_social_posts(club_id,author,body,created_at) VALUES (?1,?2,?3,?4)",
            params![club_id, author_did, body, now],
        )
        .map_err(|e| e.to_string())?;
        let post = ClubSocialPost {
            id: tx.last_insert_rowid(),
            club_id: club_id.into(),
            author_did: author_did.into(),
            body: body.into(),
            created_at_s: now,
        };
        tx.execute(
            "INSERT INTO club_social_post_rates VALUES (?1,?2) ON CONFLICT(principal)
            DO UPDATE SET sent_at=excluded.sent_at",
            params![author_did, now],
        )
        .map_err(|e| e.to_string())?;
        tx.execute(
            "DELETE FROM club_social_posts WHERE club_id=?1 AND id NOT IN
            (SELECT id FROM club_social_posts WHERE club_id=?1 ORDER BY id DESC LIMIT ?2)",
            params![club_id, CLUB_SOCIAL_POSTS_PER_CLUB as i64],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(post)
    }

    pub fn club_social_posts(
        &self,
        club_id: &str,
        after: i64,
    ) -> Result<Vec<ClubSocialPost>, String> {
        if !valid_club_id(club_id) {
            return Err("club_id must be a UUID".into());
        }
        let mut query = self
            .db
            .prepare(
                "SELECT id,club_id,author,body,created_at FROM club_social_posts
            WHERE club_id=?1 AND id>?2 ORDER BY id DESC LIMIT 100",
            )
            .map_err(|e| e.to_string())?;
        let rows = query
            .query_map(params![club_id.trim(), after.max(0)], |row| {
                Ok(ClubSocialPost {
                    id: row.get(0)?,
                    club_id: row.get(1)?,
                    author_did: row.get(2)?,
                    body: row.get(3)?,
                    created_at_s: row.get(4)?,
                })
            })
            .map_err(|e| e.to_string())?;
        let mut posts = rows
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        posts.reverse();
        Ok(posts)
    }

    pub fn delete_club_social_post(
        &mut self,
        author_did: &str,
        post_id: i64,
    ) -> Result<(), String> {
        if post_id <= 0 {
            return Err("Invalid post id".into());
        }
        let changed = self
            .db
            .execute(
                "DELETE FROM club_social_posts WHERE id=?1 AND author=?2",
                params![post_id, author_did],
            )
            .map_err(|e| e.to_string())?;
        if changed == 0 {
            return Err("Post not found or not owned by caller".into());
        }
        Ok(())
    }

    pub fn send_club_dm(
        &mut self,
        from_did: &str,
        club_id: &str,
        to_did: &str,
        body: &str,
        now: u64,
    ) -> Result<ClubDirectMessage, String> {
        if !valid_club_id(club_id) {
            return Err("club_id must be a UUID".into());
        }
        if !valid_club_principal(from_did) || !valid_club_principal(to_did) {
            return Err("Invalid principal DID".into());
        }
        let to_did = to_did.trim();
        if from_did == to_did {
            return Err("Cannot DM yourself".into());
        }
        let body = valid_social_body(body, 500)?;
        let club_id = club_id.trim();
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let last: Option<u64> = tx
            .query_row(
                "SELECT sent_at FROM club_dm_rates WHERE principal=?1",
                [from_did],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if last.is_some_and(|sent| now < sent.saturating_add(2)) {
            return Err("Send DMs at least two seconds apart".into());
        }
        tx.execute(
            "INSERT INTO club_direct_messages(club_id,from_did,to_did,body,created_at)
            VALUES (?1,?2,?3,?4,?5)",
            params![club_id, from_did, to_did, body, now],
        )
        .map_err(|e| e.to_string())?;
        let message = ClubDirectMessage {
            id: tx.last_insert_rowid(),
            club_id: club_id.into(),
            from_did: from_did.into(),
            to_did: to_did.into(),
            body: body.into(),
            created_at_s: now,
        };
        tx.execute(
            "INSERT INTO club_dm_rates VALUES (?1,?2) ON CONFLICT(principal)
            DO UPDATE SET sent_at=excluded.sent_at",
            params![from_did, now],
        )
        .map_err(|e| e.to_string())?;
        tx.execute(
            "DELETE FROM club_direct_messages WHERE club_id=?1
            AND ((from_did=?2 AND to_did=?3) OR (from_did=?3 AND to_did=?2))
            AND id NOT IN (
                SELECT id FROM club_direct_messages WHERE club_id=?1
                AND ((from_did=?2 AND to_did=?3) OR (from_did=?3 AND to_did=?2))
                ORDER BY id DESC LIMIT ?4
            )",
            params![club_id, from_did, to_did, CLUB_DM_HISTORY_PER_THREAD as i64],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(message)
    }

    pub fn club_dms(
        &self,
        principal_did: &str,
        club_id: &str,
        peer_did: &str,
        after: i64,
    ) -> Result<Vec<ClubDirectMessage>, String> {
        if !valid_club_id(club_id) {
            return Err("club_id must be a UUID".into());
        }
        if !valid_club_principal(principal_did) || !valid_club_principal(peer_did) {
            return Err("Invalid principal DID".into());
        }
        let peer_did = peer_did.trim();
        if principal_did == peer_did {
            return Err("Cannot open a DM thread with yourself".into());
        }
        let mut query = self
            .db
            .prepare(
                "SELECT id,club_id,from_did,to_did,body,created_at FROM club_direct_messages
            WHERE club_id=?1
              AND ((from_did=?2 AND to_did=?3) OR (from_did=?3 AND to_did=?2))
              AND id>?4
            ORDER BY id DESC LIMIT 100",
            )
            .map_err(|e| e.to_string())?;
        let rows = query
            .query_map(
                params![club_id.trim(), principal_did, peer_did, after.max(0)],
                |row| {
                    Ok(ClubDirectMessage {
                        id: row.get(0)?,
                        club_id: row.get(1)?,
                        from_did: row.get(2)?,
                        to_did: row.get(3)?,
                        body: row.get(4)?,
                        created_at_s: row.get(5)?,
                    })
                },
            )
            .map_err(|e| e.to_string())?;
        let mut messages = rows
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        messages.reverse();
        Ok(messages)
    }

    pub fn club_dm_threads(
        &self,
        principal_did: &str,
        club_id: &str,
    ) -> Result<Vec<ClubDmThread>, String> {
        if !valid_club_id(club_id) {
            return Err("club_id must be a UUID".into());
        }
        if !valid_club_principal(principal_did) {
            return Err("Invalid principal DID".into());
        }
        let mut query = self
            .db
            .prepare(
                "SELECT t.peer_did, d.created_at, d.body
            FROM (
                SELECT CASE WHEN from_did=?2 THEN to_did ELSE from_did END AS peer_did,
                       MAX(id) AS max_id
                FROM club_direct_messages
                WHERE club_id=?1 AND (from_did=?2 OR to_did=?2)
                GROUP BY peer_did
            ) t
            INNER JOIN club_direct_messages d ON d.id = t.max_id
            ORDER BY d.created_at DESC, t.peer_did ASC
            LIMIT 100",
            )
            .map_err(|e| e.to_string())?;
        let rows = query
            .query_map(params![club_id.trim(), principal_did], |row| {
                Ok(ClubDmThread {
                    club_id: club_id.trim().into(),
                    peer_did: row.get(0)?,
                    last_message_at_s: row.get(1)?,
                    last_preview: row.get(2)?,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())
    }

    pub fn issue_wallet_challenge(
        &mut self,
        principal: &str,
        wallet: &str,
        now: u64,
        ttl: u64,
    ) -> Result<crate::SolanaWalletLinkChallenge, String> {
        atlantis_protocol::PearlEnclaveIdentity::verifying_key_from_did(&format!(
            "did:atlantis:{}",
            wallet
        ))
        .map_err(|e| e.to_string())?;
        let challenge = crate::SolanaWalletLinkChallenge {
            principal_did: principal.into(),
            wallet_pubkey_hex: wallet.to_ascii_lowercase(),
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
        tx.execute("DELETE FROM wallet_challenges WHERE expires<=?1", [now])
            .map_err(|e| e.to_string())?;
        // One active challenge per account; replacing it invalidates the older request.
        tx.execute(
            "DELETE FROM wallet_challenges WHERE principal=?1",
            [principal],
        )
        .map_err(|e| e.to_string())?;
        tx.execute(
            "INSERT INTO wallet_challenges VALUES (?1, ?2, ?3, ?4)",
            params![
                challenge.nonce,
                principal,
                challenge.expires_at_s,
                serde_json::to_string(&challenge).map_err(|e| e.to_string())?
            ],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(challenge)
    }
    pub fn link_wallet(
        &mut self,
        principal: &str,
        challenge: &crate::SolanaWalletLinkChallenge,
        signature: &str,
        now: u64,
    ) -> Result<String, String> {
        if principal != challenge.principal_did {
            return Err("Challenge owner mismatch".into());
        }
        challenge.verify_wallet_signature(signature, now)?;
        let tx = self.db.transaction().map_err(|e| e.to_string())?;
        let payload: Option<String> = tx.query_row("SELECT payload FROM wallet_challenges WHERE nonce=?1 AND principal=?2 AND expires>?3",
            params![challenge.nonce, principal, now], |r| r.get(0)).optional().map_err(|e| e.to_string())?;
        if payload.as_deref()
            != Some(
                serde_json::to_string(challenge)
                    .map_err(|e| e.to_string())?
                    .as_str(),
            )
        {
            return Err("Unknown, expired or consumed wallet challenge".into());
        }
        let existing: Option<String> = tx
            .query_row(
                "SELECT wallet FROM wallet_links WHERE principal=?1",
                [principal],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if existing
            .as_deref()
            .is_some_and(|w| w != challenge.wallet_pubkey_hex)
        {
            return Err("Wallet replacement requires a separate recovery flow".into());
        }
        tx.execute(
            "INSERT INTO wallet_links VALUES (?1, ?2) ON CONFLICT(principal) DO NOTHING",
            params![principal, challenge.wallet_pubkey_hex],
        )
        .map_err(|_| "Wallet already belongs to another account".to_string())?;
        tx.execute(
            "DELETE FROM wallet_challenges WHERE nonce=?1",
            [&challenge.nonce],
        )
        .map_err(|e| e.to_string())?;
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
        atlantis_protocol::PearlEnclaveIdentity::verifying_key_from_did(&format!(
            "did:atlantis:{}",
            node_pubkey_hex.trim()
        ))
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
            return Err(NodeBrowserError::Forbidden(
                "Challenge owner mismatch".into(),
            ));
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
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        // Logout withdraws this account's public opt-in and tears down any owner Node browser session.
        let principal: Option<String> = tx
            .query_row(
                "SELECT principal FROM auth_sessions WHERE token_hash=?1",
                [&hash],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if let Some(ref did) = principal {
            tx.execute("DELETE FROM club_presence WHERE principal=?1", [did])
                .map_err(|e| e.to_string())?;
            tx.execute(
                "DELETE FROM node_browser_sessions WHERE principal=?1",
                [did],
            )
            .map_err(|e| e.to_string())?;
        }
        tx.execute("DELETE FROM auth_sessions WHERE token_hash=?1", [&hash])
            .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(())
    }
    pub fn revoke_all(&mut self, principal: &str) -> Result<(), String> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        tx.execute("DELETE FROM club_presence WHERE principal=?1", [principal])
            .map_err(|e| e.to_string())?;
        tx.execute(
            "DELETE FROM node_browser_sessions WHERE principal=?1",
            [principal],
        )
        .map_err(|e| e.to_string())?;
        tx.execute(
            "DELETE FROM wallet_challenges WHERE principal=?1",
            [principal],
        )
        .map_err(|e| e.to_string())?;
        tx.execute(
            "DELETE FROM node_claim_challenges WHERE principal=?1",
            [principal],
        )
        .map_err(|e| e.to_string())?;
        tx.execute("DELETE FROM auth_sessions WHERE principal=?1", [principal])
            .map_err(|e| e.to_string())?;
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
            return Err(NodeBrowserError::Invalid(
                "node_id and office_id must be safe ASCII identifiers".into(),
            ));
        }
        let clean_label = valid_display_text(&input.label, 80).ok_or_else(|| {
            NodeBrowserError::Invalid("label must contain 1-80 printable characters".into())
        })?;
        let clean_role = valid_display_text(&input.role, 80).ok_or_else(|| {
            NodeBrowserError::Invalid("role must contain 1-80 printable characters".into())
        })?;
        let clean_status = valid_display_text(&input.status, 32).ok_or_else(|| {
            NodeBrowserError::Invalid("status must contain 1-32 printable characters".into())
        })?;
        let clean_sig = match input
            .stream_signaling_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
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
            return Err(NodeBrowserError::Invalid(
                "CPU and RAM usage percentages must be finite".into(),
            ));
        }
        let cpu_pct = input.cpu_usage_pct.clamp(0.0, 100.0);
        let ram_pct = input.ram_usage_pct.clamp(0.0, 100.0);
        let ecef = match input.ecef_anchor {
            Some(coords) => {
                if !coords.iter().all(|v| v.is_finite()) {
                    return Err(NodeBrowserError::Invalid(
                        "ecef_anchor coordinates must be finite".into(),
                    ));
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
                return Err(NodeBrowserError::Invalid(
                    "screen_id must be a safe ASCII identifier".into(),
                ));
            }
            if !seen_screens.insert(sid.to_string()) {
                return Err(NodeBrowserError::Invalid(
                    "Duplicate screen_id on node".into(),
                ));
            }
            let dlabel = valid_display_text(&s.display_label, 64).ok_or_else(|| {
                NodeBrowserError::Invalid(
                    "display_label must contain 1-64 printable characters".into(),
                )
            })?;
            if !(64..=16384).contains(&s.width_px) || !(64..=16384).contains(&s.height_px) {
                return Err(NodeBrowserError::Invalid(
                    "Screen resolution out of valid bounds (64..=16384)".into(),
                ));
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

        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
        let exists: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM account_nodes WHERE principal=?1 AND node_id=?2)",
                params![principal, clean_node],
                |r| r.get(0),
            )
            .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
        if !exists {
            let node_count: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM account_nodes WHERE principal=?1",
                    [principal],
                    |r| r.get(0),
                )
                .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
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
        )
        .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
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
        tx.commit()
            .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;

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

        let rows = node_stmt
            .query_map([principal], |row| {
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
            })
            .map_err(|e| e.to_string())?;

        let mut nodes = rows
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        for node in &mut nodes {
            let srows = screen_stmt
                .query_map(params![principal, &node.node_id], |row| {
                    Ok(NodeScreenDescriptor {
                        screen_id: row.get(0)?,
                        display_label: row.get(1)?,
                        width_px: row.get::<_, i64>(2)? as u32,
                        height_px: row.get::<_, i64>(3)? as u32,
                        refresh_hz: row.get::<_, i64>(4)? as u32,
                        is_primary: row.get::<_, i64>(5)? != 0,
                        stream_available: row.get::<_, i64>(6)? != 0,
                    })
                })
                .map_err(|e| e.to_string())?;
            node.screens = srows
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| e.to_string())?;
        }
        Ok(nodes)
    }

    pub fn delete_account_node(
        &mut self,
        principal: &str,
        node_id: &str,
    ) -> Result<(), NodeBrowserError> {
        let clean_node = node_id.trim();
        if !valid_node_identifier(clean_node) {
            return Err(NodeBrowserError::Invalid(
                "node_id must be a safe ASCII identifier".into(),
            ));
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
        let exists: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM account_nodes WHERE principal=?1 AND node_id=?2)",
                params![principal, clean_node],
                |r| r.get(0),
            )
            .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
        if !exists {
            let owned_by_other: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM account_nodes WHERE node_id=?1)",
                    [clean_node],
                    |r| r.get(0),
                )
                .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
            if owned_by_other {
                return Err(NodeBrowserError::Forbidden(
                    "Caller does not own this node".into(),
                ));
            }
            return Err(NodeBrowserError::NotFound("Unknown node".into()));
        }
        tx.execute(
            "DELETE FROM node_screens WHERE principal=?1 AND node_id=?2",
            params![principal, clean_node],
        )
        .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
        tx.execute(
            "DELETE FROM node_browser_sessions WHERE principal=?1 AND node_id=?2",
            params![principal, clean_node],
        )
        .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
        tx.execute(
            "DELETE FROM account_nodes WHERE principal=?1 AND node_id=?2",
            params![principal, clean_node],
        )
        .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
        tx.commit()
            .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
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
        if !valid_node_identifier(clean_office)
            || !valid_node_identifier(clean_node)
            || !valid_node_identifier(clean_screen)
        {
            return Err(NodeBrowserError::Invalid(
                "office_id, node_id, and screen_id must be safe ASCII identifiers".into(),
            ));
        }

        let tx = self
            .db
            .transaction()
            .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
        let registered_sig: Option<Option<String>> = tx
            .query_row(
                "SELECT stream_signaling_url FROM account_nodes WHERE principal=?1 AND node_id=?2",
                params![principal, clean_node],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;

        let is_registered_owner = registered_sig.is_some();
        if !is_registered_owner && owner_did != Some(principal) {
            return Err(NodeBrowserError::Forbidden(
                "Caller is not authorized as the Node owner".into(),
            ));
        }

        if is_registered_owner {
            let screen_count: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM node_screens WHERE principal=?1 AND node_id=?2",
                    params![principal, clean_node],
                    |r| r.get(0),
                )
                .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
            if screen_count > 0 {
                let has_screen: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM node_screens WHERE principal=?1 AND node_id=?2 AND screen_id=?3)",
                    params![principal, clean_node, clean_screen],
                    |r| r.get(0),
                ).map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
                if !has_screen {
                    return Err(NodeBrowserError::NotFound(
                        "Unknown screen on bound node".into(),
                    ));
                }
            }
        }

        let node_sig_owned = registered_sig.flatten();
        let effective_sig = node_sig_owned.as_deref().or(signaling_base);
        let base = effective_sig
            .map(str::trim)
            .filter(|s| !s.is_empty() && valid_https_or_wss_url(s))
            .ok_or_else(|| {
                NodeBrowserError::Unavailable(
                    "Browser worker and private stream are not deployed".into(),
                )
            })?;

        let mut secret = [0u8; 16];
        SystemRandom::new()
            .fill(&mut secret)
            .map_err(|_| NodeBrowserError::Unavailable("Session randomness unavailable".into()))?;
        let session_id = atlantis_protocol::bytes_to_hex(&secret);
        let signaling_endpoint = format!("{}/{}", base.trim_end_matches('/'), session_id);
        let expires = now.saturating_add(300);

        tx.execute(
            "DELETE FROM node_browser_sessions WHERE expires <= ?1",
            [now],
        )
        .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
        tx.execute(
            "INSERT INTO node_browser_sessions(session_id, principal, office_id, node_id, screen_id, signaling_url, expires) VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![session_id, principal, clean_office, clean_node, clean_screen, signaling_endpoint, expires],
        ).map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
        tx.commit()
            .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;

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

    pub fn list_node_browser_sessions(
        &self,
        principal: &str,
        now: u64,
    ) -> Result<Vec<NodeBrowserSession>, String> {
        let mut stmt = self.db.prepare(
            "SELECT session_id, office_id, node_id, screen_id, signaling_url, expires
             FROM node_browser_sessions WHERE principal=?1 AND expires>?2 ORDER BY expires DESC LIMIT 64"
        ).map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![principal, now], |row| {
                Ok(NodeBrowserSession {
                    session_id: row.get(0)?,
                    principal_did: principal.into(),
                    office_id: row.get(1)?,
                    node_id: row.get(2)?,
                    screen_id: row.get(3)?,
                    signaling_endpoint: row.get(4)?,
                    expires_at_s: row.get(5)?,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())
    }

    pub fn delete_node_browser_session(
        &mut self,
        principal: &str,
        session_id: &str,
    ) -> Result<(), NodeBrowserError> {
        let clean_id = session_id.trim();
        if !valid_node_identifier(clean_id) {
            return Err(NodeBrowserError::Invalid(
                "Invalid browser session identifier".into(),
            ));
        }
        let tx = self
            .db
            .transaction()
            .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
        let owner: Option<String> = tx
            .query_row(
                "SELECT principal FROM node_browser_sessions WHERE session_id=?1",
                [clean_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
        match owner {
            None => {
                return Err(NodeBrowserError::NotFound(
                    "Unknown node browser session".into(),
                ))
            }
            Some(owner_did) if owner_did != principal => {
                return Err(NodeBrowserError::Forbidden(
                    "Caller does not own this browser session".into(),
                ));
            }
            Some(_) => {}
        }
        tx.execute(
            "DELETE FROM node_browser_sessions WHERE session_id=?1",
            [clean_id],
        )
        .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
        tx.commit()
            .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
        Ok(())
    }

    pub fn count_node_browser_sessions(&self, principal: &str, now: u64) -> Result<i64, String> {
        self.db
            .query_row(
                "SELECT COUNT(*) FROM node_browser_sessions WHERE principal=?1 AND expires>?2",
                params![principal, now],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())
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
        if !matches!(
            sk.as_str(),
            "stance" | "strike" | "guard" | "counter" | "burst" | "seal"
        ) {
            return Err("Unknown combat skill".into());
        }
        if !pos_x.is_finite()
            || !pos_z.is_finite()
            || pos_x.abs() > 10_000.0
            || pos_z.abs() > 10_000.0
        {
            return Err("Coordinates out of bounds".into());
        }
        let tgt = target.trim();
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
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
        if clean_sigil.is_empty()
            || clean_sigil.len() > 96
            || !clean_sigil
                .bytes()
                .all(|b| b.is_ascii_graphic() || b == b' ')
        {
            return Err("Invalid sigil identifier".into());
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let existing: Option<(i64, i64)> = tx
            .query_row(
                "SELECT water_seal, fire_seal FROM combat_progression WHERE principal=?1",
                [principal],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let (w, f) = existing.unwrap_or((0, 0));
        if w == 0 || f == 0 {
            return Err(
                "Both Water and Fire seals must be unlocked before clearing the guardian".into(),
            );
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

    pub fn list_saved_destinations(
        &self,
        principal: &str,
    ) -> Result<Vec<SavedDestinationRecord>, String> {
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
                    verification: SiteVerification::from_db(&ver_raw)
                        .unwrap_or(SiteVerification::Unverified),
                    notes: row.get(10)?,
                    created_at_s: row.get::<_, i64>(11)?.max(0) as u64,
                    updated_at_s: row.get::<_, i64>(12)?.max(0) as u64,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())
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
        let label = valid_display_text(&input.label, 80).ok_or_else(|| {
            NodeBrowserError::Invalid("label must be 1-80 printable characters".into())
        })?;
        let category = valid_display_text(&input.category, 40).ok_or_else(|| {
            NodeBrowserError::Invalid("category must be 1-40 printable characters".into())
        })?;
        let notes_trimmed = input.notes.trim();
        if notes_trimmed.chars().count() > 240 || notes_trimmed.chars().any(char::is_control) {
            return Err(NodeBrowserError::Invalid(
                "notes must be <= 240 printable characters".into(),
            ));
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
        tx.commit()
            .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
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
            out.push(Self::validate_and_insert_destination(
                &tx, principal, item, now,
            )?);
        }
        tx.commit()
            .map_err(|e| NodeBrowserError::Unavailable(e.to_string()))?;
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
            return Err(NodeBrowserError::NotFound(
                "Saved destination not found".into(),
            ));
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
        store
            .set_club_presence("did:atlantis:alice", "Atlantis:surface", 1000)
            .unwrap();
        assert!(store
            .club_presence("Atlantis:surface", 900)
            .unwrap()
            .is_empty());
        assert!(store
            .post_club_message("did:atlantis:alice", "Atlantis:surface", "future", 900)
            .is_err());
        store
            .set_club_presence("did:atlantis:bob", "Atlantis:surface", 900)
            .unwrap();
        assert_eq!(
            store.club_presence("Atlantis:surface", 900).unwrap().len(),
            1
        );
        assert!(store
            .post_club_message("did:atlantis:bob", "Atlantis:dungeon:1", "wrong scene", 900)
            .is_err());
    }

    #[test]
    fn logout_withdraws_only_callers_presence_and_revoke_all_cancels_challenges() {
        let mut store = SessionStore::open(":memory:").unwrap();
        let (alice, _) = store.issue("did:atlantis:alice", 100, 5000).unwrap();
        let (bob, _) = store.issue("did:atlantis:bob", 100, 5000).unwrap();
        store
            .set_club_presence("did:atlantis:alice", "Atlantis:surface", 100)
            .unwrap();
        store
            .set_club_presence("did:atlantis:bob", "Atlantis:surface", 100)
            .unwrap();
        store.revoke(&alice).unwrap();
        let peers = store.club_presence("Atlantis:surface", 101).unwrap();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].principal_did, "did:atlantis:bob");
        assert!(store.authenticate(&bob, 101).is_ok());
        let wallet = "11".repeat(32);
        store
            .issue_wallet_challenge("did:atlantis:bob", &wallet, 101, 300)
            .unwrap();
        store.revoke_all("did:atlantis:bob").unwrap();
        assert!(store
            .club_presence("Atlantis:surface", 102)
            .unwrap()
            .is_empty());
        let count: i64 = store
            .db
            .query_row("SELECT COUNT(*) FROM wallet_challenges", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn concurrent_connections_cannot_bypass_message_throttle() {
        let path = std::env::temp_dir().join(format!("club-race-{}.sqlite", uuid::Uuid::new_v4()));
        let mut store = SessionStore::open(&path).unwrap();
        store
            .set_club_presence("did:atlantis:alice", "Atlantis:surface", 100)
            .unwrap();
        let other = SessionStore::open(&path).unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let joins: Vec<_> = [store, other]
            .into_iter()
            .map(|mut store| {
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    store
                        .post_club_message("did:atlantis:alice", "Atlantis:surface", "race", 100)
                        .is_ok()
                })
            })
            .collect();
        let accepted = joins
            .into_iter()
            .map(|join| usize::from(join.join().unwrap()))
            .sum::<usize>();
        assert_eq!(accepted, 1);
        let store = SessionStore::open(&path).unwrap();
        assert_eq!(store.club_messages("Atlantis:surface", 0).unwrap().len(), 1);
        drop(store);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn history_is_bounded_without_resetting_throttle_and_failures_are_atomic() {
        let mut store = SessionStore::open(":memory:").unwrap();
        store
            .set_club_presence("did:atlantis:alice", "Atlantis:surface", 100)
            .unwrap();
        // Model a busy room without expensive repeated setup. Pruning must not
        // allow a sender to post again when other accounts evict their history.
        store
            .post_club_message("did:atlantis:alice", "Atlantis:surface", "original", 100)
            .unwrap();
        for _ in 0..CLUB_HISTORY_PER_SCENE {
            store
                .db
                .execute(
                    "INSERT INTO club_messages(principal,scene,text,sent_at)
                VALUES ('did:atlantis:other','Atlantis:surface','fixture',100)",
                    [],
                )
                .unwrap();
        }
        store
            .set_club_presence("did:atlantis:bob", "Atlantis:surface", 100)
            .unwrap();
        store
            .post_club_message("did:atlantis:bob", "Atlantis:surface", "prune", 100)
            .unwrap();
        let count: i64 = store
            .db
            .query_row("SELECT COUNT(*) FROM club_messages", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, CLUB_HISTORY_PER_SCENE as i64);
        assert!(store
            .post_club_message("did:atlantis:alice", "Atlantis:surface", "too soon", 101)
            .is_err());
        store
            .db
            .execute_batch(
                "CREATE TRIGGER fail_rate BEFORE INSERT ON club_message_rates
            BEGIN SELECT RAISE(ABORT, 'synthetic rate write failure'); END;",
            )
            .unwrap();
        assert!(store
            .post_club_message(
                "did:atlantis:alice",
                "Atlantis:surface",
                "must roll back",
                102
            )
            .is_err());
        let count: i64 = store
            .db
            .query_row(
                "SELECT COUNT(*) FROM club_messages WHERE text='must roll back'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 0);
        store.db.execute_batch("DROP TRIGGER fail_rate").unwrap();
        assert!(store
            .post_club_message("did:atlantis:alice", "Atlantis:surface", "retry", 102)
            .is_ok());
    }
    #[test]
    fn club_room_requires_real_scene_and_expires_presence_without_inventing_peers() {
        let path = std::env::temp_dir().join(format!("club-{}.sqlite", uuid::Uuid::new_v4()));
        let mut store = SessionStore::open(&path).unwrap();
        let alice = "did:atlantis:alice";
        let bob = "did:atlantis:bob";
        assert!(store.set_club_presence(alice, "private:home", 100).is_err());
        assert!(store
            .club_presence("Atlantis:surface", 100)
            .unwrap()
            .is_empty());
        store
            .set_club_presence(alice, "Atlantis:surface", 100)
            .unwrap();
        store
            .set_club_presence(bob, "Atlantis:surface", 101)
            .unwrap();
        assert_eq!(
            store.club_presence("Atlantis:surface", 102).unwrap().len(),
            2
        );
        assert_eq!(
            store.club_presence("Atlantis:surface", 147).unwrap().len(),
            0
        );
        assert!(store
            .post_club_message(alice, "Atlantis:surface", "too late", 200)
            .is_err());
        store
            .set_club_presence(alice, "Atlantis:surface", 200)
            .unwrap();
        store
            .set_club_presence(bob, "Atlantis:surface", 200)
            .unwrap();
        assert!(store
            .post_club_message(alice, "Atlantis:surface", "hello", 200)
            .is_ok());
        assert!(store
            .post_club_message(alice, "Atlantis:surface", "spam", 201)
            .is_err());
        assert!(store
            .post_club_message(bob, "Atlantis:surface", "hi", 202)
            .is_ok());
        assert!(store
            .post_club_message(bob, "Atlantis:surface", "\u{0}", 204)
            .is_err());
        let messages = store.club_messages("Atlantis:surface", 0).unwrap();
        assert_eq!(
            messages
                .iter()
                .map(|message| message.text.as_str())
                .collect::<Vec<_>>(),
            vec!["hello", "hi"]
        );
        assert!(store
            .club_messages("Atlantis:dungeon:1", 0)
            .unwrap()
            .is_empty());
        drop(store);
        let store = SessionStore::open(&path).unwrap();
        assert_eq!(
            store
                .club_messages("Atlantis:surface", messages[0].id)
                .unwrap()
                .len(),
            1
        );
        drop(store);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn club_social_posts_and_dms_are_home_node_scoped_without_firebase() {
        let path =
            std::env::temp_dir().join(format!("club-social-{}.sqlite", uuid::Uuid::new_v4()));
        let mut store = SessionStore::open(&path).unwrap();
        let club = uuid::Uuid::new_v4().to_string();
        let alice = "did:atlantis:alice";
        let bob = "did:atlantis:bob";
        let carol = "did:atlantis:carol";

        assert!(store
            .create_club_social_post(alice, "not-a-uuid", "hello", 100)
            .is_err());
        let post = store
            .create_club_social_post(alice, &club, "club night tomorrow", 100)
            .unwrap();
        assert_eq!(post.author_did, alice);
        assert!(store
            .create_club_social_post(alice, &club, "too soon", 101)
            .is_err());
        let second = store
            .create_club_social_post(bob, &club, "bringing snacks", 102)
            .unwrap();
        let feed = store.club_social_posts(&club, 0).unwrap();
        assert_eq!(
            feed.iter().map(|p| p.body.as_str()).collect::<Vec<_>>(),
            vec!["club night tomorrow", "bringing snacks"]
        );
        assert!(store.delete_club_social_post(bob, post.id).is_err());
        store.delete_club_social_post(alice, post.id).unwrap();
        assert_eq!(store.club_social_posts(&club, 0).unwrap().len(), 1);
        assert_eq!(store.club_social_posts(&club, 0).unwrap()[0].id, second.id);

        assert!(store
            .send_club_dm(alice, &club, alice, "noop", 200)
            .is_err());
        let dm = store
            .send_club_dm(alice, &club, bob, "see you at the door", 200)
            .unwrap();
        assert_eq!(dm.to_did, bob);
        assert!(store.send_club_dm(alice, &club, bob, "spam", 201).is_err());
        store
            .send_club_dm(bob, &club, alice, "already here", 202)
            .unwrap();
        store
            .send_club_dm(alice, &club, carol, "separate thread", 204)
            .unwrap();
        let thread = store.club_dms(alice, &club, bob, 0).unwrap();
        assert_eq!(
            thread.iter().map(|m| m.body.as_str()).collect::<Vec<_>>(),
            vec!["see you at the door", "already here"]
        );
        let threads = store.club_dm_threads(alice, &club).unwrap();
        assert_eq!(threads.len(), 2);
        assert_eq!(threads[0].peer_did, carol);
        assert_eq!(threads[0].last_preview, "separate thread");
        assert_eq!(threads[1].peer_did, bob);
        assert_eq!(threads[1].last_preview, "already here");
        assert!(store.club_dms(carol, &club, bob, 0).unwrap().is_empty());

        drop(store);
        let store = SessionStore::open(&path).unwrap();
        assert_eq!(store.club_social_posts(&club, 0).unwrap().len(), 1);
        assert_eq!(store.club_dms(alice, &club, bob, 0).unwrap().len(), 2);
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
        let challenge = store
            .issue_wallet_challenge("did:atlantis:alice", &wallet, 100, 300)
            .unwrap();
        let signature = atlantis_protocol::bytes_to_hex(
            &key.signing_key()
                .sign(challenge.signing_message().as_bytes())
                .to_bytes(),
        );
        drop(store);
        let mut store = SessionStore::open(&path).unwrap();
        assert!(store
            .link_wallet("did:atlantis:bob", &challenge, &signature, 101)
            .is_err());
        assert!(store
            .link_wallet("did:atlantis:alice", &challenge, &signature, 101)
            .is_ok());
        drop(store);
        let mut store = SessionStore::open(&path).unwrap();
        assert_eq!(
            store.wallet("did:atlantis:alice").unwrap(),
            Some(wallet.clone())
        );
        assert!(store
            .link_wallet("did:atlantis:alice", &challenge, &signature, 102)
            .is_err());
        let theft = store
            .issue_wallet_challenge("did:atlantis:bob", &wallet, 102, 300)
            .unwrap();
        let sig = atlantis_protocol::bytes_to_hex(
            &key.signing_key()
                .sign(theft.signing_message().as_bytes())
                .to_bytes(),
        );
        assert!(store
            .link_wallet("did:atlantis:bob", &theft, &sig, 103)
            .is_err());
        assert!(store.wallet("did:atlantis:bob").unwrap().is_none());
        let expired = store
            .issue_wallet_challenge("did:atlantis:bob", &wallet, 103, 30)
            .unwrap();
        let sig = atlantis_protocol::bytes_to_hex(
            &key.signing_key()
                .sign(expired.signing_message().as_bytes())
                .to_bytes(),
        );
        assert!(store
            .link_wallet("did:atlantis:bob", &expired, &sig, 133)
            .is_err());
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
        assert_eq!(
            store.authenticate(&alice, 101).unwrap(),
            "did:atlantis:alice"
        );
        assert_eq!(store.authenticate(&bob, 101).unwrap(), "did:atlantis:bob");
        let raw: String = store
            .db
            .query_row(
                "SELECT token_hash FROM auth_sessions WHERE principal='did:atlantis:bob'",
                [],
                |r| r.get(0),
            )
            .unwrap();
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
            store.create_node_browser_session(
                "did:atlantis:bob",
                owner,
                sig,
                "kuroshio_hq",
                "seed_pi_58",
                100
            ),
            Err(NodeBrowserError::Forbidden(_))
        ));
        assert!(matches!(
            store.create_node_browser_session(
                "did:atlantis:alice",
                owner,
                sig,
                "http://10.0.0.58",
                "seed_pi_58",
                100
            ),
            Err(NodeBrowserError::Invalid(_))
        ));
        assert!(matches!(
            store.create_node_browser_session(
                "did:atlantis:alice",
                owner,
                sig,
                "kuroshio_hq",
                "../etc",
                100
            ),
            Err(NodeBrowserError::Invalid(_))
        ));
        assert!(matches!(
            store.create_node_browser_session(
                "did:atlantis:alice",
                owner,
                None,
                "kuroshio_hq",
                "seed_pi_58",
                100
            ),
            Err(NodeBrowserError::Unavailable(_))
        ));

        let sess = store
            .create_node_browser_session(
                "did:atlantis:alice",
                owner,
                sig,
                "kuroshio_hq",
                "seed_pi_58",
                100,
            )
            .unwrap();
        assert_eq!(sess.principal_did, "did:atlantis:alice");
        assert_eq!(
            sess.signaling_endpoint,
            format!("wss://node.example/rtc/{}", sess.session_id)
        );
        assert_eq!(
            store
                .count_node_browser_sessions("did:atlantis:alice", 101)
                .unwrap(),
            1
        );
        assert!(matches!(
            store.delete_node_browser_session("did:atlantis:bob", &sess.session_id),
            Err(NodeBrowserError::Forbidden(_))
        ));

        store.revoke(&alice_tok).unwrap();
        assert_eq!(
            store
                .count_node_browser_sessions("did:atlantis:alice", 102)
                .unwrap(),
            0
        );
        assert!(matches!(
            store.delete_node_browser_session("did:atlantis:alice", &sess.session_id),
            Err(NodeBrowserError::NotFound(_))
        ));

        let _sess2 = store
            .create_node_browser_session(
                "did:atlantis:alice",
                owner,
                sig,
                "kuroshio_hq",
                "seed_pi_58",
                110,
            )
            .unwrap();
        assert_eq!(
            store
                .count_node_browser_sessions("did:atlantis:alice", 111)
                .unwrap(),
            1
        );
        store.revoke_all("did:atlantis:alice").unwrap();
        assert_eq!(
            store
                .count_node_browser_sessions("did:atlantis:alice", 112)
                .unwrap(),
            0
        );

        assert!(store
            .record_dungeon_clear("did:atlantis:alice", 1, "SIGIL_ATLANTIS_WATER_FIRE_V1", 120)
            .is_err());
        let p1 = store
            .record_combat_intent(
                "did:atlantis:alice",
                "water",
                "strike",
                "water_seal",
                12.0,
                -4.0,
                121,
            )
            .unwrap();
        assert!(p1.water_seal && !p1.fire_seal && !p1.guardian_cleared);
        assert!(store
            .record_dungeon_clear("did:atlantis:alice", 1, "SIGIL_ATLANTIS_WATER_FIRE_V1", 122)
            .is_err());
        let p2 = store
            .record_combat_intent(
                "did:atlantis:alice",
                "fire",
                "strike",
                "fire_seal",
                -12.0,
                -4.0,
                123,
            )
            .unwrap();
        assert!(p2.water_seal && p2.fire_seal && !p2.guardian_cleared);
        let cleared = store
            .record_dungeon_clear("did:atlantis:alice", 1, "SIGIL_ATLANTIS_WATER_FIRE_V1", 124)
            .unwrap();
        assert!(cleared.guardian_cleared);
        assert_eq!(
            cleared.sigil.as_deref(),
            Some("SIGIL_ATLANTIS_WATER_FIRE_V1")
        );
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
        let saved = store
            .upsert_account_node("did:atlantis:alice", &workstation, 200)
            .unwrap();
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
        store
            .upsert_account_node("did:atlantis:alice", &seed_pi, 201)
            .unwrap();

        let alice_nodes = store.list_account_nodes("did:atlantis:alice").unwrap();
        assert_eq!(alice_nodes.len(), 2);
        assert_eq!(
            alice_nodes.iter().map(|n| n.screens.len()).sum::<usize>(),
            3
        );
        assert!(store
            .list_account_nodes("did:atlantis:bob")
            .unwrap()
            .is_empty());

        let s_dp = store
            .create_node_screen_session(
                "did:atlantis:alice",
                None,
                None,
                "kuroshio_hq",
                "workstation_main",
                "DP-1",
                210,
            )
            .unwrap();
        let s_hdmi = store
            .create_node_screen_session(
                "did:atlantis:alice",
                None,
                None,
                "kuroshio_hq",
                "workstation_main",
                "HDMI-1",
                210,
            )
            .unwrap();
        assert_ne!(s_dp.session_id, s_hdmi.session_id);
        assert_eq!(s_dp.screen_id, "DP-1");
        assert_eq!(s_hdmi.screen_id, "HDMI-1");
        assert_eq!(
            store
                .list_node_browser_sessions("did:atlantis:alice", 211)
                .unwrap()
                .len(),
            2
        );

        assert!(matches!(
            store.create_node_screen_session(
                "did:atlantis:alice",
                None,
                None,
                "kuroshio_hq",
                "workstation_main",
                "VGA-9",
                212
            ),
            Err(NodeBrowserError::NotFound(_))
        ));
        assert!(matches!(
            store.create_node_screen_session(
                "did:atlantis:bob",
                None,
                None,
                "kuroshio_hq",
                "workstation_main",
                "DP-1",
                212
            ),
            Err(NodeBrowserError::Forbidden(_))
        ));
        assert!(matches!(
            store.delete_account_node("did:atlantis:bob", "workstation_main"),
            Err(NodeBrowserError::Forbidden(_))
        ));
        store
            .delete_account_node("did:atlantis:alice", "workstation_main")
            .unwrap();
        assert_eq!(
            store
                .list_node_browser_sessions("did:atlantis:alice", 213)
                .unwrap()
                .len(),
            0
        );
        assert_eq!(
            store
                .list_account_nodes("did:atlantis:alice")
                .unwrap()
                .len(),
            1
        );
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
        let node_pubkey = node_key
            .did()
            .strip_prefix("did:atlantis:")
            .unwrap()
            .to_string();

        let challenge = store
            .issue_node_claim_challenge(
                "did:atlantis:alice",
                "screen_pi_60",
                &node_pubkey,
                100,
                300,
            )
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
        let bob_challenge = store.issue_node_claim_challenge(
            "did:atlantis:bob",
            "screen_pi_60",
            &node_pubkey,
            103,
            300,
        );
        assert!(bob_challenge.is_err());

        drop(store);
        std::fs::remove_file(path).unwrap();
    }
}
