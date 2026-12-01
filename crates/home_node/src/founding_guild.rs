//! Founding Guild DoorPass eligibility, vault-backed issuance, and transactional redemption (`soc_4`).

use crate::network_vault::{NetworkKeyVault, SetKeyRequest};
use crate::sessions::SessionStore;
use atlantis_protocol::{
    bytes_to_hex, hex_to_bytes, DigitalDoorPass, MembershipTier, PearlEnclaveIdentity,
};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::post,
    Json, Router,
};
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::Path;
use std::sync::{Arc, Mutex};
use thiserror::Error;
use uuid::Uuid;

pub const HEARTBEAT_FRESHNESS_SECS: u64 = 900;
pub const EARTH_ECEF_MIN_RADIUS_M: f64 = 6_000_000.0;
pub const EARTH_ECEF_MAX_RADIUS_M: f64 = 6_800_000.0;
pub const DEFAULT_CAMPAIGN_UUID_STR: &str = "5f6c1a2e-9b48-4e61-a1c7-000000000001";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    HomeNodeHeartbeat,
    NautilusStorefront,
}

impl EvidenceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HomeNodeHeartbeat => "home_node_heartbeat",
            Self::NautilusStorefront => "nautilus_storefront",
        }
    }

    pub fn from_db(raw: &str) -> Result<Self, FoundingGuildError> {
        match raw {
            "home_node_heartbeat" => Ok(Self::HomeNodeHeartbeat),
            "nautilus_storefront" => Ok(Self::NautilusStorefront),
            other => Err(FoundingGuildError::InvalidEligibility(format!(
                "Unknown evidence kind: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FoundingGuildEvidence {
    pub evidence_id: Uuid,
    pub club_id: Uuid,
    pub kind: EvidenceKind,
    pub curator_did: String,
    pub ecef_anchor: Option<[f64; 3]>,
    pub approved: bool,
    pub heartbeat_at_s: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FoundingGuildReceipt {
    pub receipt_id: Uuid,
    pub campaign_id: Uuid,
    pub club_id: Uuid,
    pub pass_id: Uuid,
    pub badge: String,
    pub granted_at_s: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum RedemptionOutcome {
    Granted(FoundingGuildReceipt),
    AlreadyRedeemed(FoundingGuildReceipt),
}

/// Strictly aggregate claim telemetry safe for Gooselang / `:8899` ingest.
/// Contains zero pass bodies, DIDs, signing keys, or spatial coordinates.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FoundingGuildTelemetry {
    pub campaign_id: Uuid,
    pub issued_count: u64,
    pub redeemed_count: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RedeemRequest {
    pub pass: DigitalDoorPass,
}

#[derive(Debug, Error)]
pub enum FoundingGuildError {
    #[error("Eligibility validation failed: {0}")]
    InvalidEligibility(String),
    #[error("Credential rejected: {0}")]
    Forbidden(String),
    #[error("Club already holds a Founding Guild grant from a different pass: {0}")]
    Conflict(String),
    #[error("Persistence error: {0}")]
    Storage(String),
}

pub fn default_campaign_id() -> Uuid {
    std::env::var("ATLANTIS_FOUNDING_GUILD_CAMPAIGN_ID")
        .ok()
        .and_then(|s| Uuid::parse_str(s.trim()).ok())
        .unwrap_or_else(|| {
            Uuid::parse_str(DEFAULT_CAMPAIGN_UUID_STR).expect("valid default campaign UUID")
        })
}

/// Loads or creates the vault-protected Ed25519 signing identity for a campaign.
pub fn load_or_init_campaign_identity(
    vault: &NetworkKeyVault,
    campaign_id: Uuid,
) -> Result<PearlEnclaveIdentity, String> {
    let key_name = format!("FOUNDING_GUILD_SIGNING_SEED_{}", campaign_id.simple());
    if let Some(hex_seed) = vault.get_key(&key_name) {
        let bytes = hex_to_bytes(&hex_seed).map_err(|e| e.to_string())?;
        let seed: [u8; 32] = bytes
            .try_into()
            .map_err(|_| "Stored campaign seed must be 32 bytes".to_string())?;
        return Ok(PearlEnclaveIdentity::from_seed(seed));
    }

    let mut seed = [0u8; 32];
    SystemRandom::new()
        .fill(&mut seed)
        .map_err(|_| "RNG failed while generating campaign signing seed".to_string())?;
    vault.set_key(SetKeyRequest {
        provider: "atlantis".to_string(),
        key_name,
        api_key: bytes_to_hex(&seed),
        description: Some(format!(
            "Founding Guild Ed25519 campaign signing seed for {campaign_id}"
        )),
    })?;
    Ok(PearlEnclaveIdentity::from_seed(seed))
}

pub struct FoundingGuildStore {
    db: Connection,
}

impl FoundingGuildStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, FoundingGuildError> {
        let db = Connection::open(path).map_err(|e| FoundingGuildError::Storage(e.to_string()))?;
        Self::init(db)
    }

    pub fn open_in_memory() -> Result<Self, FoundingGuildError> {
        let db =
            Connection::open_in_memory().map_err(|e| FoundingGuildError::Storage(e.to_string()))?;
        Self::init(db)
    }

    fn init(db: Connection) -> Result<Self, FoundingGuildError> {
        db.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA busy_timeout=5000;
             CREATE TABLE IF NOT EXISTS founding_guild_evidence(
                 evidence_id TEXT PRIMARY KEY,
                 club_id TEXT NOT NULL,
                 kind TEXT NOT NULL,
                 curator_did TEXT NOT NULL,
                 ecef_x REAL,
                 ecef_y REAL,
                 ecef_z REAL,
                 approved INTEGER NOT NULL,
                 heartbeat_at_s INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS founding_guild_issuances(
                 campaign_id TEXT NOT NULL,
                 club_id TEXT NOT NULL,
                 pass_id TEXT NOT NULL UNIQUE,
                 evidence_id TEXT NOT NULL,
                 recipient_did TEXT NOT NULL,
                 pass_json TEXT NOT NULL,
                 issued_at_s INTEGER NOT NULL,
                 PRIMARY KEY (campaign_id, club_id)
             );
             CREATE TABLE IF NOT EXISTS founding_guild_badges(
                 receipt_id TEXT PRIMARY KEY,
                 campaign_id TEXT NOT NULL,
                 club_id TEXT NOT NULL,
                 pass_id TEXT NOT NULL UNIQUE,
                 recipient_did TEXT NOT NULL,
                 granted_at_s INTEGER NOT NULL,
                 UNIQUE(campaign_id, club_id)
             );",
        )
        .map_err(|e| FoundingGuildError::Storage(e.to_string()))?;
        Ok(Self { db })
    }

    pub fn register_evidence(
        &mut self,
        evidence: &FoundingGuildEvidence,
    ) -> Result<(), FoundingGuildError> {
        let (x, y, z) = match evidence.ecef_anchor {
            Some([x, y, z]) => (Some(x), Some(y), Some(z)),
            None => (None, None, None),
        };
        self.db
            .execute(
                "INSERT INTO founding_guild_evidence
                 (evidence_id, club_id, kind, curator_did, ecef_x, ecef_y, ecef_z, approved, heartbeat_at_s)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(evidence_id) DO UPDATE SET
                   club_id=excluded.club_id,
                   kind=excluded.kind,
                   curator_did=excluded.curator_did,
                   ecef_x=excluded.ecef_x,
                   ecef_y=excluded.ecef_y,
                   ecef_z=excluded.ecef_z,
                   approved=excluded.approved,
                   heartbeat_at_s=excluded.heartbeat_at_s",
                params![
                    evidence.evidence_id.to_string(),
                    evidence.club_id.to_string(),
                    evidence.kind.as_str(),
                    evidence.curator_did,
                    x,
                    y,
                    z,
                    if evidence.approved { 1i64 } else { 0i64 },
                    evidence.heartbeat_at_s as i64,
                ],
            )
            .map_err(|e| FoundingGuildError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Server-side eligibility verification and idempotent pass issuance per `(campaign_id, club_id)`.
    pub fn issue_pass(
        &mut self,
        issuer: &PearlEnclaveIdentity,
        campaign_id: Uuid,
        club_id: Uuid,
        recipient_did: &str,
        evidence_id: Uuid,
        now_s: u64,
    ) -> Result<DigitalDoorPass, FoundingGuildError> {
        if !recipient_did.trim().starts_with("did:") {
            return Err(FoundingGuildError::InvalidEligibility(
                "recipient_did must be a non-empty DID".to_string(),
            ));
        }

        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| FoundingGuildError::Storage(e.to_string()))?;

        if let Some(existing_json) = tx
            .query_row(
                "SELECT pass_json FROM founding_guild_issuances WHERE campaign_id=?1 AND club_id=?2",
                params![campaign_id.to_string(), club_id.to_string()],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| FoundingGuildError::Storage(e.to_string()))?
        {
            let pass: DigitalDoorPass = serde_json::from_str(&existing_json)
                .map_err(|e| FoundingGuildError::Storage(e.to_string()))?;
            tx.commit()
                .map_err(|e| FoundingGuildError::Storage(e.to_string()))?;
            return Ok(pass);
        }

        let ev_row: Option<(
            String,
            String,
            String,
            Option<f64>,
            Option<f64>,
            Option<f64>,
            i64,
            i64,
        )> = tx
            .query_row(
                "SELECT club_id, kind, curator_did, ecef_x, ecef_y, ecef_z, approved, heartbeat_at_s
                 FROM founding_guild_evidence WHERE evidence_id=?1",
                [evidence_id.to_string()],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| FoundingGuildError::Storage(e.to_string()))?;

        let Some((
            ev_club_str,
            kind_str,
            _curator_did,
            ecef_x,
            ecef_y,
            ecef_z,
            approved_i,
            heartbeat_at_i,
        )) = ev_row
        else {
            return Err(FoundingGuildError::InvalidEligibility(
                "Referenced eligibility evidence does not exist".to_string(),
            ));
        };

        let ev_club = Uuid::parse_str(&ev_club_str)
            .map_err(|e| FoundingGuildError::Storage(e.to_string()))?;
        if ev_club != club_id {
            return Err(FoundingGuildError::InvalidEligibility(
                "Evidence belongs to a different club".to_string(),
            ));
        }
        if approved_i == 0 {
            return Err(FoundingGuildError::InvalidEligibility(
                "Evidence has not been approved".to_string(),
            ));
        }
        let kind = EvidenceKind::from_db(&kind_str)?;
        match kind {
            EvidenceKind::HomeNodeHeartbeat => {
                if heartbeat_at_i < 0 {
                    return Err(FoundingGuildError::InvalidEligibility(
                        "Invalid heartbeat timestamp".to_string(),
                    ));
                }
                let hb = heartbeat_at_i as u64;
                if hb > now_s || now_s - hb > HEARTBEAT_FRESHNESS_SECS {
                    return Err(FoundingGuildError::InvalidEligibility(
                        "Home Node heartbeat evidence is stale".to_string(),
                    ));
                }
            }
            EvidenceKind::NautilusStorefront => {
                let (Some(x), Some(y), Some(z)) = (ecef_x, ecef_y, ecef_z) else {
                    return Err(FoundingGuildError::InvalidEligibility(
                        "Nautilus storefront evidence requires an f64 ECEF anchor".to_string(),
                    ));
                };
                if !x.is_finite() || !y.is_finite() || !z.is_finite() {
                    return Err(FoundingGuildError::InvalidEligibility(
                        "Storefront ECEF anchor contains non-finite coordinates".to_string(),
                    ));
                }
                let radius = (x * x + y * y + z * z).sqrt();
                if !(EARTH_ECEF_MIN_RADIUS_M..=EARTH_ECEF_MAX_RADIUS_M).contains(&radius) {
                    return Err(FoundingGuildError::InvalidEligibility(format!(
                        "Storefront ECEF radius {radius:.1}m is outside WGS84 planetary bounds"
                    )));
                }
            }
        }

        let valid_until_s = now_s.saturating_add(DigitalDoorPass::FOUNDING_GUILD_VALIDITY_SECS);
        let pass = DigitalDoorPass::issue(
            issuer,
            Uuid::new_v4(),
            campaign_id,
            club_id,
            recipient_did.trim(),
            MembershipTier::VipPatron,
            now_s,
            valid_until_s,
        )
        .map_err(|e| FoundingGuildError::Storage(e.to_string()))?;

        let pass_json =
            serde_json::to_string(&pass).map_err(|e| FoundingGuildError::Storage(e.to_string()))?;
        tx.execute(
            "INSERT INTO founding_guild_issuances
             (campaign_id, club_id, pass_id, evidence_id, recipient_did, pass_json, issued_at_s)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                campaign_id.to_string(),
                club_id.to_string(),
                pass.pass_id.to_string(),
                evidence_id.to_string(),
                pass.attendee_did,
                pass_json,
                now_s as i64,
            ],
        )
        .map_err(|e| FoundingGuildError::Storage(e.to_string()))?;

        tx.commit()
            .map_err(|e| FoundingGuildError::Storage(e.to_string()))?;
        Ok(pass)
    }

    /// Transactional Founding Guild redemption: enforces strict verification and at-most-once club badge grant.
    pub fn redeem_pass(
        &mut self,
        pass: &DigitalDoorPass,
        authenticated_did: &str,
        expected_campaign_id: Uuid,
        approved_issuer_dids: &[String],
        now_s: u64,
    ) -> Result<RedemptionOutcome, FoundingGuildError> {
        pass.verify_founding_guild(
            expected_campaign_id,
            None,
            authenticated_did,
            approved_issuer_dids,
            now_s,
        )
        .map_err(|e| FoundingGuildError::Forbidden(e.to_string()))?;

        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| FoundingGuildError::Storage(e.to_string()))?;

        if let Some((receipt_str, camp_str, club_str, owner_did, granted_i)) = tx
            .query_row(
                "SELECT receipt_id, campaign_id, club_id, recipient_did, granted_at_s
                 FROM founding_guild_badges WHERE pass_id=?1",
                [pass.pass_id.to_string()],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, i64>(4)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| FoundingGuildError::Storage(e.to_string()))?
        {
            if owner_did != authenticated_did {
                return Err(FoundingGuildError::Forbidden(
                    "Pass already redeemed by another principal".to_string(),
                ));
            }
            let receipt = FoundingGuildReceipt {
                receipt_id: Uuid::parse_str(&receipt_str)
                    .map_err(|e| FoundingGuildError::Storage(e.to_string()))?,
                campaign_id: Uuid::parse_str(&camp_str)
                    .map_err(|e| FoundingGuildError::Storage(e.to_string()))?,
                club_id: Uuid::parse_str(&club_str)
                    .map_err(|e| FoundingGuildError::Storage(e.to_string()))?,
                pass_id: pass.pass_id,
                badge: "Founding Guild".to_string(),
                granted_at_s: granted_i.max(0) as u64,
            };
            tx.commit()
                .map_err(|e| FoundingGuildError::Storage(e.to_string()))?;
            return Ok(RedemptionOutcome::AlreadyRedeemed(receipt));
        }

        if let Some(existing_pass_id) = tx
            .query_row(
                "SELECT pass_id FROM founding_guild_badges WHERE campaign_id=?1 AND club_id=?2",
                params![pass.event_id.to_string(), pass.club_id.to_string()],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| FoundingGuildError::Storage(e.to_string()))?
        {
            return Err(FoundingGuildError::Conflict(format!(
                "Existing grant bound to pass_id {existing_pass_id}"
            )));
        }

        let receipt_id = Uuid::new_v4();
        tx.execute(
            "INSERT INTO founding_guild_badges
             (receipt_id, campaign_id, club_id, pass_id, recipient_did, granted_at_s)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                receipt_id.to_string(),
                pass.event_id.to_string(),
                pass.club_id.to_string(),
                pass.pass_id.to_string(),
                authenticated_did,
                now_s as i64,
            ],
        )
        .map_err(|e| FoundingGuildError::Storage(e.to_string()))?;
        tx.commit()
            .map_err(|e| FoundingGuildError::Storage(e.to_string()))?;

        Ok(RedemptionOutcome::Granted(FoundingGuildReceipt {
            receipt_id,
            campaign_id: pass.event_id,
            club_id: pass.club_id,
            pass_id: pass.pass_id,
            badge: "Founding Guild".to_string(),
            granted_at_s: now_s,
        }))
    }

    pub fn aggregate_telemetry(
        &self,
        campaign_id: Uuid,
    ) -> Result<FoundingGuildTelemetry, FoundingGuildError> {
        let camp_str = campaign_id.to_string();
        let issued_count: i64 = self
            .db
            .query_row(
                "SELECT COUNT(*) FROM founding_guild_issuances WHERE campaign_id=?1",
                [&camp_str],
                |r| r.get(0),
            )
            .map_err(|e| FoundingGuildError::Storage(e.to_string()))?;
        let redeemed_count: i64 = self
            .db
            .query_row(
                "SELECT COUNT(*) FROM founding_guild_badges WHERE campaign_id=?1",
                [&camp_str],
                |r| r.get(0),
            )
            .map_err(|e| FoundingGuildError::Storage(e.to_string()))?;
        Ok(FoundingGuildTelemetry {
            campaign_id,
            issued_count: issued_count.max(0) as u64,
            redeemed_count: redeemed_count.max(0) as u64,
        })
    }
}

/// Shared HTTP redemption mapper used by both `:8081` Home Node API and integration tests.
pub fn execute_redeem_http(
    store: &Mutex<FoundingGuildStore>,
    authenticated_did: &str,
    expected_campaign_id: Uuid,
    approved_issuers: &[String],
    pass: &DigitalDoorPass,
    now_s: u64,
) -> (StatusCode, Json<serde_json::Value>) {
    let mut guard = match store.lock() {
        Ok(g) => g,
        Err(_) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "error": "Founding Guild store unavailable" })),
            )
        }
    };
    match guard.redeem_pass(
        pass,
        authenticated_did,
        expected_campaign_id,
        approved_issuers,
        now_s,
    ) {
        Ok(RedemptionOutcome::Granted(receipt)) => (
            StatusCode::CREATED,
            Json(json!({ "status": "granted", "receipt": receipt })),
        ),
        Ok(RedemptionOutcome::AlreadyRedeemed(receipt)) => (
            StatusCode::OK,
            Json(json!({ "status": "already_redeemed", "receipt": receipt })),
        ),
        Err(FoundingGuildError::Forbidden(msg)) => {
            (StatusCode::FORBIDDEN, Json(json!({ "error": msg })))
        }
        Err(FoundingGuildError::Conflict(msg)) => {
            (StatusCode::CONFLICT, Json(json!({ "error": msg })))
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

pub struct FoundingGuildHttpState {
    pub sessions: Mutex<SessionStore>,
    pub store: Mutex<FoundingGuildStore>,
    pub campaign_id: Uuid,
    pub approved_issuers: Vec<String>,
}

async fn post_test_redeem(
    State(state): State<Arc<FoundingGuildHttpState>>,
    headers: HeaderMap,
    Json(req): Json<RedeemRequest>,
) -> impl IntoResponse {
    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let Some(token) = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Bearer session required" })),
        );
    };
    let principal = {
        let mut sessions = match state.sessions.lock() {
            Ok(s) => s,
            Err(_) => {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({ "error": "Session store unavailable" })),
                )
            }
        };
        match sessions.authenticate(token, now_s) {
            Ok(did) => did,
            Err(_) => {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({ "error": "Invalid or expired session" })),
                )
            }
        }
    };
    execute_redeem_http(
        &state.store,
        &principal,
        state.campaign_id,
        &state.approved_issuers,
        &req.pass,
        now_s,
    )
}

pub fn build_redeem_router(state: Arc<FoundingGuildHttpState>) -> Router {
    Router::new()
        .route("/api/founding-guild/redeem", post(post_test_redeem))
        .with_state(state)
}
