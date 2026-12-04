//! # WebRTC State Synchronization & Signaling Handler (`webrtc_sync.rs`)
//!
//! Provides WebRTC DataChannel session negotiation, STUN/TURN configuration,
//! and 60Hz tick state reconciliation for peer-to-peer multiplayer matches in HeavenlyBound.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use ed25519_dalek::{Signature, Signer, Verifier};
use crate::{ClubGraduationCertificate, PearlEnclaveIdentity};

/// Signaling payload exchanged via the Club Home Node broker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignalingEnvelope {
    pub room_id: String,
    pub sender_did: String,
    pub session_token: String,
    pub payload: SignalingPayload,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum SignalingPayload {
    Offer { sdp: String },
    Answer { sdp: String },
    IceCandidate {
        candidate: String,
        sdp_mid: Option<String>,
        sdp_mline_index: Option<u32>,
    },
    PeerJoined { peer_did: String },
    PeerLeft { peer_did: String },
}

/// Proof that the same graduated node controls discovery and the WebRTC endpoint.
/// Transport hints (BLE/Wi-Fi) never grant admission by themselves.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PearlRtcBinding {
    pub certificate: ClubGraduationCertificate,
    pub room_id: String,
    pub nonce_hex: String,
    pub dtls_fingerprint: String,
    pub expires_at_s: u64,
    pub signature_hex: String,
}

impl PearlRtcBinding {
    fn message(&self) -> String {
        format!("PEARL-RTC-V1:{}:{}:{}:{}:{}", self.certificate.node_did,
            self.room_id, self.nonce_hex, self.dtls_fingerprint, self.expires_at_s)
    }

    pub fn issue(identity: &PearlEnclaveIdentity, certificate: ClubGraduationCertificate,
        room_id: String, nonce_hex: String, dtls_fingerprint: String, expires_at_s: u64) -> Result<Self, String> {
        if identity.did() != certificate.node_did { return Err("identity does not match certificate".into()); }
        let mut binding = Self { certificate, room_id, nonce_hex, dtls_fingerprint, expires_at_s, signature_hex: String::new() };
        binding.signature_hex = hex_encode(&identity.signing_key().sign(binding.message().as_bytes()).to_bytes());
        Ok(binding)
    }

    /// `expected_nonce` must be a fresh, single-use challenge tracked by the caller.
    pub fn verify(&self, trusted_club_dids: &[String], expected_room: &str,
        expected_nonce: &str, expected_fingerprint: &str, now_s: u64) -> Result<(), String> {
        if !trusted_club_dids.contains(&self.certificate.club_did) { return Err("untrusted club".into()); }
        self.certificate.verify().map_err(|e| e.to_string())?;
        if !self.certificate.roles.iter().any(|role| role == "rtc") { return Err("certificate lacks rtc role".into()); }
        if now_s < self.certificate.issued_at_s || now_s >= self.certificate.expires_at_s
            || now_s >= self.expires_at_s || self.expires_at_s > self.certificate.expires_at_s {
            return Err("expired or not yet valid certificate/session".into());
        }
        if self.room_id != expected_room || self.nonce_hex != expected_nonce
            || self.dtls_fingerprint != expected_fingerprint || self.room_id.is_empty()
            || self.nonce_hex.len() < 32 || !self.nonce_hex.bytes().all(|b| b.is_ascii_hexdigit())
            || !valid_fingerprint(&self.dtls_fingerprint) {
            return Err("session challenge or DTLS fingerprint mismatch".into());
        }
        let key = PearlEnclaveIdentity::verifying_key_from_did(&self.certificate.node_did)
            .map_err(|e| e.to_string())?;
        let raw = hex_decode(&self.signature_hex)?;
        let sig = Signature::from_slice(&raw).map_err(|e| e.to_string())?;
        key.verify(self.message().as_bytes(), &sig).map_err(|e| e.to_string())
    }
}

fn valid_fingerprint(value: &str) -> bool {
    let Some(hex) = value.strip_prefix("sha-256 ") else { return false; };
    let parts: Vec<&str> = hex.split(':').collect();
    parts.len() == 32 && parts.iter().all(|part| part.len() == 2 && part.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn hex_encode(bytes: &[u8]) -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() }
fn hex_decode(value: &str) -> Result<Vec<u8>, String> {
    if value.len() % 2 != 0 { return Err("invalid signature hex".into()); }
    (0..value.len()).step_by(2).map(|i| u8::from_str_radix(&value[i..i+2], 16).map_err(|e| e.to_string())).collect()
}

/// STUN/TURN server configuration for NAT traversal.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RtcIceServerConfig {
    pub urls: Vec<String>,
    pub username: Option<String>,
    pub credential: Option<String>,
}

impl Default for RtcIceServerConfig {
    fn default() -> Self {
        Self {
            urls: vec![
                "stun:stun.l.google.com:19302".to_string(),
                "stun:relay.atlantis.mesh:3478".to_string(),
            ],
            username: None,
            credential: None,
        }
    }
}

/// A 60Hz multiplayer snapshot frame transmitted over the "kuroshio-sync" unreliable channel.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotFrame {
    pub tick_id: u64,
    pub timestamp_ms: u64,
    pub sender_did: String,
    pub entity_deltas: Vec<EntityStateDelta>,
    pub input_ack: u64,
    pub state_hash: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntityStateDelta {
    pub entity_id: u32,
    pub position_ecef: [f32; 3], // Camera-relative offset
    pub velocity: [f32; 3],
    pub yaw_pitch_roll: [f32; 3],
    pub health: f32,
    pub shield: f32,
    pub flags: u32,
}

/// Reliable command sent over the "kuroshio-reliable" channel.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReliableGameAction {
    pub action_id: u64,
    pub target_tick: u64,
    pub sender_did: String,
    pub action_type: ReliableActionType,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ReliableActionType {
    PlayCard { card_id: String, target_sector_z: f32 },
    DeployStructure { structure_type: String, grid_coord: [i32; 2] },
    TriggerSacrifice { slot_index: u8, target_mana_pool: u32 },
    EquipItem { slot_index: u8, item_id: String },
}

/// Client-side 60Hz state reconciler with an 8-frame rollback ring.
pub struct StateReconciler {
    pub max_rollback_frames: usize,
    pub history_ring: BTreeMap<u64, SnapshotFrame>,
    pub current_tick: u64,
    pub last_acked_tick: u64,
}

impl StateReconciler {
    pub const DEFAULT_MAX_ROLLBACK: usize = 8; // 133ms at 60Hz

    pub fn new() -> Self {
        Self {
            max_rollback_frames: Self::DEFAULT_MAX_ROLLBACK,
            history_ring: BTreeMap::new(),
            current_tick: 0,
            last_acked_tick: 0,
        }
    }

    /// Ingests a remote frame and determines if physics rollback is required.
    pub fn ingest_remote_snapshot(&mut self, remote_frame: SnapshotFrame) -> ReconciliationResult {
        let tick = remote_frame.tick_id;
        self.history_ring.insert(tick, remote_frame.clone());

        // Trim history older than max rollback
        if tick > self.max_rollback_frames as u64 {
            let cutoff = tick - self.max_rollback_frames as u64;
            self.history_ring.retain(|&k, _| k >= cutoff);
        }

        if tick < self.current_tick {
            let frames_behind = self.current_tick - tick;
            if frames_behind <= self.max_rollback_frames as u64 {
                ReconciliationResult::RollbackAndReplay {
                    from_tick: tick,
                    target_tick: self.current_tick,
                }
            } else {
                // Drift is too high; hard snap to authoritative state
                ReconciliationResult::HardSnapToState {
                    authoritative_snapshot: remote_frame,
                }
            }
        } else {
            self.last_acked_tick = remote_frame.input_ack;
            ReconciliationResult::InterpolateSmooth
        }
    }
}

pub enum ReconciliationResult {
    InterpolateSmooth,
    RollbackAndReplay { from_tick: u64, target_tick: u64 },
    HardSnapToState { authoritative_snapshot: SnapshotFrame },
}

#[cfg(test)]
mod binding_tests {
    use super::*;

    #[test]
    fn foreign_node_needs_trusted_club_and_matching_transport() {
        let club = PearlEnclaveIdentity::from_seed([1; 32]);
        let guest = PearlEnclaveIdentity::from_seed([2; 32]);
        let cert = ClubGraduationCertificate::issue(&club, guest.did(), "guest-club", vec!["rtc".into()], 100, 300).unwrap();
        let fingerprint = format!("sha-256 {}", vec!["AA"; 32].join(":"));
        let binding = PearlRtcBinding::issue(&guest, cert, "room".into(), "a".repeat(32), fingerprint.clone(), 200).unwrap();
        let trusted = vec![club.did().to_owned()];
        assert!(binding.verify(&trusted, "room", &"a".repeat(32), &fingerprint, 150).is_ok());
        assert!(binding.verify(&[], "room", &"a".repeat(32), &fingerprint, 150).is_err());
        assert!(binding.verify(&trusted, "room", &"a".repeat(32), "sha-256 wrong", 150).is_err());
        assert!(binding.verify(&trusted, "room", &"a".repeat(32), &fingerprint, 201).is_err());
    }
}
