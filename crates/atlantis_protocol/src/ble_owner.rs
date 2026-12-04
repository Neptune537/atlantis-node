//! Signed owner approval carried over an authenticated local Bluetooth session.
//! A BLE MAC address or RSSI is never proof of owner identity.
use crate::{bytes_to_hex, hex_to_bytes, PearlEnclaveIdentity};
use ed25519_dalek::{Signature, Signer, Verifier};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BleOwnerChallenge {
    pub owner_did: String,
    pub node_id: String,
    pub action_digest_hex: String,
    pub nonce_hex: String,
    pub expires_at_s: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BleOwnerApproval {
    pub challenge: BleOwnerChallenge,
    pub owner_device_pubkey_hex: String,
    pub signature_hex: String,
}

impl BleOwnerChallenge {
    pub fn signing_message(&self) -> String {
        format!("ATLANTIS-BLE-OWNER-V1\n{}\n{}\n{}\n{}\n{}",
            self.owner_did, self.node_id, self.action_digest_hex, self.nonce_hex, self.expires_at_s)
    }

    pub fn validate(&self, now_s: u64) -> Result<(), String> {
        let hex = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit());
        if self.owner_did.is_empty() || self.owner_did.len() > 128
            || self.owner_did.bytes().any(|b| b.is_ascii_control())
            || self.node_id.is_empty() || self.node_id.len() > 96
            || self.node_id.bytes().any(|b| b.is_ascii_control())
            || !hex(&self.action_digest_hex, 64) || !hex(&self.nonce_hex, 64)
            || now_s >= self.expires_at_s || self.expires_at_s - now_s > 120 {
            return Err("invalid or expired BLE owner challenge".into());
        }
        Ok(())
    }
}

impl BleOwnerApproval {
    pub fn sign(challenge: BleOwnerChallenge, device: &PearlEnclaveIdentity) -> Self {
        let signature_hex = bytes_to_hex(&device.signing_key().sign(challenge.signing_message().as_bytes()).to_bytes());
        Self { challenge, owner_device_pubkey_hex: device.did().trim_start_matches("did:atlantis:").into(), signature_hex }
    }

    /// Caller must have observed an authenticated local BLE connection and consume
    /// the challenge nonce atomically; proof bytes alone do not establish proximity.
    pub fn verify(&self, enrolled_pubkey_hex: &str, expected_owner: &str,
        expected_node: &str, expected_action_digest: &str, expected_nonce: &str,
        observed_authenticated_ble: bool, now_s: u64) -> Result<(), String> {
        self.challenge.validate(now_s)?;
        if !observed_authenticated_ble || self.owner_device_pubkey_hex != enrolled_pubkey_hex
            || self.challenge.owner_did != expected_owner || self.challenge.node_id != expected_node
            || self.challenge.action_digest_hex != expected_action_digest
            || self.challenge.nonce_hex != expected_nonce {
            return Err("BLE owner identity or action mismatch".into());
        }
        let did = format!("did:atlantis:{}", self.owner_device_pubkey_hex);
        let key = PearlEnclaveIdentity::verifying_key_from_did(&did).map_err(|e| e.to_string())?;
        let sig = Signature::from_slice(&hex_to_bytes(&self.signature_hex).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        key.verify(self.challenge.signing_message().as_bytes(), &sig).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bluetooth_presence_without_owner_signature_cannot_approve() {
        let owner_phone = PearlEnclaveIdentity::from_seed([3; 32]);
        let challenge = BleOwnerChallenge { owner_did: "owner".into(), node_id: "pi-1".into(),
            action_digest_hex: "a".repeat(64), nonce_hex: "b".repeat(64), expires_at_s: 150 };
        let approval = BleOwnerApproval::sign(challenge, &owner_phone);
        let key = approval.owner_device_pubkey_hex.clone();
        assert!(approval.verify(&key, "owner", "pi-1", &"a".repeat(64), &"b".repeat(64), true, 100).is_ok());
        assert!(approval.verify(&key, "owner", "pi-1", &"a".repeat(64), &"b".repeat(64), false, 100).is_err());
        assert!(approval.verify(&key, "owner", "pi-2", &"a".repeat(64), &"b".repeat(64), true, 100).is_err());
        assert!(approval.verify(&key, "owner", "pi-1", &"a".repeat(64), &"b".repeat(64), true, 151).is_err());
    }
}
