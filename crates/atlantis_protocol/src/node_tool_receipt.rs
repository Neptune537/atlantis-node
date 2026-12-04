//! Owner-scoped, device-bound tool distribution receipts.
use crate::{bytes_to_hex, hex_to_bytes, PearlEnclaveIdentity};
use ed25519_dalek::{Signature, Signer, Verifier};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolArtifact {
    pub tool_id: String,
    pub version: String,
    pub download_url: String,
    pub sha256_hex: String,
    pub harness_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeToolReceipt {
    pub owner_did: String,
    pub node_id: String,
    pub node_pubkey_hex: String,
    pub issuer_did: String,
    pub issued_at_s: u64,
    pub expires_at_s: u64,
    pub artifacts: Vec<ToolArtifact>,
    pub signature_hex: String,
}

impl NodeToolReceipt {
    fn signed_bytes(&self) -> Result<Vec<u8>, String> {
        serde_json::to_vec(&(
            "NODE-TOOL-RECEIPT-V1", &self.owner_did, &self.node_id,
            &self.node_pubkey_hex, &self.issuer_did, self.issued_at_s,
            self.expires_at_s, &self.artifacts,
        )).map_err(|e| e.to_string())
    }

    pub fn issue(issuer: &PearlEnclaveIdentity, owner_did: String, node_id: String,
        node_pubkey_hex: String, issued_at_s: u64, expires_at_s: u64,
        artifacts: Vec<ToolArtifact>) -> Result<Self, String> {
        let mut receipt = Self { owner_did, node_id, node_pubkey_hex,
            issuer_did: issuer.did().into(), issued_at_s, expires_at_s,
            artifacts, signature_hex: String::new() };
        receipt.validate_fields()?;
        receipt.signature_hex = bytes_to_hex(&issuer.signing_key().sign(&receipt.signed_bytes()?).to_bytes());
        Ok(receipt)
    }

    /// Verify against both the node's locally held key and the issuer pinned by the device.
    /// The caller must also check this receipt against the current server-side claim/revocation state.
    pub fn verify(&self, expected_owner: &str, expected_node: &str,
        local_pubkey_hex: &str, trusted_issuer_did: &str, now_s: u64) -> Result<(), String> {
        self.validate_fields()?;
        if self.owner_did != expected_owner || self.node_id != expected_node
            || self.node_pubkey_hex != local_pubkey_hex || self.issuer_did != trusted_issuer_did {
            return Err("receipt identity or device mismatch".into());
        }
        if now_s < self.issued_at_s || now_s >= self.expires_at_s {
            return Err("receipt outside validity window".into());
        }
        let key = PearlEnclaveIdentity::verifying_key_from_did(&self.issuer_did).map_err(|e| e.to_string())?;
        let signature = Signature::from_slice(&hex_to_bytes(&self.signature_hex).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        key.verify(&self.signed_bytes()?, &signature).map_err(|e| e.to_string())
    }

    fn validate_fields(&self) -> Result<(), String> {
        if self.owner_did.is_empty() || self.node_id.is_empty() || self.node_id.len() > 96
            || self.expires_at_s <= self.issued_at_s || self.expires_at_s - self.issued_at_s > 86400
            || self.artifacts.len() > 32 || self.artifacts.is_empty()
            || self.node_pubkey_hex.len() != 64 || !hex_only(&self.node_pubkey_hex) {
            return Err("invalid receipt fields".into());
        }
        let mut ids = std::collections::HashSet::new();
        for artifact in &self.artifacts {
            if !safe_id(&artifact.tool_id, 100) || !safe_id(&artifact.version, 64)
                || !safe_id(&artifact.harness_id, 100)
                || !ids.insert(&artifact.tool_id)
                || artifact.sha256_hex.len() != 64 || !hex_only(&artifact.sha256_hex)
                || !artifact.download_url.starts_with("https://tr7n7t7.com/tools/")
                || artifact.download_url.len() > 512
                || artifact.download_url.bytes().any(|b| b.is_ascii_whitespace() || b == b'#' || b == b'?' || b == b'\\') {
                return Err("invalid or unpinned tool artifact".into());
            }
        }
        Ok(())
    }
}

fn hex_only(s: &str) -> bool { s.bytes().all(|b| b.is_ascii_hexdigit()) }
fn safe_id(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && s != "." && s != ".."
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn receipt_rejects_other_device_and_tampering() {
        let issuer = PearlEnclaveIdentity::from_seed([7; 32]);
        let artifact = ToolArtifact { tool_id: "diagnostics".into(), version: "1.0".into(),
            download_url: "https://tr7n7t7.com/tools/diagnostics/1.0.tar.zst".into(),
            sha256_hex: "a".repeat(64), harness_id: "sebastian".into() };
        let receipt = NodeToolReceipt::issue(&issuer, "owner".into(), "pi-1".into(),
            "b".repeat(64), 100, 200, vec![artifact]).unwrap();
        assert!(receipt.verify("owner", "pi-1", &"b".repeat(64), issuer.did(), 150).is_ok());
        assert!(receipt.verify("owner", "pi-2", &"b".repeat(64), issuer.did(), 150).is_err());
        let mut changed = receipt.clone();
        changed.artifacts[0].sha256_hex = "c".repeat(64);
        assert!(changed.verify("owner", "pi-1", &"b".repeat(64), issuer.did(), 150).is_err());
        changed.artifacts[0].download_url = "https://evil.example/tools/x".into();
        assert!(changed.verify("owner", "pi-1", &"b".repeat(64), issuer.did(), 150).is_err());
    }
}
