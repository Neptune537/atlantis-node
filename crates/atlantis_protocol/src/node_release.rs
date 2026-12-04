//! Signed binary-only Atlantis releases scoped to a claimed node key.
use crate::{bytes_to_hex, hex_to_bytes, PearlEnclaveIdentity};
use ed25519_dalek::{Signature, Signer, Verifier};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeReleaseManifest {
    pub owner_did: String,
    pub node_id: String,
    pub node_pubkey_hex: String,
    pub target_arch: String,
    pub version: String,
    pub binary_sha256_hex: String,
    pub expires_at_s: u64,
    pub issuer_did: String,
    pub signature_hex: String,
}

impl NodeReleaseManifest {
    fn message(&self) -> String {
        format!("ATLANTIS-NODE-RELEASE-V1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            self.owner_did, self.node_id, self.node_pubkey_hex, self.target_arch,
            self.version, self.binary_sha256_hex, self.expires_at_s, self.issuer_did)
    }

    pub fn issue(issuer: &PearlEnclaveIdentity, owner_did: String, node_id: String,
        node_pubkey_hex: String, target_arch: String, version: String,
        binary_sha256_hex: String, expires_at_s: u64) -> Result<Self, String> {
        let mut manifest = Self { owner_did, node_id, node_pubkey_hex, target_arch,
            version, binary_sha256_hex, expires_at_s, issuer_did: issuer.did().into(), signature_hex: String::new() };
        manifest.validate()?;
        manifest.signature_hex = bytes_to_hex(&issuer.signing_key().sign(manifest.message().as_bytes()).to_bytes());
        Ok(manifest)
    }

    pub fn verify(&self, trusted_issuer: &str, owner: &str, node: &str,
        node_pubkey: &str, arch: &str, now_s: u64) -> Result<(), String> {
        self.validate()?;
        if self.issuer_did != trusted_issuer || self.owner_did != owner
            || self.node_id != node || self.node_pubkey_hex != node_pubkey
            || self.target_arch != arch || now_s >= self.expires_at_s {
            return Err("release does not match trusted issuer, device, architecture, or time".into());
        }
        let key = PearlEnclaveIdentity::verifying_key_from_did(&self.issuer_did).map_err(|e| e.to_string())?;
        let sig = Signature::from_slice(&hex_to_bytes(&self.signature_hex).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        key.verify(self.message().as_bytes(), &sig).map_err(|e| e.to_string())
    }

    /// Device signs this message with the key already claimed by the owner account.
    pub fn install_challenge(&self) -> String {
        format!("ATLANTIS-INSTALL-V1\n{}\n{}\n{}\n{}", self.owner_did,
            self.node_id, self.binary_sha256_hex, self.signature_hex)
    }

    pub fn verify_device_proof(&self, signature_hex: &str) -> Result<(), String> {
        let did = format!("did:atlantis:{}", self.node_pubkey_hex);
        let key = PearlEnclaveIdentity::verifying_key_from_did(&did).map_err(|e| e.to_string())?;
        let sig = Signature::from_slice(&hex_to_bytes(signature_hex).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        key.verify(self.install_challenge().as_bytes(), &sig).map_err(|e| e.to_string())
    }

    fn validate(&self) -> Result<(), String> {
        let hex64 = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
        let safe = |s: &str, max: usize| !s.is_empty() && s.len() <= max
            && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b));
        if !safe(&self.owner_did, 128) || !safe(&self.node_id, 96)
            || !hex64(&self.node_pubkey_hex) || !hex64(&self.binary_sha256_hex)
            || !matches!(self.target_arch.as_str(), "aarch64" | "x86_64")
            || !safe(&self.version, 64) {
            return Err("invalid node release fields".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn release_requires_issuer_device_and_exact_binary() {
        let issuer = PearlEnclaveIdentity::from_seed([9; 32]);
        let device = PearlEnclaveIdentity::from_seed([8; 32]);
        let pubkey = device.did().trim_start_matches("did:atlantis:").to_string();
        let manifest = NodeReleaseManifest::issue(&issuer, "owner".into(), "pi-1".into(),
            pubkey.clone(), "aarch64".into(), "1.0.0".into(), "a".repeat(64), 200).unwrap();
        let proof = bytes_to_hex(&device.signing_key().sign(manifest.install_challenge().as_bytes()).to_bytes());
        assert!(manifest.verify(issuer.did(), "owner", "pi-1", &pubkey, "aarch64", 100).is_ok());
        assert!(manifest.verify_device_proof(&proof).is_ok());
        assert!(manifest.verify(issuer.did(), "owner", "pi-2", &pubkey, "aarch64", 100).is_err());
        let mut changed = manifest;
        changed.binary_sha256_hex = "b".repeat(64);
        assert!(changed.verify(issuer.did(), "owner", "pi-1", &pubkey, "aarch64", 100).is_err());
    }
}
