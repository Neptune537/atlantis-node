//! Offline release signing: run only on the issuer machine, never on target nodes.
use atlantis_protocol::{NodeReleaseManifest, PearlEnclaveIdentity};
use sha2::{Digest, Sha256};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 10 {
        return Err("usage: node_release_sign ISSUER_SEED_FILE OWNER_DID NODE_ID NODE_PUBKEY_HEX ARCH VERSION BINARY EXPIRES_EPOCH_S OUTPUT_MANIFEST".into());
    }
    #[cfg(unix)] {
        use std::os::unix::fs::PermissionsExt;
        if std::fs::metadata(&args[1])?.permissions().mode() & 0o077 != 0 {
            return Err("issuer seed file must be owner-only".into());
        }
    }
    let seed_bytes = std::fs::read(&args[1])?;
    let seed: [u8; 32] = seed_bytes.try_into().map_err(|_| "issuer seed file must be exactly 32 raw bytes")?;
    let issuer = PearlEnclaveIdentity::from_seed(seed);
    if std::fs::metadata(&args[7])?.len() > 512 * 1024 * 1024 {
        return Err("release exceeds 512 MiB limit".into());
    }
    let binary = std::fs::read(&args[7])?;
    let digest = format!("{:x}", Sha256::digest(&binary));
    let expiry: u64 = args[8].parse()?;
    let manifest = NodeReleaseManifest::issue(&issuer, args[2].clone(), args[3].clone(),
        args[4].clone(), args[5].clone(), args[6].clone(), digest, expiry)?;
    let bytes = serde_json::to_vec_pretty(&manifest)?;
    std::fs::write(&args[9], bytes)?;
    println!("signed release {} for {} with issuer {}", manifest.version, manifest.node_id, manifest.issuer_did);
    Ok(())
}
