//! Fail-closed staging of a signed binary-only release. Does not claim TPM attestation.
use atlantis_protocol::NodeReleaseManifest;
use sha2::{Digest, Sha256};
use std::path::Path;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 3 && args[1] == "--challenge" {
        let manifest: NodeReleaseManifest = serde_json::from_slice(&std::fs::read(&args[2])?)?;
        print!("{}", manifest.install_challenge());
        return Ok(());
    }
    if args.len() != 9 {
        return Err("usage: node_release_stage MANIFEST_JSON BINARY DEVICE_PROOF_HEX TRUSTED_ISSUER_DID OWNER_DID NODE_ID NODE_PUBKEY_HEX OUTPUT_BINARY".into());
    }
    let manifest: NodeReleaseManifest = serde_json::from_slice(&std::fs::read(&args[1])?)?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
    let arch = std::env::consts::ARCH;
    manifest.verify(&args[4], &args[5], &args[6], &args[7], arch, now)?;
    manifest.verify_device_proof(&args[3])?;
    if std::fs::metadata(&args[2])?.len() > 512 * 1024 * 1024 {
        return Err("release exceeds 512 MiB limit".into());
    }
    let input = std::fs::read(&args[2])?;
    let digest = format!("{:x}", Sha256::digest(&input));
    if digest != manifest.binary_sha256_hex.to_ascii_lowercase() {
        return Err("binary SHA-256 does not match signed release".into());
    }
    let output = Path::new(&args[8]);
    let parent = output.parent().ok_or("output path has no parent")?;
    std::fs::create_dir_all(parent)?;
    let temporary = output.with_extension(format!("{}.partial", uuid::Uuid::new_v4()));
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(&temporary)?;
    file.write_all(&input)?;
    file.sync_all()?;
    drop(file);
    #[cfg(unix)] {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o700))?;
    }
    std::fs::rename(&temporary, output)?;
    println!("staged signed Atlantis binary for {} at {}", manifest.node_id, output.display());
    Ok(())
}
