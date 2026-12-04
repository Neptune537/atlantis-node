//! Fetch an owner-approved binary, then activate it from a boot-time service.
use atlantis_protocol::NodeReleaseManifest;
use home_node::sessions::{ApprovedNodeUpdate, NodeContactProof};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use ed25519_dalek::Signer;
use ring::rand::{SecureRandom, SystemRandom};

#[derive(serde::Serialize, serde::Deserialize)]
struct UpdateQueue { update: ApprovedNodeUpdate, candidate: PathBuf }

fn verify_binary(path: &Path, manifest: &NodeReleaseManifest) -> Result<(), Box<dyn std::error::Error>> {
    let bytes = std::fs::read(path)?;
    if format!("{:x}", Sha256::digest(&bytes)) != manifest.binary_sha256_hex.to_ascii_lowercase() {
        return Err("candidate digest does not match signed manifest".into());
    }
    Ok(())
}

fn write_restricted(path: &Path, bytes: &[u8], executable: bool) -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;
    let temporary = path.with_extension(format!("{}.tmp", uuid::Uuid::new_v4()));
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(&temporary)?;
    #[cfg(unix)] {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(if executable { 0o700 } else { 0o600 }))?;
    }
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&temporary, path)?;
    Ok(())
}

fn verify_update(update: &ApprovedNodeUpdate, issuer: &str, owner: &str,
    node: &str, pubkey: &str, now: u64) -> Result<(), Box<dyn std::error::Error>> {
    update.manifest.verify(issuer, owner, node, pubkey, std::env::consts::ARCH, now)?;
    let url = reqwest::Url::parse(&update.binary_url)?;
    if url.scheme() != "https" || url.host_str() != Some("tr7n7t7.com")
        || url.port().is_some() || !url.path().starts_with("/releases/")
        || url.query().is_some() || url.fragment().is_some()
        || !url.username().is_empty() || url.password().is_some() {
        return Err("release URL is outside the pinned origin".into());
    }
    Ok(())
}

async fn fetch(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    if args.len() != 9 {
        return Err("usage: node_update_agent fetch API_ORIGIN PROOF_JSON ISSUER_DID OWNER_DID NODE_ID NODE_PUBKEY_HEX STATE_DIR".into());
    }
    let origin = reqwest::Url::parse(&args[2])?;
    let host = origin.host_str().ok_or("API origin has no host")?;
    if origin.scheme() != "https" || !(host == "tr7n7t7.com" || host.ends_with(".tr7n7t7.com"))
        || origin.port().is_some() || origin.path() != "/"
        || origin.query().is_some() || origin.fragment().is_some() { return Err("API origin must be an HTTPS origin".into()); }
    let proof: NodeContactProof = serde_json::from_slice(&std::fs::read(&args[3])?)?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
    proof.verify(now)?;
    if proof.node_id != args[6] || proof.node_pubkey_hex != args[7] {
        return Err("poll proof does not match this node".into());
    }
    let client = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(90)).build()?;
    let poll_url = origin.join("/api/node/update/poll")?;
    let poll_bytes = client.post(poll_url).header("Content-Type", "application/json")
        .body(serde_json::to_vec(&proof)?).send().await?.error_for_status()?.bytes().await?;
    let response: serde_json::Value = serde_json::from_slice(&poll_bytes)?;
    let Some(raw_update) = response.get("update").filter(|v| !v.is_null()) else {
        println!("no approved update for this node");
        return Ok(());
    };
    let update: ApprovedNodeUpdate = serde_json::from_value(raw_update.clone())?;
    verify_update(&update, &args[4], &args[5], &args[6], &args[7], now)?;
    let dir = Path::new(&args[8]);
    std::fs::create_dir_all(dir)?;
    let mut response = client.get(&update.binary_url).send().await?.error_for_status()?;
    if response.content_length().is_some_and(|n| n > 512 * 1024 * 1024) { return Err("release exceeds size limit".into()); }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if bytes.len() + chunk.len() > 512 * 1024 * 1024 { return Err("release exceeds size limit".into()); }
        bytes.extend_from_slice(&chunk);
    }
    if format!("{:x}", Sha256::digest(&bytes)) != update.manifest.binary_sha256_hex.to_ascii_lowercase() {
        return Err("downloaded binary digest mismatch".into());
    }
    let candidate = dir.join(format!("candidate-{}", update.manifest.binary_sha256_hex.to_ascii_lowercase()));
    write_restricted(&candidate, &bytes, true)?;
    let queue = UpdateQueue { update, candidate };
    write_restricted(&dir.join("pending-update.json"), &serde_json::to_vec(&queue)?, false)?;
    println!("verified update staged for next boot");
    Ok(())
}

fn activate(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    if args.len() != 8 {
        return Err("usage: node_update_agent activate STATE_DIR ACTIVE_BINARY ISSUER_DID OWNER_DID NODE_ID NODE_PUBKEY_HEX".into());
    }
    let queue_path = Path::new(&args[2]).join("pending-update.json");
    if !queue_path.exists() { return Ok(()); }
    let queue: UpdateQueue = serde_json::from_slice(&std::fs::read(&queue_path)?)?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
    verify_update(&queue.update, &args[4], &args[5], &args[6], &args[7], now)?;
    let expected = Path::new(&args[2]).join(format!("candidate-{}", queue.update.manifest.binary_sha256_hex.to_ascii_lowercase()));
    if queue.candidate != expected { return Err("candidate path mismatch".into()); }
    verify_binary(&queue.candidate, &queue.update.manifest)?;
    let active = Path::new(&args[3]);
    let previous = active.with_extension("previous");
    if previous.exists() { std::fs::remove_file(&previous)?; }
    if active.exists() { std::fs::rename(active, &previous)?; }
    if let Err(error) = std::fs::rename(&queue.candidate, active) {
        if previous.exists() { let _ = std::fs::rename(&previous, active); }
        return Err(error.into());
    }
    std::fs::remove_file(queue_path)?;
    println!("activated signed update for {}", queue.update.manifest.node_id);
    Ok(())
}

fn make_proof(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    if args.len() != 5 {
        return Err("usage: node_update_agent make-proof NODE_SEED_FILE NODE_ID OUTPUT_PROOF_JSON".into());
    }
    #[cfg(unix)] {
        use std::os::unix::fs::PermissionsExt;
        if std::fs::metadata(&args[2])?.permissions().mode() & 0o077 != 0 {
            return Err("node signing seed must be owner-only".into());
        }
    }
    let seed_bytes = std::fs::read(&args[2])?;
    let seed: [u8; 32] = seed_bytes.try_into().map_err(|_| "node seed must be exactly 32 raw bytes")?;
    let node = atlantis_protocol::PearlEnclaveIdentity::from_seed(seed);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
    let mut nonce = [0u8; 32];
    SystemRandom::new().fill(&mut nonce).map_err(|_| "random generator unavailable")?;
    let mut proof = NodeContactProof { node_id: args[3].clone(),
        node_pubkey_hex: node.did().trim_start_matches("did:atlantis:").into(),
        nonce_hex: atlantis_protocol::bytes_to_hex(&nonce), timestamp_s: now,
        signature_hex: String::new() };
    proof.signature_hex = atlantis_protocol::bytes_to_hex(
        &node.signing_key().sign(proof.signing_message().as_bytes()).to_bytes());
    proof.verify(now)?;
    let output = Path::new(&args[4]);
    if let Some(parent) = output.parent() { std::fs::create_dir_all(parent)?; }
    write_restricted(output, &serde_json::to_vec(&proof)?, false)?;
    println!("created fresh node poll proof for {}", proof.node_id);
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("fetch") => fetch(&args).await,
        Some("activate") => activate(&args),
        Some("make-proof") => make_proof(&args),
        _ => Err("usage: node_update_agent fetch|activate ...".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn next_boot_activation_preserves_previous_binary() {
        let issuer = atlantis_protocol::PearlEnclaveIdentity::from_seed([13; 32]);
        let node = atlantis_protocol::PearlEnclaveIdentity::from_seed([14; 32]);
        let pubkey = node.did().trim_start_matches("did:atlantis:").to_string();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let manifest = NodeReleaseManifest::issue(&issuer, "owner".into(), "pi-1".into(),
            pubkey.clone(), std::env::consts::ARCH.into(), "1.1".into(),
            format!("{:x}", Sha256::digest(b"new binary")), now + 600).unwrap();
        let dir = std::env::temp_dir().join(format!("node-update-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let candidate = dir.join(format!("candidate-{}", manifest.binary_sha256_hex));
        let active = dir.join("atlantis-node");
        std::fs::write(&candidate, b"new binary").unwrap();
        std::fs::write(&active, b"old binary").unwrap();
        let queue = UpdateQueue { update: ApprovedNodeUpdate { manifest,
            binary_url: "https://tr7n7t7.com/releases/atlantis-node".into(), approved_at_s: now }, candidate };
        std::fs::write(dir.join("pending-update.json"), serde_json::to_vec(&queue).unwrap()).unwrap();
        let args = vec!["node_update_agent".into(), "activate".into(), dir.display().to_string(),
            active.display().to_string(), issuer.did().into(), "owner".into(), "pi-1".into(), pubkey];
        activate(&args).unwrap();
        assert_eq!(std::fs::read(&active).unwrap(), b"new binary");
        assert_eq!(std::fs::read(active.with_extension("previous")).unwrap(), b"old binary");
        assert!(!dir.join("pending-update.json").exists());
        let _ = std::fs::remove_dir_all(dir);
    }
}
