//! Stages owner-approved tool artifacts on the claimed device after receipt verification.
use atlantis_protocol::NodeToolReceipt;
use sha2::{Digest, Sha256};
use std::path::PathBuf;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 7 {
        return Err("usage: node_tool_sync RECEIPT_JSON OWNER_DID NODE_ID LOCAL_PUBKEY_HEX TRUSTED_ISSUER_DID STAGING_DIR".into());
    }
    let receipt: NodeToolReceipt = serde_json::from_slice(&std::fs::read(&args[1])?)?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
    receipt.verify(&args[2], &args[3], &args[4], &args[5], now)?;
    let staging = PathBuf::from(&args[6]);
    std::fs::create_dir_all(&staging)?;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(30))
        .build()?;
    for artifact in &receipt.artifacts {
        let mut response = client.get(&artifact.download_url).send().await?.error_for_status()?;
        if response.content_length().is_some_and(|size| size > 128 * 1024 * 1024) {
            return Err("tool artifact exceeds 128 MiB limit".into());
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if bytes.len() + chunk.len() > 128 * 1024 * 1024 { return Err("tool artifact exceeds 128 MiB limit".into()); }
            bytes.extend_from_slice(&chunk);
        }
        let digest = format!("{:x}", Sha256::digest(&bytes));
        if digest != artifact.sha256_hex.to_ascii_lowercase() { return Err("tool artifact digest mismatch".into()); }
        let destination = staging.join(format!("{}-{}-{}.artifact", artifact.harness_id, artifact.tool_id, artifact.version));
        let temporary = staging.join(format!(".{}-{}-{}.partial", artifact.harness_id, artifact.tool_id, artifact.version));
        std::fs::write(&temporary, &bytes)?;
        std::fs::rename(&temporary, &destination)?;
        println!("staged {} for harness {}: {}", artifact.tool_id, artifact.harness_id, destination.display());
    }
    Ok(())
}
