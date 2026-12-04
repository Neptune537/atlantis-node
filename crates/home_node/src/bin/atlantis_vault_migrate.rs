//! Run only while Atlantis is stopped; retains an encrypted legacy backup.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        return Err("usage: atlantis_vault_migrate DATA_DIR NODE_ID (set ATLANTIS_VAULT_MASTER_KEY_FILE to new 32+ byte credential)".into());
    }
    home_node::network_vault::NetworkKeyVault::migrate_legacy_to_secure(&args[1], &args[2])?;
    println!("Vault rekeyed; restricted encrypted legacy backup retained in {}", args[1]);
    Ok(())
}
