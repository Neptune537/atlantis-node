//! CLI for Kuroshio cross-router mesh bridge config (OFF-167).
//!
//! Generates `wg-quick` / boringtun-compatible `kuroshio0` configs without
//! creating a live interface. Private keys are read from env/file and never
//! printed except into the output conf file itself.

use atlantis_pi_services::kuroshio_mesh_bridge::{
    boringtun_suggested_argv, default_wg_conf_path, example_roster_for_tests,
    generate_wg_quick_config, write_wg_quick_file, MeshConfigRequest, MeshNodeRole, MeshPrivateKey,
    MeshRoster, MESH_IFACE, MESH_SUBNET_CIDR,
};
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

fn usage() -> &'static str {
    "kuroshio_mesh_bridge — OFF-167 WireGuard-compatible overlay helper\n\n\
     Usage:\n\
       kuroshio_mesh_bridge dry-run --role <olympus|screen_pi|seed_pi|rf_pi>\n\
       kuroshio_mesh_bridge gen-config --role <role> --out <path> [--roster <json>]\n\n\
     Private key: KUROSHIO_MESH_PRIVATE_KEY (base64) or KUROSHIO_MESH_PRIVATE_KEY_FILE.\n\
     dry-run validates + fingerprints without writing secrets to stdout.\n\
     gen-config writes a 0600 wg-quick file (never logs key material).\n"
}

fn load_private_key() -> Result<MeshPrivateKey, String> {
    if let Ok(path) = env::var("KUROSHIO_MESH_PRIVATE_KEY_FILE") {
        return MeshPrivateKey::load_file(std::path::Path::new(&path)).map_err(|e| e.to_string());
    }
    if let Ok(b64) = env::var("KUROSHIO_MESH_PRIVATE_KEY") {
        return MeshPrivateKey::from_base64(b64).map_err(|e| e.to_string());
    }
    Err(
        "set KUROSHIO_MESH_PRIVATE_KEY or KUROSHIO_MESH_PRIVATE_KEY_FILE (never commit keys)"
            .into(),
    )
}

fn load_roster(path: Option<&str>) -> Result<MeshRoster, String> {
    match path {
        None => Ok(example_roster_for_tests()),
        Some(p) => {
            let text = std::fs::read_to_string(p).map_err(|e| e.to_string())?;
            serde_json::from_str(&text).map_err(|e| e.to_string())
        }
    }
}

fn parse_role(args: &[String]) -> Result<MeshNodeRole, String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--role" {
            let v = args.get(i + 1).ok_or("--role needs a value")?;
            return MeshNodeRole::parse(v).ok_or_else(|| format!("unknown role '{v}'"));
        }
        i += 1;
    }
    Err("missing --role".into())
}

fn flag_value<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == name)
        .map(|w| w[1].as_str())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        eprint!("{}", usage());
        return ExitCode::SUCCESS;
    }

    let cmd = args[0].as_str();
    let rest = &args[1..];

    match cmd {
        "dry-run" => match dry_run(rest) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("dry-run failed: {e}");
                ExitCode::FAILURE
            }
        },
        "gen-config" => match gen_config(rest) {
            Ok(path) => {
                eprintln!(
                    "wrote {MESH_IFACE} config for {} (mode 0600); boringtun hint: {:?}",
                    path.display(),
                    boringtun_suggested_argv(MESH_IFACE, &path)
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("gen-config failed: {e}");
                ExitCode::FAILURE
            }
        },
        other => {
            eprintln!("unknown command '{other}'\n{}", usage());
            ExitCode::FAILURE
        }
    }
}

fn dry_run(args: &[String]) -> Result<(), String> {
    let role = parse_role(args)?;
    let roster = load_roster(flag_value(args, "--roster"))?;
    roster.validate().map_err(|e| e.to_string())?;
    let sk = load_private_key().unwrap_or_else(|_| {
        // Placeholder only for structural dry-run when no key is configured.
        MeshPrivateKey::from_base64("DryRunOnlyPrivateKeyPlaceholderDoNotDeploy==").expect("ok")
    });
    let cfg = generate_wg_quick_config(&MeshConfigRequest {
        local_role: role,
        private_key: &sk,
        roster: &roster,
        psk: None,
    })
    .map_err(|e| e.to_string())?;
    println!(
        "{{\"ok\":true,\"iface\":\"{}\",\"subnet\":\"{}\",\"role\":\"{}\",\"addr\":\"{}\",\"fingerprint\":\"{}\",\"live_iface\":false}}",
        cfg.iface,
        MESH_SUBNET_CIDR,
        role.as_str(),
        cfg.local_addr,
        cfg.public_fingerprint
    );
    Ok(())
}

fn gen_config(args: &[String]) -> Result<PathBuf, String> {
    let role = parse_role(args)?;
    let out = flag_value(args, "--out")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            default_wg_conf_path(
                &PathBuf::from(
                    env::var("ATLANTIS_DATA_DIR").unwrap_or_else(|_| "/tmp/kuroshio-mesh".into()),
                ),
                role,
            )
        });
    let roster = load_roster(flag_value(args, "--roster"))?;
    let sk = load_private_key()?;
    let cfg = generate_wg_quick_config(&MeshConfigRequest {
        local_role: role,
        private_key: &sk,
        roster: &roster,
        psk: None,
    })
    .map_err(|e| e.to_string())?;
    write_wg_quick_file(&out, &cfg).map_err(|e| e.to_string())?;
    Ok(out)
}
