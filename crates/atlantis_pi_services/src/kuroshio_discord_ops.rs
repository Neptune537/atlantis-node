//! Kuroshio free Discord bot dispatch (Team 7 / tr7n7t7 guild).
//!
//! Main current: bot token + guild channel posts / DM. Webhook is a drift-lane
//! fallback only. Never depends on Nitro, Server Boosts, or paid Discord apps.

use serde_json::{json, Value};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

const API: &str = "https://discord.com/api/v10";
const TRITON_USER_ID_DEFAULT: &str = "686741576042414080";
const COUNCIL_CHANNEL_ID: &str = "1559567810038992968";

fn channel_map() -> HashMap<&'static str, &'static str> {
    HashMap::from([
        ("council-of-37", COUNCIL_CHANNEL_ID),
        ("general", COUNCIL_CHANNEL_ID),
        ("daily-updates", "1568300602604396574"),
        ("alpha-internal", "1568300580286242907"),
        ("beta-testflight", "1568300592852504576"),
        ("operations-logs", "1568300594966298687"),
        ("triton-dm", "DM"),
    ])
}

fn load_env_file() -> HashMap<String, String> {
    let mut map = HashMap::new();
    let candidates = [
        env::var_os("KUROSHIO_ENV_FILE").map(PathBuf::from),
        Some(PathBuf::from("/home/zero/projects/Kuroshio Gyre/.env")),
    ];
    for path in candidates.into_iter().flatten() {
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || !line.contains('=') {
                continue;
            }
            let (k, v) = line.split_once('=').unwrap();
            map.insert(
                k.trim().to_string(),
                v.trim().trim_matches('"').trim_matches('\'').to_string(),
            );
        }
        break;
    }
    map
}

fn env_or_file(file: &HashMap<String, String>, key: &str) -> Option<String> {
    env::var(key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            file.get(key)
                .cloned()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
}

fn curl_json(method: &str, path: &str, token: &str, body: Option<&Value>) -> Result<Value, String> {
    let url = format!("{API}{path}");
    let mut cmd = std::process::Command::new("curl");
    cmd.args([
        "-sS",
        "--max-time",
        "20",
        "-X",
        method,
        "-H",
        &format!("Authorization: Bot {token}"),
        "-H",
        "Content-Type: application/json",
        "-H",
        "User-Agent: KuroshioDiscordOps/1.0-Rust",
    ]);
    let body_owned;
    if let Some(payload) = body {
        body_owned = payload.to_string();
        cmd.args(["--data-binary", &body_owned]);
    }
    cmd.arg(&url);
    let out = cmd
        .output()
        .map_err(|e| format!("curl spawn failed: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "curl failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let raw = String::from_utf8_lossy(&out.stdout);
    if raw.trim().is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_str(&raw).map_err(|e| format!("discord json: {e}; body={raw}"))
}

fn open_triton_dm(token: &str, recipient: &str) -> Result<String, String> {
    let body = json!({ "recipient_id": recipient });
    let res = curl_json("POST", "/users/@me/channels", token, Some(&body))?;
    res.get("id")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .ok_or_else(|| format!("DM open failed: {res}"))
}

fn post_webhook(url: &str, payload: &Value) -> Result<(), String> {
    let body = payload.to_string();
    let out = std::process::Command::new("curl")
        .args([
            "-sS",
            "--max-time",
            "20",
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "-H",
            "User-Agent: KuroshioDiscordOps/1.0-Rust",
            "--data-binary",
            &body,
            url,
        ])
        .output()
        .map_err(|e| format!("webhook curl: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "webhook failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ))
    }
}

fn usage() {
    eprintln!(
        "kuroshio_discord_ops — free Discord bot main current (no Nitro/Boosts)\n\n\
         Usage:\n\
           kuroshio_discord_ops --channel <name> --title <t> --desc <d> [--field name value]...\n\
           kuroshio_discord_ops --channel triton-dm --trading --title <t> --desc <d>\n\
           kuroshio_discord_ops --channel operations-logs --title Alert --desc ...\n\n\
         Env: DISCORD_BOT_TOKEN (required for bot path), DISCORD_WEBHOOK_URL (fallback),\n\
              DISCORD_TRITON_USER_ID, DISCORD_GUILD_ID"
    );
}

fn parse_args(
    args: &[String],
) -> Result<(String, String, String, Vec<(String, String)>, bool), String> {
    let mut channel = String::from("daily-updates");
    let mut title = String::from("Kuroshio status");
    let mut desc = String::new();
    let mut fields = Vec::new();
    let mut trading = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--channel" => {
                i += 1;
                channel = args.get(i).cloned().ok_or("--channel needs value")?;
            }
            "--title" => {
                i += 1;
                title = args.get(i).cloned().ok_or("--title needs value")?;
            }
            "--desc" | "--description" => {
                i += 1;
                desc = args.get(i).cloned().ok_or("--desc needs value")?;
            }
            "--field" => {
                let name = args.get(i + 1).cloned().ok_or("--field needs name")?;
                let value = args.get(i + 2).cloned().ok_or("--field needs value")?;
                fields.push((name, value));
                i += 2;
            }
            "--trading" => trading = true,
            "--help" | "-h" => {
                usage();
                return Err("help".into());
            }
            other => return Err(format!("unknown arg: {other}")),
        }
        i += 1;
    }
    if trading {
        channel = "triton-dm".into();
    }
    Ok((channel, title, desc, fields, trading))
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let (channel, title, desc, fields, trading) = match parse_args(&args) {
        Ok(v) => v,
        Err(e) if e == "help" => return ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            usage();
            return ExitCode::FAILURE;
        }
    };

    let file_env = load_env_file();
    let token = env_or_file(&file_env, "DISCORD_BOT_TOKEN");
    let webhook = env_or_file(&file_env, "DISCORD_WEBHOOK_URL");
    let triton_uid = env_or_file(&file_env, "DISCORD_TRITON_USER_ID")
        .or_else(|| env_or_file(&file_env, "DISCORD_USER_ID"))
        .unwrap_or_else(|| TRITON_USER_ID_DEFAULT.into());

    let embed_fields: Vec<Value> = fields
        .iter()
        .map(|(n, v)| json!({"name": n, "value": v, "inline": false}))
        .collect();
    let embed = json!({
        "title": title,
        "description": desc,
        "color": 0x00C2A8,
        "fields": embed_fields,
        "footer": {"text": "Kuroshio free Discord bot · paid Discord never required"}
    });
    let payload = json!({
        "embeds": [embed],
        "allowed_mentions": {"parse": []}
    });

    let channels = channel_map();
    let target = channels
        .get(channel.as_str())
        .copied()
        .unwrap_or(channel.as_str());

    // Trading / PnL must never hit public guild channels.
    if trading || target == "DM" {
        let Some(token) = token.as_deref() else {
            eprintln!(
                "DISCORD_BOT_TOKEN required for Triton DM (no public webhook fallback for trading)"
            );
            return ExitCode::FAILURE;
        };
        match open_triton_dm(token, &triton_uid).and_then(|dm| {
            curl_json(
                "POST",
                &format!("/channels/{dm}/messages"),
                token,
                Some(&payload),
            )
        }) {
            Ok(_) => {
                println!("ok: triton-dm");
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("triton-dm failed: {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    if let Some(token) = token.as_deref() {
        match curl_json(
            "POST",
            &format!("/channels/{target}/messages"),
            token,
            Some(&payload),
        ) {
            Ok(_) => {
                println!("ok: bot channel {channel} ({target})");
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("bot path failed ({e}); trying webhook fallback if configured");
            }
        }
    } else {
        eprintln!("DISCORD_BOT_TOKEN unset — webhook drift lane only");
    }

    if let Some(url) = webhook.as_deref() {
        // Never use guild webhook for trading (already gated above).
        if target == COUNCIL_CHANNEL_ID {
            let _ = writeln!(
                io::stderr(),
                "note: webhook fallback posts to configured webhook URL (ops allowlist your side)"
            );
        }
        match post_webhook(url, &payload) {
            Ok(()) => {
                println!("ok: webhook fallback");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("{e}");
                ExitCode::FAILURE
            }
        }
    } else {
        eprintln!("no DISCORD_BOT_TOKEN and no DISCORD_WEBHOOK_URL");
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_map_covers_team7_free_guild() {
        let map = channel_map();
        assert_eq!(
            map.get("daily-updates").copied(),
            Some("1568300602604396574")
        );
        assert_eq!(
            map.get("operations-logs").copied(),
            Some("1568300594966298687")
        );
        assert_eq!(map.get("triton-dm").copied(), Some("DM"));
    }

    #[test]
    fn trading_forces_triton_dm() {
        let args = vec![
            "kuroshio_discord_ops".into(),
            "--trading".into(),
            "--title".into(),
            "PnL".into(),
            "--desc".into(),
            "private".into(),
            "--channel".into(),
            "council-of-37".into(),
        ];
        let (channel, _, _, _, trading) = parse_args(&args).unwrap();
        assert!(trading);
        assert_eq!(channel, "triton-dm");
    }
}
