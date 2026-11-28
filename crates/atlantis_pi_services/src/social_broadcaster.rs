//! # Atlantis Sovereign Social Broadcaster (Pure Rust)
//!
//! Replaces legacy Python `scripts/direct_social_broadcaster.py`.
//! Dispatches structured Discord webhook announcements for node launches & platform updates.

use serde_json::json;
use std::io::Write;
use std::process::{Command, Stdio};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let webhook_url = std::env::var("DISCORD_WEBHOOK_URL").unwrap_or_default();
    if webhook_url.trim().is_empty() {
        eprintln!("ERROR: DISCORD_WEBHOOK_URL is not configured.");
        std::process::exit(1);
    }

    let args: Vec<String> = std::env::args().collect();
    let custom_title = args.get(1).cloned().unwrap_or_else(|| {
        "📻 Turnkey In-Store Commercial Radio & Hardware Node Lineup Live".to_string()
    });
    let custom_desc = args.get(2).cloned().unwrap_or_else(|| {
        "Reincarnated in a Different World // Atlantis Platform Update:\n\n\
         Self-contained, zero-dead-air background music and automated in-house promo audio jingles \
         for stores, restaurants, bars, and clubs. Anchored directly to the Nautilus 3D Earth digital twin."
            .to_string()
    });

    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let payload = json!({
        "username": "Atlantis Sovereign Broadcast",
        "avatar_url": "https://heavenlysent-680ac.web.app/app-icons/icon-192x192.png",
        "embeds": [{
            "title": custom_title,
            "description": custom_desc,
            "color": 0x00FF9D,
            "fields": [
                {
                    "name": "📦 Hardware Node Tiers",
                    "value": "• **Compact Radio Node ($100):** 24/7 Siren Radio + offline buffer\n• **Pro Commercial Node ($150):** 24/7 Radio + automated voice jingles\n• **Enterprise Club Fortress ($299):** Full private GPS vault & governance",
                    "inline": false
                },
                {
                    "name": "🌍 Interactive 3D Digital Twin",
                    "value": "[Launch 3D Web Viewport & Store](https://heavenlysent-680ac.web.app)",
                    "inline": false
                }
            ],
            "footer": {
                "text": format!("Atlantis & Kuroshio Gyre • Autonomous Rust Broadcaster (epoch {})", secs),
                "icon_url": "https://heavenlysent-680ac.web.app/manifest.json"
            }
        }]
    });

    let mut child = Command::new("curl")
        .args([
            "-sS",
            "--max-time",
            "10",
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "-H",
            "User-Agent: AtlantisBroadcaster/2.0-Rust",
            "--data-binary",
            "@-",
            webhook_url.trim(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(payload.to_string().as_bytes())?;
    }

    let out = child.wait_with_output()?;
    if out.status.success() {
        println!("Broadcast sent successfully via Pure Rust social_broadcaster.");
        Ok(())
    } else {
        eprintln!(
            "Failed to dispatch broadcast: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        std::process::exit(1);
    }
}
