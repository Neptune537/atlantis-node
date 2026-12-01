//! # tr7n7t7 Sovereign Cinema & Media Service (Pure Rust)
//!
//! Replaces legacy Python `media_service/server.py` and `media_service/download_worker.py`:
//! - Runs on port 8085
//! - Serves the full 4-slot rotational schedule and multi-server switcher UI at `/tr7n7t7` and `/vip`
//! - Serves the VOD Archive catalog at `/` and `/index.html`
//! - Streams local `.mp4`/`.mkv`/`.webm`/`.mov`/`.m4v` files at `/stream/:filename` with HTTP 206 Range support
//! - Manages the download queue JSON (`/api/downloads`) previously handled by `download_worker.py`

use axum::{
    body::Body,
    extract::{Path, Query, State},
    http::{
        header::{self, HeaderName, HeaderValue},
        HeaderMap, Request, StatusCode,
    },
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::get,
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt, SeekFrom};
use tokio::sync::Mutex;
use tower_http::cors::CorsLayer;
use tower_http::services::ServeDir;
use tracing::info;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AltServer {
    pub name: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduleItem {
    pub slot: String,
    pub title: String,
    pub genre: String,
    pub file: String,
    pub embed_url: String,
    pub alt_servers: Vec<AltServer>,
    pub status: String,
    pub is_embed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadQueueItem {
    pub title: String,
    pub url: String,
    pub filename: String,
    pub status: String,
    pub progress: u8,
    pub created_at: f64,
}

#[derive(Debug, Deserialize)]
pub struct AddDownloadRequest {
    pub title: String,
    pub url: String,
    pub filename: String,
}

struct MediaState {
    media_dirs: Vec<PathBuf>,
    queue_file: PathBuf,
    queue_lock: Mutex<()>,
    schedule: Vec<ScheduleItem>,
    portal_site_dir: Option<PathBuf>,
}

fn default_schedule() -> Vec<ScheduleItem> {
    vec![
        ScheduleItem {
            slot: "NOW PLAYING".to_string(),
            title: "Flubber (1997)".to_string(),
            genre: "Family / Sci-Fi Comedy • Starring Robin Williams".to_string(),
            file: "Flubber.1997.720p.mp4".to_string(),
            embed_url: "https://vidsrc.to/embed/movie/tt0119137".to_string(),
            alt_servers: vec![
                AltServer {
                    name: "Server 1 (VidSrc Pro)".to_string(),
                    url: "https://vidsrc.to/embed/movie/tt0119137".to_string(),
                },
                AltServer {
                    name: "Server 2 (VidSrc Core)".to_string(),
                    url: "https://vidsrc.me/embed/movie?imdb=tt0119137".to_string(),
                },
                AltServer {
                    name: "Server 3 (VidPlay)".to_string(),
                    url: "https://vidup.to/movie/tt0119137".to_string(),
                },
                AltServer {
                    name: "Server 4 (VidCore)".to_string(),
                    url: "https://vidcore.net/movie/tt0119137".to_string(),
                },
            ],
            status: "MASTER ROTATION • CLOUD SYNDICATE".to_string(),
            is_embed: true,
        },
        ScheduleItem {
            slot: "18:45 - 20:30".to_string(),
            title: "Atlantis: The Lost Empire".to_string(),
            genre: "Animation / Adventure".to_string(),
            file: "Atlantis The Lost Empire.mkv".to_string(),
            embed_url: String::new(),
            alt_servers: Vec::new(),
            status: "UP NEXT (LOCAL DISK)".to_string(),
            is_embed: false,
        },
        ScheduleItem {
            slot: "20:30 - 22:45".to_string(),
            title: "The Fast and the Furious (2001)".to_string(),
            genre: "Action / Street Racing".to_string(),
            file: "2001 the fast and furious.mp4".to_string(),
            embed_url: String::new(),
            alt_servers: Vec::new(),
            status: "SCHEDULED (LOCAL DISK)".to_string(),
            is_embed: false,
        },
        ScheduleItem {
            slot: "22:45 - 01:00".to_string(),
            title: "Avengers: Infinity War".to_string(),
            genre: "Sci-Fi / Marvel Blockbuster".to_string(),
            file: "Avengers.Infinity.War.2018.1080p.WEBRip.x264-[YTS.AM].mp4".to_string(),
            embed_url: String::new(),
            alt_servers: Vec::new(),
            status: "SCHEDULED (LOCAL DISK)".to_string(),
            is_embed: false,
        },
    ]
}

#[derive(Debug, Default, Deserialize)]
pub struct CinemaQuery {
    pub slot: Option<usize>,
    pub server: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
pub struct CatalogQuery {
    pub play: Option<String>,
}

fn percent_encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for byte in s.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*byte as char);
            }
            _ => out.push_str(&format!("%{:02X}", byte)),
        }
    }
    out
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn render_cinema_page(
    state: &MediaState,
    q: CinemaQuery,
    base_path: &str,
    compact: bool,
) -> Html<String> {
    if state.schedule.is_empty() {
        return Html("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>tr7n7t7 Cinema</title></head><body style=\"background:#050811;color:#f8fafc;font-family:system-ui,sans-serif;padding:2rem\">No cinema schedule available.</body></html>".to_string());
    }

    let slot_idx = q.slot.unwrap_or(0).min(state.schedule.len() - 1);
    let active = &state.schedule[slot_idx];

    let mut server_buttons = String::new();
    let player_markup = if active.is_embed {
        let server_idx = q
            .server
            .unwrap_or(0)
            .min(active.alt_servers.len().saturating_sub(1));
        for (idx, srv) in active.alt_servers.iter().enumerate() {
            let active_cls = if idx == server_idx { " active" } else { "" };
            server_buttons.push_str(&format!(
                r#"<a class="server-btn{active_cls}" href="{base_path}?slot={slot_idx}&amp;server={idx}">{}</a>"#,
                escape_html(&srv.name),
            ));
        }
        let active_embed_url = active
            .alt_servers
            .get(server_idx)
            .map(|s| s.url.as_str())
            .filter(|u| !u.is_empty())
            .unwrap_or(&active.embed_url);
        format!(
            r#"<iframe id="cloudPlayer" src="{}" allowfullscreen="true" webkitallowfullscreen="true" mozallowfullscreen="true" referrerpolicy="no-referrer" allow="accelerometer; autoplay; clipboard-write; encrypted-media; gyroscope; picture-in-picture" style="display:block"></iframe>"#,
            escape_html(active_embed_url)
        )
    } else {
        let encoded_file = percent_encode_component(&active.file);
        format!(
            r#"<video id="nativePlayer" src="/stream/{encoded_file}" controls autoplay playsinline style="display:block"></video>"#,
        )
    };

    let broadcast_prefix = if active.is_embed {
        "Master Broadcast"
    } else {
        "Local Master Stream"
    };
    let broadcast_label = format!("{broadcast_prefix}: {}", active.title);

    let server_bar_html = if active.is_embed && !server_buttons.is_empty() {
        format!(
            r#"<div class="server-switcher" id="serverBar"><span class="switch-label">Cloud Servers:</span>{server_buttons}</div>"#
        )
    } else {
        String::new()
    };

    if compact {
        let mut strip_cards = String::new();
        for (idx, item) in state.schedule.iter().enumerate() {
            let active_cls = if idx == slot_idx { " is-active" } else { "" };
            let badge_cls =
                if item.status.contains("MASTER ROTATION") || item.slot.contains("NOW PLAYING") {
                    "badge-live"
                } else {
                    "badge-sched"
                };
            strip_cards.push_str(&format!(
                r#"<a class="strip-card{active_cls}" href="{base_path}?slot={idx}"><span class="{badge_cls}">{}</span><span class="strip-title">{}</span><span class="strip-slot">{}</span></a>"#,
                escape_html(&item.slot),
                escape_html(&item.title),
                escape_html(if idx == slot_idx { "WATCHING" } else { "TUNE IN" }),
            ));
        }

        let html = format!(
            r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>tr7n7t7.com Cinema Viewing Area • {}</title>
    <style>
        * {{ box-sizing:border-box; }}
        html, body {{ margin:0; height:100%; background:#050811; color:#f8fafc; font-family:system-ui,-apple-system,sans-serif; }}
        body {{ display:flex; flex-direction:column; padding:0.75rem 0.9rem; gap:0.65rem; }}
        .compact-bar {{ display:flex; align-items:center; justify-content:space-between; gap:0.75rem; flex-wrap:wrap; background:#0b1120; border:1px solid #1e293b; border-radius:10px; padding:0.55rem 0.85rem; }}
        .live-label {{ font-size:0.95rem; font-weight:700; color:#38bdf8; display:flex; align-items:center; gap:0.5rem; }}
        .pulse-dot {{ width:9px; height:9px; background:#10b981; border-radius:50%; display:inline-block; }}
        .compact-links {{ display:flex; align-items:center; gap:0.45rem; flex-wrap:wrap; }}
        .nav-btn {{ color:#cbd5e1; text-decoration:none; font-size:0.78rem; font-weight:600; padding:0.28rem 0.65rem; border-radius:6px; border:1px solid #334155; background:#0f172a; }}
        .nav-btn:hover {{ color:#fff; border-color:#38bdf8; }}
        .server-switcher {{ display:flex; gap:0.45rem; align-items:center; flex-wrap:wrap; }}
        .switch-label {{ font-size:0.78rem; color:#94a3b8; font-weight:600; }}
        .server-btn {{ display:inline-block; text-decoration:none; background:#1e293b; color:#cbd5e1; border:1px solid #334155; padding:0.28rem 0.65rem; border-radius:6px; font-size:0.76rem; font-weight:600; }}
        .server-btn:hover {{ border-color:#38bdf8; color:#fff; }}
        .server-btn.active {{ background:#0284c7; border-color:#38bdf8; color:#fff; }}
        .player-box {{ flex:1; min-height:260px; background:#000; border-radius:12px; overflow:hidden; border:1px solid #1e293b; display:flex; }}
        video, iframe {{ width:100%; height:100%; min-height:260px; aspect-ratio:16 / 9; border:none; background:#000; }}
        .strip {{ display:grid; grid-template-columns:repeat(auto-fit, minmax(190px, 1fr)); gap:0.55rem; }}
        .strip-card {{ text-decoration:none; color:#f8fafc; background:#0b1120; border:1px solid #1e293b; border-radius:9px; padding:0.55rem 0.75rem; display:flex; flex-direction:column; gap:0.2rem; }}
        .strip-card:hover {{ border-color:#38bdf8; }}
        .strip-card.is-active {{ border-color:#38bdf8; background:#0f172a; box-shadow:0 0 14px rgba(56,189,248,0.2); }}
        .strip-title {{ font-size:0.84rem; font-weight:700; color:#f1f5f9; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }}
        .strip-slot {{ font-size:0.7rem; font-weight:700; color:#38bdf8; letter-spacing:0.04em; }}
        .badge-live {{ align-self:flex-start; font-size:0.65rem; font-weight:800; background:#ef4444; color:#fff; padding:0.12rem 0.42rem; border-radius:4px; text-transform:uppercase; }}
        .badge-sched {{ align-self:flex-start; font-size:0.65rem; font-weight:700; background:#334155; color:#cbd5e1; padding:0.12rem 0.42rem; border-radius:4px; text-transform:uppercase; }}
    </style>
</head>
<body>
    <div class="compact-bar">
        <div class="live-label">
            <span class="pulse-dot"></span>
            <span id="currentBroadcastTitle">{}</span>
        </div>
        <div class="compact-links">
            <a href="/tr7n7t7" target="_blank" rel="noopener noreferrer" class="nav-btn">Full Cinema Portal ↗</a>
            <a href="/" target="_blank" rel="noopener noreferrer" class="nav-btn">VOD Archive ↗</a>
        </div>
    </div>
    {server_bar_html}
    <div class="player-box">
        {player_markup}
    </div>
    <div class="strip">{strip_cards}</div>
</body>
</html>"#,
            escape_html(&active.title),
            escape_html(&broadcast_label),
        );

        return Html(html);
    }

    let mut schedule_rows = String::new();
    for (idx, item) in state.schedule.iter().enumerate() {
        let is_live = item.status.contains("MASTER ROTATION") || item.slot.contains("NOW PLAYING");
        let is_selected = idx == slot_idx;
        let badge_class = if is_live { "badge-live" } else { "badge-sched" };
        let active_border = if is_selected {
            "style='border-color: #38bdf8; background: #0f172a;'"
        } else {
            ""
        };
        let btn_label = if is_selected { "Watching" } else { "Tune In" };
        let btn_cls = if is_selected {
            "tune-btn active"
        } else {
            "tune-btn"
        };

        schedule_rows.push_str(&format!(
            r#"
            <div class="schedule-card" {active_border}>
                <div class="time-col">
                    <span class="{badge_class}">{}</span>
                    <div class="time-slot">{}</div>
                </div>
                <div class="movie-details">
                    <div class="movie-name">{}</div>
                    <div class="movie-genre">{}</div>
                </div>
                <div class="action-col">
                    <a class="{btn_cls}" href="{base_path}?slot={idx}">{btn_label}</a>
                </div>
            </div>"#,
            escape_html(&item.status),
            escape_html(&item.slot),
            escape_html(&item.title),
            escape_html(&item.genre),
        ));
    }

    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>tr7n7t7.com Cinema • Linear Rotational Network (Rust)</title>
    <style>
        body {{ margin:0; background:#050811; color:#f8fafc; font-family:system-ui,-apple-system,sans-serif; }}
        header {{ background:#0b1120; padding:1.2rem 2.5rem; border-bottom:1px solid #1e293b; display:flex; justify-content:space-between; align-items:center; }}
        .brand {{ display:flex; align-items:center; gap:0.75rem; text-decoration:none; }}
        .brand-logo {{ font-size:1.6rem; }}
        .brand-text {{ font-size:1.35rem; font-weight:800; color:#38bdf8; letter-spacing:-0.02em; }}
        .brand-sub {{ font-size:0.8rem; color:#94a3b8; font-weight:400; margin-left:0.3rem; }}
        .header-badges {{ display:flex; gap:0.8rem; align-items:center; flex-wrap:wrap; }}
        .owner-badge {{ background:linear-gradient(135deg, #10b981, #059669); color:#fff; font-size:0.75rem; font-weight:800; padding:0.3rem 0.75rem; border-radius:9999px; text-transform:uppercase; letter-spacing:0.05em; box-shadow:0 0 15px rgba(16,185,129,0.3); }}
        .client-badge {{ background:#1e293b; color:#38bdf8; font-size:0.75rem; font-weight:700; padding:0.3rem 0.75rem; border-radius:9999px; border:1px solid #334155; }}
        .nav-btn {{ color:#94a3b8; text-decoration:none; font-size:0.85rem; padding:0.35rem 0.75rem; border-radius:6px; border:1px solid #334155; }}
        .nav-btn:hover {{ color:#fff; border-color:#38bdf8; }}
        .container {{ max-width:1180px; margin:2rem auto; padding:0 1.25rem; }}
        .tier-banner {{ background:linear-gradient(90deg, rgba(14,165,233,0.15), rgba(99,102,241,0.15)); border:1px solid rgba(56,189,248,0.3); border-radius:12px; padding:1rem 1.5rem; margin-bottom:1.5rem; display:flex; justify-content:space-between; align-items:center; }}
        .tier-info {{ display:flex; align-items:center; gap:0.75rem; }}
        .tier-icon {{ font-size:1.5rem; }}
        .tier-title {{ font-weight:700; font-size:0.95rem; color:#f1f5f9; }}
        .tier-desc {{ font-size:0.8rem; color:#94a3b8; margin-top:0.15rem; }}
        .owner-status {{ font-size:0.85rem; font-weight:700; color:#34d399; background:rgba(16,185,129,0.1); padding:0.35rem 0.8rem; border-radius:6px; border:1px solid rgba(16,185,129,0.25); }}
        .server-switcher {{ display:flex; gap:0.5rem; margin-bottom:0.75rem; align-items:center; flex-wrap:wrap; }}
        .switch-label {{ font-size:0.85rem; color:#94a3b8; font-weight:600; margin-right:0.5rem; }}
        .server-btn {{ display:inline-block; text-decoration:none; background:#1e293b; color:#cbd5e1; border:1px solid #334155; padding:0.35rem 0.75rem; border-radius:6px; font-size:0.8rem; font-weight:600; transition:all 0.15s; }}
        .server-btn:hover {{ border-color:#38bdf8; color:#fff; }}
        .server-btn.active {{ background:#0284c7; border-color:#38bdf8; color:#fff; }}
        .player-box {{ background:#000; border-radius:14px; overflow:hidden; border:1px solid #1e293b; box-shadow:0 30px 60px -12px rgba(0,0,0,0.85); position:relative; min-height:540px; }}
        video {{ width:100%; height:640px; display:none; background:#000; }}
        iframe {{ width:100%; height:640px; border:none; display:none; background:#000; }}
        .stream-status {{ background:#0b1120; padding:1.2rem 1.75rem; display:flex; justify-content:space-between; align-items:center; border-top:1px solid #1e293b; }}
        .live-label {{ font-size:1.2rem; font-weight:700; color:#38bdf8; display:flex; align-items:center; gap:0.6rem; }}
        .pulse-dot {{ width:10px; height:10px; background:#10b981; border-radius:50%; animation:pulse 1.5s infinite; }}
        @keyframes pulse {{ 0%{{transform:scale(0.95); opacity:0.8;}} 50%{{transform:scale(1.25); opacity:1;}} 100%{{transform:scale(0.95); opacity:0.8;}} }}
        .section-header {{ margin:2.5rem 0 1rem 0; display:flex; justify-content:space-between; align-items:flex-end; }}
        .section-title {{ font-size:1.25rem; font-weight:700; color:#f1f5f9; display:flex; align-items:center; gap:0.5rem; }}
        .pricing-tag {{ font-size:0.85rem; color:#94a3b8; }}
        .schedule-grid {{ display:flex; flex-direction:column; gap:0.85rem; }}
        .schedule-card {{ background:#0b1120; border:1px solid #1e293b; border-radius:12px; padding:1.2rem 1.6rem; display:flex; align-items:center; justify-content:space-between; transition:border-color 0.2s, transform 0.15s; }}
        .schedule-card:hover {{ border-color:#38bdf8; transform:translateX(4px); }}
        .time-col {{ min-width:190px; }}
        .time-slot {{ font-weight:700; font-size:1.05rem; color:#f8fafc; margin-top:0.25rem; }}
        .badge-live {{ font-size:0.7rem; font-weight:800; background:#ef4444; color:#fff; padding:0.2rem 0.55rem; border-radius:4px; text-transform:uppercase; letter-spacing:0.05em; }}
        .badge-sched {{ font-size:0.7rem; font-weight:700; background:#334155; color:#cbd5e1; padding:0.2rem 0.55rem; border-radius:4px; text-transform:uppercase; }}
        .movie-details {{ flex:1; padding:0 2rem; }}
        .movie-name {{ font-size:1.15rem; font-weight:700; color:#f8fafc; }}
        .movie-genre {{ font-size:0.85rem; color:#94a3b8; margin-top:0.25rem; }}
        .tune-btn {{ display:inline-block; text-decoration:none; background:#0284c7; color:#fff; border:none; padding:0.6rem 1.25rem; border-radius:8px; font-weight:700; cursor:pointer; font-size:0.9rem; transition:background 0.15s; }}
        .tune-btn:hover {{ background:#0369a1; }}
        .tune-btn.active {{ background:#059669; }}
    </style>
</head>
<body>
    <header>
        <a href="/tr7n7t7" class="brand">
            <span class="brand-logo">🌊</span>
            <div>
                <span class="brand-text">tr7n7t7.com</span>
                <span class="brand-sub">Sovereign Cinema Rail (Pure Rust)</span>
            </div>
        </a>
        <div class="header-badges">
            <span class="owner-badge">👑 Founder / Owner Access (100% Free Lifetime)</span>
            <span class="client-badge">Client Portal: $12/Yr Coral Pool</span>
            <a href="/" class="nav-btn">VOD Archive</a>
        </div>
    </header>
    <div class="container">
        <div class="tier-banner">
            <div class="tier-info">
                <span class="tier-icon">💎</span>
                <div>
                    <div class="tier-title">tr7n7t7 Premium Client Broadcasting Tier</div>
                    <div class="tier-desc">Scheduled 24/7 rotating cinema stream linked to Kuroshio Gyre & Coral Escrow Treasury.</div>
                </div>
            </div>
            <div class="owner-status">✓ Node Sovereign: Unlimited Free Bypass</div>
        </div>
        {server_bar_html}
        <div class="player-box">
            {player_markup}
            <div class="stream-status">
                <div class="live-label">
                    <span class="pulse-dot"></span>
                    <span id="currentBroadcastTitle">{}</span>
                </div>
                <div style="font-size:0.85rem; color:#94a3b8;">
                    Ad-Shield Active (Popups Dropped) • 432Hz Audio Rail
                </div>
            </div>
        </div>
        <div class="section-header">
            <div class="section-title"><span>📅</span> Live Client Linear Rotation Schedule</div>
            <div class="pricing-tag">Clients: Included with tr7n7t7 Node Membership • Owner: Free</div>
        </div>
        <div class="schedule-grid">{schedule_rows}</div>
    </div>
</body>
</html>"#,
        escape_html(&broadcast_label),
    );

    Html(html)
}

async fn get_vip_client_page(
    Query(query): Query<CinemaQuery>,
    State(state): State<Arc<MediaState>>,
) -> Html<String> {
    render_cinema_page(&state, query, "/tr7n7t7", false)
}

async fn get_embed_viewing_page(
    Query(query): Query<CinemaQuery>,
    State(state): State<Arc<MediaState>>,
) -> Html<String> {
    render_cinema_page(&state, query, "/tr7n7t7/embed", true)
}

fn collect_media_files(dirs: &[PathBuf]) -> Vec<String> {
    let mut movies = Vec::new();
    for dir in dirs {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() {
                    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
                        let lower = ext.to_ascii_lowercase();
                        if matches!(lower.as_str(), "mp4" | "mkv" | "webm" | "mov" | "m4v") {
                            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                                if !movies.contains(&name.to_string()) {
                                    movies.push(name.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    movies.sort();
    movies
}

async fn get_root_page(
    query: Query<CatalogQuery>,
    State(state): State<Arc<MediaState>>,
) -> Response {
    if let Some(ref portal_dir) = state.portal_site_dir {
        let index_path = portal_dir.join("index.html");
        if let Ok(bytes) = tokio::fs::read(&index_path).await {
            return ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], bytes).into_response();
        }
    }
    get_catalog_page(query, State(state)).await.into_response()
}

async fn get_catalog_page(
    Query(query): Query<CatalogQuery>,
    State(state): State<Arc<MediaState>>,
) -> Html<String> {
    let movies = collect_media_files(&state.media_dirs);
    let selected_file = query.play.as_deref().and_then(|name| {
        if resolve_media_path(&state.media_dirs, name).is_some() {
            Some(name.to_string())
        } else {
            None
        }
    });

    let (video_html, now_playing_text) = if let Some(ref filename) = selected_file {
        (
            format!(
                r#"<video id="vid" src="/stream/{}" controls autoplay playsinline></video>"#,
                percent_encode_component(filename)
            ),
            format!("▶ {}", escape_html(filename)),
        )
    } else {
        (
            r#"<video id="vid" controls playsinline></video>"#.to_string(),
            "Select a movie below to stream on-demand".to_string(),
        )
    };

    let mut items_html = String::new();
    for m in movies {
        let is_selected = selected_file.as_deref() == Some(m.as_str());
        let active_cls = if is_selected { " active" } else { "" };
        items_html.push_str(&format!(
            r#"
            <a class="card{active_cls}" href="/?play={}">
                <div class="icon">🎬</div>
                <div class="title">{}</div>
            </a>"#,
            percent_encode_component(&m),
            escape_html(&m),
        ));
    }

    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>tr7n7t7 Media Catalog (Pure Rust)</title>
    <style>
        body {{ margin:0; background:#0b0f19; color:#f3f4f6; font-family:system-ui,-apple-system,sans-serif; }}
        header {{ background:#111827; padding:1.25rem 2rem; border-bottom:1px solid #1f2937; display:flex; justify-content:space-between; align-items:center; }}
        h1 {{ margin:0; font-size:1.4rem; color:#38bdf8; display:flex; align-items:center; gap:0.5rem; }}
        .header-links {{ display:flex; gap:1rem; align-items:center; }}
        .client-link {{ background:linear-gradient(135deg, #0ea5e9, #6366f1); color:#fff; text-decoration:none; font-size:0.85rem; font-weight:700; padding:0.4rem 0.9rem; border-radius:6px; }}
        .player-container {{ max-width:1100px; margin:1.5rem auto; padding:0 1rem; }}
        video {{ width:100%; max-height:65vh; background:#000; border-radius:12px; box-shadow:0 20px 25px -5px rgba(0,0,0,0.5); }}
        .now-playing {{ margin-top:0.75rem; font-size:1.1rem; color:#38bdf8; font-weight:600; min-height:1.5rem; }}
        .grid {{ max-width:1100px; margin:2rem auto; padding:0 1rem; display:grid; grid-template-columns:repeat(auto-fill, minmax(240px, 1fr)); gap:1rem; }}
        .card {{ display:block; text-decoration:none; background:#1e293b; border:1px solid #334155; border-radius:10px; padding:1rem; cursor:pointer; transition:transform 0.15s, border-color 0.15s; }}
        .card:hover {{ transform:translateY(-3px); border-color:#38bdf8; }}
        .card.active {{ border-color:#38bdf8; background:#0f172a; }}
        .card .icon {{ font-size:2rem; margin-bottom:0.5rem; }}
        .card .title {{ font-size:0.9rem; word-break:break-word; color:#cbd5e1; line-height:1.4; }}
    </style>
</head>
<body>
    <header>
        <h1><span>🌊</span> tr7n7t7 Media Storage</h1>
        <div class="header-links">
            <a href="/tr7n7t7" class="client-link">📡 tr7n7t7.com Client Cinema Channel</a>
        </div>
    </header>
    <div class="player-container">
        {video_html}
        <div id="nowPlaying" class="now-playing">{now_playing_text}</div>
    </div>
    <div class="grid">{items_html}</div>
</body>
</html>"#
    );

    Html(html)
}

async fn get_catalog_api(State(state): State<Arc<MediaState>>) -> Json<serde_json::Value> {
    let movies = collect_media_files(&state.media_dirs);
    Json(serde_json::json!({
        "service": "cinema_media_service",
        "cinema_url": "/tr7n7t7",
        "embed_url": "/tr7n7t7/embed",
        "movies": movies,
    }))
}

fn resolve_media_path(dirs: &[PathBuf], filename: &str) -> Option<PathBuf> {
    if filename.contains("..") || filename.contains('/') || filename.contains('\\') {
        return None;
    }
    for dir in dirs {
        let candidate = dir.join(filename);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

async fn stream_video(
    Path(filename): Path<String>,
    headers: HeaderMap,
    State(state): State<Arc<MediaState>>,
) -> Response {
    let Some(filepath) = resolve_media_path(&state.media_dirs, &filename) else {
        return (
            StatusCode::NOT_FOUND,
            format!("Movie file '{}' not yet loaded on storage drive", filename),
        )
            .into_response();
    };

    let mut file = match File::open(&filepath).await {
        Ok(f) => f,
        Err(_) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to open video").into_response()
        }
    };

    let total_size = match file.metadata().await {
        Ok(m) => m.len(),
        Err(_) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, "Metadata read error").into_response()
        }
    };

    let mime = match filepath
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("webm") => "video/webm",
        Some("mkv") => "video/x-matroska",
        Some("mov") => "video/quicktime",
        _ => "video/mp4",
    };

    let range = headers.get(header::RANGE).and_then(|r| r.to_str().ok());
    if let Some(range_header) = range {
        if let Some(bytes_spec) = range_header.strip_prefix("bytes=") {
            let parts: Vec<&str> = bytes_spec.split('-').collect();
            let start: u64 = parts[0].parse().unwrap_or(0);
            let end: u64 = if parts.len() > 1 && !parts[1].is_empty() {
                parts[1].parse().unwrap_or(total_size.saturating_sub(1))
            } else {
                total_size.saturating_sub(1)
            };

            if start >= total_size || end < start {
                return StatusCode::RANGE_NOT_SATISFIABLE.into_response();
            }

            let chunk_size = (end - start + 1).min(2 * 1024 * 1024);
            if file.seek(SeekFrom::Start(start)).await.is_err() {
                return StatusCode::RANGE_NOT_SATISFIABLE.into_response();
            }

            let mut buffer = vec![0u8; chunk_size as usize];
            let read_bytes = file.read(&mut buffer).await.unwrap_or(0);
            buffer.truncate(read_bytes);

            return Response::builder()
                .status(StatusCode::PARTIAL_CONTENT)
                .header(header::CONTENT_TYPE, mime)
                .header(header::ACCEPT_RANGES, "bytes")
                .header(
                    header::CONTENT_RANGE,
                    format!(
                        "bytes {}-{}/{}",
                        start,
                        start + read_bytes.saturating_sub(1) as u64,
                        total_size
                    ),
                )
                .header(header::CONTENT_LENGTH, read_bytes.to_string())
                .body(Body::from(buffer))
                .unwrap();
        }
    }

    let chunk_size = total_size.min(2 * 1024 * 1024);
    let mut buffer = vec![0u8; chunk_size as usize];
    let read_bytes = file.read(&mut buffer).await.unwrap_or(0);
    buffer.truncate(read_bytes);

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, mime)
        .header(header::CONTENT_LENGTH, read_bytes.to_string())
        .header(header::ACCEPT_RANGES, "bytes")
        .body(Body::from(buffer))
        .unwrap()
}

fn load_download_queue(path: &PathBuf) -> Vec<DownloadQueueItem> {
    if let Ok(raw) = std::fs::read_to_string(path) {
        if let Ok(items) = serde_json::from_str::<Vec<DownloadQueueItem>>(&raw) {
            return items;
        }
    }
    Vec::new()
}

async fn get_downloads(State(state): State<Arc<MediaState>>) -> Json<Vec<DownloadQueueItem>> {
    let _guard = state.queue_lock.lock().await;
    Json(load_download_queue(&state.queue_file))
}

async fn post_downloads(
    State(state): State<Arc<MediaState>>,
    Json(req): Json<AddDownloadRequest>,
) -> Result<Json<DownloadQueueItem>, (StatusCode, String)> {
    let _guard = state.queue_lock.lock().await;
    let mut queue = load_download_queue(&state.queue_file);

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64();

    let item = DownloadQueueItem {
        title: req.title,
        url: req.url,
        filename: req.filename,
        status: "QUEUED".to_string(),
        progress: 0,
        created_at: now,
    };
    queue.push(item.clone());

    if let Some(parent) = state.queue_file.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let json_out = serde_json::to_string_pretty(&queue)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    std::fs::write(&state.queue_file, json_out)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    info!(
        "[DOWNLOAD QUEUE] Added '{}' -> {}",
        item.title, item.filename
    );
    Ok(Json(item))
}

async fn get_schedule(State(state): State<Arc<MediaState>>) -> Json<Vec<ScheduleItem>> {
    Json(state.schedule.clone())
}

async fn add_corp_header(req: Request<Body>, next: Next) -> Response {
    let mut response = next.run(req).await;
    response.headers_mut().insert(
        HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("cross-origin"),
    );
    response
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();

    let port = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(8085);

    let media_dir_primary = std::env::var("MEDIA_DIR")
        .unwrap_or_else(|_| "/run/media/zero/6C20606D20604066/Media/Movies_and_Videos".to_string());
    let downloads_dir = PathBuf::from("/home/zero/projects/Kuroshio Gyre/media_service/downloads");
    let _ = std::fs::create_dir_all(&downloads_dir);

    let queue_file =
        PathBuf::from("/home/zero/projects/Kuroshio Gyre/media_service/download_queue.json");
    if !queue_file.exists() {
        let _ = std::fs::write(&queue_file, "[]");
    }

    let portal_site_dir = std::env::var("PORTAL_SITE_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .or_else(|| {
            let candidate = PathBuf::from("/home/zero/portal_site");
            candidate.is_dir().then_some(candidate)
        });

    let state = Arc::new(MediaState {
        media_dirs: vec![PathBuf::from(media_dir_primary), downloads_dir],
        queue_file,
        queue_lock: Mutex::new(()),
        schedule: default_schedule(),
        portal_site_dir: portal_site_dir.clone(),
    });

    let app = Router::new()
        .route(
            "/health",
            get(|| async {
                Json(serde_json::json!({ "status": "ok", "service": "cinema_media_service" }))
            }),
        )
        .route("/", get(get_root_page))
        .route("/index.html", get(get_root_page))
        .route("/catalog", get(get_catalog_page))
        .route("/tr7n7t7", get(get_vip_client_page))
        .route("/tr7n7t7/", get(get_vip_client_page))
        .route("/tr7n7t7/embed", get(get_embed_viewing_page))
        .route("/tr7n7t7/embed/", get(get_embed_viewing_page))
        .route("/vip", get(get_vip_client_page))
        .route("/vip/", get(get_vip_client_page))
        .route("/stream/:filename", get(stream_video))
        .route("/api/downloads", get(get_downloads).post(post_downloads))
        .route("/api/schedule", get(get_schedule))
        .route("/api/catalog", get(get_catalog_api));

    let app = if let Some(ref portal_dir) = portal_site_dir {
        info!("Serving portal static assets from {}", portal_dir.display());
        app.fallback_service(ServeDir::new(portal_dir))
    } else {
        app
    }
    .layer(middleware::from_fn(add_corp_header))
    .layer(CorsLayer::permissive())
    .with_state(state);

    let addr = format!("0.0.0.0:{}", port);
    info!(
        "tr7n7t7 Sovereign Cinema & Media Service (Rust) listening on http://{}",
        addr
    );

    let listener = tokio::net::TcpListener::bind(&addr).await?;
    axum::serve(listener, app).await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_state() -> Arc<MediaState> {
        Arc::new(MediaState {
            media_dirs: Vec::new(),
            queue_file: PathBuf::from("/tmp/cinema_test_queue.json"),
            queue_lock: Mutex::new(()),
            schedule: default_schedule(),
            portal_site_dir: None,
        })
    }

    #[tokio::test]
    async fn cinema_pages_are_zero_js_and_switch_slots_via_query() {
        let state = test_state();

        let full = get_vip_client_page(Query(CinemaQuery::default()), State(state.clone()))
            .await
            .0;
        assert!(!full.to_ascii_lowercase().contains("<script"));
        assert!(!full.to_ascii_lowercase().contains("onclick="));
        assert!(full.contains("https://vidsrc.to/embed/movie/tt0119137"));
        assert!(full.contains("/tr7n7t7?slot=1"));

        let embed_default =
            get_embed_viewing_page(Query(CinemaQuery::default()), State(state.clone()))
                .await
                .0;
        assert!(!embed_default.to_ascii_lowercase().contains("<script"));
        assert!(!embed_default.to_ascii_lowercase().contains("onclick="));
        assert!(embed_default.contains("https://vidsrc.to/embed/movie/tt0119137"));
        assert!(embed_default.contains("/tr7n7t7/embed?slot=1"));

        let embed_local = get_embed_viewing_page(
            Query(CinemaQuery {
                slot: Some(1),
                server: None,
            }),
            State(state.clone()),
        )
        .await
        .0;
        assert!(!embed_local.to_ascii_lowercase().contains("<script"));
        assert!(!embed_local.to_ascii_lowercase().contains("onclick="));
        assert!(embed_local.contains("/stream/Atlantis%20The%20Lost%20Empire.mkv"));

        let catalog = get_catalog_page(Query(CatalogQuery::default()), State(state))
            .await
            .0;
        assert!(!catalog.to_ascii_lowercase().contains("<script"));
        assert!(!catalog.to_ascii_lowercase().contains("onclick="));
    }
}
