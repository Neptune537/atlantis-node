//! # 24/7 Siren Radio Broadcaster (Pure Rust)
//!
//! Pure-Rust continuous Icecast-style broadcaster for Port 8082:
//! - Rotates endlessly through discovered `.mp3` files across media directories
//! - Strips ID3v2/ID3v1 tags, syncs to MPEG frames, and paces chunks in real time
//! - Maintains a ~96 KB pre-roll ring buffer + `tokio::sync::broadcast` hub
//! - Serves infinite chunked `/live.mp3` & `/stream` with COEP-safe CORP headers
//! - Exposes `/status`, `/api/status`, `/health`, and `/api/playlist`

use axum::{
    body::{Body, Bytes},
    extract::State,
    http::{header, HeaderMap, HeaderName, HeaderValue, Request, StatusCode},
    middleware::{self, Next},
    response::{Html, Response},
    routing::{get, post},
    Json, Router,
};
use futures_util::stream;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicU32, AtomicU64, Ordering},
    Arc,
};
use std::time::Duration;
use tokio::sync::{broadcast, RwLock};
use tokio::time::MissedTickBehavior;
use tower_http::cors::CorsLayer;
use tracing::{info, warn};

const CHUNK_BYTES: usize = 4096;
const PREROLL_MAX_CHUNKS: usize = 48;
const BROADCAST_CAPACITY: usize = 512;
const DEFAULT_BITRATE_BPS: u32 = 320_000;
const DEFAULT_BULLETIN_DIR: &str = "/home/zero/siren-radio/broadcast_engine/bulletins";
const SHORT_NEWS_COUNT: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SirenDaughter {
    Maia,
    Alcyone,
    Asterope,
    Celaeno,
    Electra,
    Taygete,
    Merope,
}

impl SirenDaughter {
    pub fn current_utc() -> Self {
        let now = chrono_now_utc_hour();
        match now % 24 {
            0..=1 => Self::Taygete,
            2..=3 => Self::Merope,
            4..=7 => Self::Maia,
            8..=11 => Self::Alcyone,
            12..=15 => Self::Asterope,
            16..=19 => Self::Celaeno,
            _ => Self::Electra,
        }
    }

    pub fn frequency_hz(&self) -> f32 {
        match self {
            Self::Maia => 432.0,
            Self::Alcyone => 528.0,
            Self::Asterope => 639.0,
            Self::Celaeno => 741.0,
            Self::Electra => 852.0,
            Self::Taygete => 963.0,
            Self::Merope => 396.0,
        }
    }

    pub fn title(&self) -> &'static str {
        match self {
            Self::Maia => "Maia • Dawn Oceanic Ambient & Horizon Chill (432 Hz)",
            Self::Alcyone => "Alcyone • Cyberpunk D&B & Breakbeats (528 Hz)",
            Self::Asterope => "Asterope • Tactical Deep House & Frontline Reports (639 Hz)",
            Self::Celaeno => "Celaeno • Glitch, Industrial Bass & Storm Chaser (741 Hz)",
            Self::Electra => "Electra • Vocal Trance & Eurobeat (852 Hz)",
            Self::Taygete => "Taygete • Darkwave & Abyssal Drone (963 Hz)",
            Self::Merope => "Merope • Lo-Fi & Starlight Harbor Acoustic (396 Hz)",
        }
    }
}

fn chrono_now_utc_hour() -> u8 {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    ((secs / 3600) % 24) as u8
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrackInfo {
    pub title: String,
    pub artist: String,
    pub daughter: SirenDaughter,
    pub frequency_hz: f32,
    pub stream_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RadioStatus {
    pub status: String,
    pub live: bool,
    pub shuffle: bool,
    pub stream: String,
    pub now_playing: TrackInfo,
    pub current_track: String,
    pub playlist_count: usize,
    pub bitrate_kbps: u32,
    pub listeners_active: u32,
    pub uptime_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlaylistEntry {
    pub filename: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlaylistResponse {
    pub current_track: String,
    pub playlist_count: usize,
    pub tracks: Vec<PlaylistEntry>,
}

#[derive(Debug, Clone)]
struct BroadcastMeta {
    current_track: String,
    playlist: Vec<PlaylistEntry>,
    bitrate_bps: u32,
}

struct RadioState {
    start_time: std::time::Instant,
    media_dirs: Vec<PathBuf>,
    tx: broadcast::Sender<Bytes>,
    preroll: RwLock<VecDeque<Bytes>>,
    meta: RwLock<BroadcastMeta>,
    listeners_active: Arc<AtomicU32>,
    last_chunk_unix_ms: AtomicU64,
    skip_notify: Arc<tokio::sync::Notify>,
}

struct ListenerGuard {
    counter: Arc<AtomicU32>,
}

impl ListenerGuard {
    fn acquire(counter: Arc<AtomicU32>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self { counter }
    }
}

impl Drop for ListenerGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Relaxed);
    }
}

pub fn skip_id3v2_header(data: &[u8]) -> &[u8] {
    if data.len() < 10 || &data[0..3] != b"ID3" {
        return data;
    }
    let flags = data[5];
    let tag_size = (((data[6] & 0x7F) as usize) << 21)
        | (((data[7] & 0x7F) as usize) << 14)
        | (((data[8] & 0x7F) as usize) << 7)
        | ((data[9] & 0x7F) as usize);
    let footer_size = if (flags & 0x10) != 0 { 10 } else { 0 };
    let skip = (10 + tag_size + footer_size).min(data.len());
    &data[skip..]
}

pub fn strip_id3v1_tail(data: &[u8]) -> &[u8] {
    if data.len() >= 128 && &data[data.len() - 128..data.len() - 125] == b"TAG" {
        &data[..data.len() - 128]
    } else {
        data
    }
}

pub fn is_valid_mpeg_header(hdr: &[u8]) -> bool {
    if hdr.len() < 4 {
        return false;
    }
    if hdr[0] != 0xFF || (hdr[1] & 0xE0) != 0xE0 {
        return false;
    }
    let version = (hdr[1] >> 3) & 0x03;
    let layer = (hdr[1] >> 1) & 0x03;
    let bitrate_idx = (hdr[2] >> 4) & 0x0F;
    let sample_rate_idx = (hdr[2] >> 2) & 0x03;
    version != 1 && layer != 0 && bitrate_idx != 0 && bitrate_idx != 0x0F && sample_rate_idx != 0x03
}

pub fn parse_mpeg_frame_info(hdr: &[u8]) -> Option<(u32, u32, usize, usize)> {
    if !is_valid_mpeg_header(hdr) {
        return None;
    }
    const MPEG1_L1_KBPS: [u32; 16] = [
        0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448, 0,
    ];
    const MPEG1_L2_KBPS: [u32; 16] = [
        0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384, 0,
    ];
    const MPEG1_L3_KBPS: [u32; 16] = [
        0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0,
    ];
    const MPEG2_L1_KBPS: [u32; 16] = [
        0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256, 0,
    ];
    const MPEG2_L23_KBPS: [u32; 16] = [
        0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0,
    ];
    const SAMPLE_RATES_V1: [u32; 3] = [44_100, 48_000, 32_000];
    const SAMPLE_RATES_V2: [u32; 3] = [22_050, 24_000, 16_000];
    const SAMPLE_RATES_V25: [u32; 3] = [11_025, 12_000, 8_000];

    let version = (hdr[1] >> 3) & 0x03;
    let layer = (hdr[1] >> 1) & 0x03;
    let bitrate_idx = ((hdr[2] >> 4) & 0x0F) as usize;
    let sample_rate_idx = ((hdr[2] >> 2) & 0x03) as usize;
    let padding = ((hdr[2] >> 1) & 0x01) as usize;

    let kbps = match (version, layer) {
        (3, 3) => MPEG1_L1_KBPS[bitrate_idx],
        (3, 2) => MPEG1_L2_KBPS[bitrate_idx],
        (3, 1) => MPEG1_L3_KBPS[bitrate_idx],
        (2 | 0, 3) => MPEG2_L1_KBPS[bitrate_idx],
        (2 | 0, 2 | 1) => MPEG2_L23_KBPS[bitrate_idx],
        _ => 0,
    };
    if kbps == 0 || sample_rate_idx >= 3 {
        return None;
    }

    let sample_rate_hz = match version {
        3 => SAMPLE_RATES_V1[sample_rate_idx],
        2 => SAMPLE_RATES_V2[sample_rate_idx],
        0 => SAMPLE_RATES_V25[sample_rate_idx],
        _ => return None,
    };

    let bitrate_bps = kbps * 1000;
    let (frame_size_bytes, samples_per_frame) = match (version, layer) {
        (_, 3) => (
            ((12 * bitrate_bps as usize) / sample_rate_hz as usize + padding) * 4,
            384,
        ),
        (3, 2 | 1) | (2 | 0, 2) => (
            (144 * bitrate_bps as usize) / sample_rate_hz as usize + padding,
            1152,
        ),
        (2 | 0, 1) => (
            (72 * bitrate_bps as usize) / sample_rate_hz as usize + padding,
            576,
        ),
        _ => return None,
    };

    Some((
        bitrate_bps,
        sample_rate_hz,
        frame_size_bytes,
        samples_per_frame,
    ))
}

pub fn find_mpeg_frame_sync(data: &[u8]) -> usize {
    if data.len() < 4 {
        return 0;
    }
    for i in 0..=data.len() - 4 {
        if let Some((_, _, frame_size, _)) = parse_mpeg_frame_info(&data[i..i + 4]) {
            if frame_size >= 4
                && i + frame_size + 4 <= data.len()
                && is_valid_mpeg_header(&data[i + frame_size..i + frame_size + 4])
            {
                return i;
            }
        }
    }
    for i in 0..=data.len() - 4 {
        if is_valid_mpeg_header(&data[i..i + 4]) {
            return i;
        }
    }
    0
}

pub fn parse_mpeg_bitrate_bps(hdr: &[u8]) -> Option<u32> {
    parse_mpeg_frame_info(hdr).map(|(bitrate_bps, _, _, _)| bitrate_bps)
}

pub fn prepare_mp3_frames(raw: &[u8]) -> (Vec<u8>, u32) {
    let no_v2 = skip_id3v2_header(raw);
    let clean = strip_id3v1_tail(no_v2);
    let sync = find_mpeg_frame_sync(clean);
    let mut payload = &clean[sync..];

    if payload.len() >= 4 {
        if let Some((_, _, first_frame_size, _)) = parse_mpeg_frame_info(&payload[..4]) {
            if first_frame_size >= 4
                && payload.len() >= first_frame_size + 4
                && is_valid_mpeg_header(&payload[first_frame_size..first_frame_size + 4])
            {
                let first_frame = &payload[..first_frame_size];
                if first_frame
                    .windows(4)
                    .any(|w| w == b"Xing" || w == b"Info" || w == b"VBRI")
                {
                    payload = &payload[first_frame_size..];
                }
            }
        }
    }

    let mut offset = 0usize;
    let mut frames_walked = 0usize;
    let mut total_frame_bytes = 0usize;
    let mut total_duration_secs = 0.0f64;

    while offset + 4 <= payload.len() && frames_walked < 4000 {
        let Some((_, sample_rate_hz, frame_size, samples_per_frame)) =
            parse_mpeg_frame_info(&payload[offset..offset + 4])
        else {
            break;
        };
        if frame_size < 4 || offset + frame_size > payload.len() {
            break;
        }
        total_frame_bytes += frame_size;
        total_duration_secs += (samples_per_frame as f64) / (sample_rate_hz as f64);
        frames_walked += 1;
        offset += frame_size;
    }

    let bitrate_bps = if frames_walked >= 2 && total_duration_secs > 0.0 {
        (((total_frame_bytes as f64 * 8.0) / total_duration_secs).round() as u32)
            .clamp(32_000, 320_000)
    } else {
        parse_mpeg_bitrate_bps(payload).unwrap_or(DEFAULT_BITRATE_BPS)
    };

    (payload.to_vec(), bitrate_bps)
}

fn scan_mp3_assets(dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for dir in dirs {
        if let Ok(entries) = std::fs::read_dir(dir) {
            let mut dir_tracks: Vec<PathBuf> = entries
                .filter_map(|e| e.ok().map(|entry| entry.path()))
                .filter(|p| p.is_file())
                .filter(|p| {
                    p.extension()
                        .and_then(|ext| ext.to_str())
                        .map(|ext| ext.eq_ignore_ascii_case("mp3"))
                        .unwrap_or(false)
                })
                .collect();
            dir_tracks.sort();
            for track in dir_tracks {
                if !found.contains(&track) {
                    found.push(track);
                }
            }
        }
    }
    found
}

fn format_track_label(path: &Path) -> String {
    path.file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("live.mp3")
        .to_string()
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

async fn push_chunk(state: &RadioState, chunk: Bytes) {
    state
        .last_chunk_unix_ms
        .store(now_unix_ms(), Ordering::Relaxed);
    {
        let mut ring = state.preroll.write().await;
        if ring.len() >= PREROLL_MAX_CHUNKS {
            ring.pop_front();
        }
        ring.push_back(chunk.clone());
    }
    let _ = state.tx.send(chunk);
}

pub fn shuffle_tracks(tracks: &mut [PathBuf], seed_extra: u64, last_played: Option<&Path>) {
    let len = tracks.len();
    if len <= 1 {
        return;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    let mut state = nanos ^ ((std::process::id() as u64) << 32) ^ seed_extra;
    if state == 0 {
        state = 0x9e37_79b9_7f4a_7c15;
    }
    let mut next_u64 = || {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    };
    for i in (1..len).rev() {
        let j = (next_u64() as usize) % (i + 1);
        tracks.swap(i, j);
    }
    if tracks.first().map(|p| p.as_path()) == last_played {
        tracks.swap(0, len - 1);
    }
}

async fn run_broadcaster(state: Arc<RadioState>) {
    let mut shuffle_bag: VecDeque<PathBuf> = VecDeque::new();
    let mut last_played: Option<PathBuf> = None;
    let mut cycle_counter: u64 = 0;
    let mut songs_since_short = 0u8;
    let mut short_news_index = 0usize;
    let mut last_full_bulletin: Option<std::time::Instant> = None;

    loop {
        let tracks = scan_mp3_assets(&state.media_dirs);
        let bulletin_dir = std::env::var_os("SIREN_BULLETIN_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_BULLETIN_DIR));
        let full = bulletin_dir.join("weekly_bulletin.mp3");
        let short = bulletin_dir.join(format!("short_news_{short_news_index}.mp3"));
        let full_due = full.is_file()
            && last_full_bulletin
                .map(|at| at.elapsed() >= Duration::from_secs(3600))
                .unwrap_or(true);
        let short_due =
            songs_since_short >= 3 && short_news_index < SHORT_NEWS_COUNT && short.is_file();
        if tracks.is_empty() && !full_due && !short_due {
            shuffle_bag.clear();
            {
                let mut meta = state.meta.write().await;
                meta.current_track = "awaiting-music-catalog".to_string();
                meta.playlist.clear();
                meta.bitrate_bps = DEFAULT_BITRATE_BPS;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
            continue;
        }

        if shuffle_bag.is_empty() {
            let mut bag = tracks.clone();
            cycle_counter = cycle_counter.wrapping_add(1);
            shuffle_tracks(&mut bag, cycle_counter, last_played.as_deref());
            shuffle_bag = VecDeque::from(bag);
        }

        let Some(selected) = (if full_due {
            Some(full.clone())
        } else if short_due {
            Some(short.clone())
        } else {
            shuffle_bag.pop_front()
        }) else {
            continue;
        };
        let track_name = format_track_label(&selected);
        let playlist_entries: Vec<PlaylistEntry> = tracks
            .iter()
            .map(|p| PlaylistEntry {
                filename: format_track_label(p),
                path: p.display().to_string(),
            })
            .collect();

        match tokio::fs::read(&selected).await {
            Ok(raw) => {
                let (frames, bitrate_bps) = prepare_mp3_frames(&raw);
                if frames.is_empty() {
                    warn!("Skipping empty MP3 payload: {}", selected.display());
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
                {
                    let mut meta = state.meta.write().await;
                    meta.current_track = track_name.clone();
                    meta.playlist = playlist_entries;
                    meta.bitrate_bps = bitrate_bps;
                }
                info!(
                    "Broadcasting 24/7 Siren Radio track '{}' [shuffle] ({} kbps, {} bytes)",
                    track_name,
                    bitrate_bps / 1000,
                    frames.len()
                );

                let base_chunk_ms =
                    ((CHUNK_BYTES as u64 * 8 * 1000) / bitrate_bps.max(32_000) as u64).max(10);
                let mut ticker = tokio::time::interval(Duration::from_millis(base_chunk_ms));
                ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

                let mut completed = true;
                for chunk in frames.chunks(CHUNK_BYTES) {
                    tokio::select! {
                        _ = ticker.tick() => {
                            push_chunk(&state, Bytes::copy_from_slice(chunk)).await;
                        }
                        _ = state.skip_notify.notified() => {
                            info!("Skipping to next random Siren Radio track on request");
                            completed = false;
                            break;
                        }
                    }
                }
                if full_due {
                    last_full_bulletin = Some(std::time::Instant::now());
                    songs_since_short = 0;
                    short_news_index = 0;
                    shuffle_bag.clear();
                } else if short_due {
                    songs_since_short = 0;
                    short_news_index += 1;
                } else {
                    last_played = Some(selected.clone());
                    if completed {
                        songs_since_short = songs_since_short.saturating_add(1);
                    }
                }
            }
            Err(err) => {
                warn!("Failed reading track {}: {}", selected.display(), err);
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

pub fn live_stream_headers(content_type: &'static str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-store, must-revalidate"),
    );
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("none"));
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("cross-origin"),
    );
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("icy-name"),
        HeaderValue::from_static("The Seven Daughters - 24/7 Siren Radio"),
    );
    headers.insert(
        HeaderName::from_static("icy-genre"),
        HeaderValue::from_static("Kuroshio Gyre Radio"),
    );
    headers
}

async fn corp_middleware(req: Request<Body>, next: Next) -> Response {
    let mut res = next.run(req).await;
    res.headers_mut().insert(
        HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("cross-origin"),
    );
    res
}

async fn get_status(State(state): State<Arc<RadioState>>) -> Json<serde_json::Value> {
    let daughter = SirenDaughter::current_utc();
    let uptime = state.start_time.elapsed().as_secs();
    let listeners = state.listeners_active.load(Ordering::Relaxed);
    let meta = state.meta.read().await.clone();
    let now_ms = now_unix_ms();
    let last_ms = state.last_chunk_unix_ms.load(Ordering::Relaxed);
    let chunk_idle_secs = (now_ms.saturating_sub(last_ms) as f64) / 1000.0;
    let last_chunk_timestamp = (last_ms as f64) / 1000.0;

    let now_playing = TrackInfo {
        title: format!("{} [{}]", daughter.title(), meta.current_track),
        artist: "The Seven Daughters".to_string(),
        daughter,
        frequency_hz: daughter.frequency_hz(),
        stream_url: "/live.mp3".to_string(),
    };

    Json(serde_json::json!({
        "status": "online",
        "live": true,
        "shuffle": true,
        "stream": "live.mp3",
        "last_chunk_timestamp": last_chunk_timestamp,
        "chunk_idle_secs": chunk_idle_secs,
        "now_playing": now_playing,
        "active_daughter": {
            "name": format!("{:?}", daughter),
            "freq": daughter.frequency_hz() as u32,
            "title": daughter.title(),
        },
        "current_track": meta.current_track,
        "playlist_count": meta.playlist.len(),
        "bitrate_kbps": meta.bitrate_bps / 1000,
        "listeners": listeners,
        "listeners_active": listeners,
        "uptime_secs": uptime,
    }))
}

fn escape_html(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

async fn get_web_player_page(State(state): State<Arc<RadioState>>) -> Html<String> {
    let daughter = SirenDaughter::current_utc();
    let meta = state.meta.read().await.clone();
    Html(format!(
        r#"<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Seven Daughters 24/7 Siren Radio</title></head><body style="margin:0;background:#070b14;color:#e2e8f0;font-family:system-ui,-apple-system,sans-serif;padding:2rem;display:flex;justify-content:center;"><main style="max-width:560px;width:100%;background:#0e171b;border:1px solid #233b47;border-radius:16px;padding:1.5rem 1.75rem;"><p style="margin:0 0 0.4rem;color:#5beaf2;font-size:0.8rem;font-weight:700;letter-spacing:0.08em;text-transform:uppercase;">Siren Frequency • Shuffle: ON</p><h1 style="margin:0 0 0.6rem;font-size:1.5rem;color:#9cf8ff;">Seven Daughters 24/7 Siren Radio</h1><p style="margin:0 0 0.4rem;color:#cbd5e1;">Host: <strong>{}</strong></p><p style="margin:0 0 0.4rem;color:#cbd5e1;">Current Track: <strong>{}</strong></p><p style="margin:0 0 0.9rem;color:#94a3b8;font-size:0.9rem;">Tracks indexed: {} &bull; {} kbps</p><audio controls autoplay src="/live.mp3" style="width:100%;max-width:520px;margin:1rem 0;"></audio><form method="post" action="/api/shuffle" style="margin-top:0.5rem;display:flex;gap:0.75rem;flex-wrap:wrap;align-items:center;"><button type="submit" style="padding:0.65rem 1.1rem;border-radius:10px;border:1px solid #5beaf2;background:#132a36;color:#9cf8ff;font-weight:700;cursor:pointer;">🎲 Skip to Next Random Track</button><a href="/live.mp3" style="color:#ff82dc;font-size:0.9rem;text-decoration:none;">Direct /live.mp3 stream &rarr;</a></form></main></body></html>"#,
        escape_html(daughter.title()),
        escape_html(&meta.current_track),
        meta.playlist.len(),
        meta.bitrate_bps / 1000,
    ))
}

async fn get_events_compat() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "status": "ok", "events": [] }))
}

async fn get_crates_compat(State(state): State<Arc<RadioState>>) -> Json<serde_json::Value> {
    let meta = state.meta.read().await.clone();
    Json(serde_json::json!({ "status": "ok", "tracks": meta.playlist }))
}

async fn post_control_compat(
    State(state): State<Arc<RadioState>>,
    Json(body): Json<serde_json::Value>,
) -> Json<serde_json::Value> {
    let skipped = matches!(
        body.get("action").and_then(|v| v.as_str()),
        Some("random" | "shuffle" | "skip" | "next")
    );
    if skipped {
        state.skip_notify.notify_one();
    }
    Json(serde_json::json!({ "status": "ok", "skipped": skipped, "accepted": body }))
}

async fn post_shuffle(State(state): State<Arc<RadioState>>) -> Response {
    state.skip_notify.notify_one();
    tokio::time::sleep(Duration::from_millis(60)).await;
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::SEE_OTHER;
    response
        .headers_mut()
        .insert(header::LOCATION, HeaderValue::from_static("/"));
    response
}

async fn post_crossfader_compat(Json(body): Json<serde_json::Value>) -> Json<serde_json::Value> {
    Json(serde_json::json!({ "status": "ok", "crossfader": body }))
}

async fn get_health() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "status": "ok",
        "service": "siren_radio_broadcaster",
        "live": true
    }))
}

async fn get_playlist(State(state): State<Arc<RadioState>>) -> Json<PlaylistResponse> {
    let meta = state.meta.read().await.clone();
    Json(PlaylistResponse {
        current_track: meta.current_track,
        playlist_count: meta.playlist.len(),
        tracks: meta.playlist,
    })
}

async fn get_live_stream(State(state): State<Arc<RadioState>>) -> Response {
    let guard = ListenerGuard::acquire(Arc::clone(&state.listeners_active));
    let rx = state.tx.subscribe();
    let mut preroll = state.preroll.read().await.clone();
    let is_wav = state.meta.read().await.current_track.ends_with(".wav");
    let content_type = if is_wav { "audio/wav" } else { "audio/mpeg" };

    if !is_wav {
        while let Some(front) = preroll.front_mut() {
            let sync = find_mpeg_frame_sync(front);
            if front.len() >= sync + 4 && is_valid_mpeg_header(&front[sync..sync + 4]) {
                if sync > 0 {
                    *front = front.slice(sync..);
                }
                break;
            }
            preroll.pop_front();
        }
    }

    struct StreamCursor {
        rx: broadcast::Receiver<Bytes>,
        preroll: VecDeque<Bytes>,
        _guard: ListenerGuard,
    }

    let cursor = StreamCursor {
        rx,
        preroll,
        _guard: guard,
    };

    let audio_stream = stream::unfold(cursor, |mut st| async move {
        if let Some(chunk) = st.preroll.pop_front() {
            return Some((Ok::<Bytes, Infallible>(chunk), st));
        }
        loop {
            match st.rx.recv().await {
                Ok(chunk) => return Some((Ok::<Bytes, Infallible>(chunk), st)),
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    });

    let mut response = Response::new(Body::from_stream(audio_stream));
    *response.status_mut() = StatusCode::OK;
    *response.headers_mut() = live_stream_headers(content_type);
    response
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();

    let port = std::env::var("STREAM_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(8082);

    let mut media_dirs = Vec::new();
    if let Ok(env_dir) = std::env::var("RADIO_MEDIA_DIR") {
        if !env_dir.trim().is_empty() {
            media_dirs.push(PathBuf::from(env_dir));
        }
    }
    media_dirs.push(PathBuf::from(
        "/home/zero/siren-radio/broadcast_engine/audio_output/music",
    ));
    media_dirs.push(PathBuf::from(
        "/home/zero/siren-radio/broadcast_engine/audio_output/music/liked_pool",
    ));
    media_dirs.push(PathBuf::from("/home/zero/siren-radio"));
    media_dirs.push(PathBuf::from(
        "/home/zero/projects/Kuroshio Gyre/audio_output",
    ));

    let (tx, _) = broadcast::channel::<Bytes>(BROADCAST_CAPACITY);
    let initial_tracks = scan_mp3_assets(&media_dirs);
    let initial_track = initial_tracks
        .first()
        .map(|p| format_track_label(p))
        .unwrap_or_else(|| "initializing".to_string());
    let initial_playlist: Vec<PlaylistEntry> = initial_tracks
        .iter()
        .map(|p| PlaylistEntry {
            filename: format_track_label(p),
            path: p.display().to_string(),
        })
        .collect();

    let state = Arc::new(RadioState {
        start_time: std::time::Instant::now(),
        media_dirs,
        tx,
        preroll: RwLock::new(VecDeque::with_capacity(PREROLL_MAX_CHUNKS)),
        meta: RwLock::new(BroadcastMeta {
            current_track: initial_track,
            playlist: initial_playlist,
            bitrate_bps: DEFAULT_BITRATE_BPS,
        }),
        listeners_active: Arc::new(AtomicU32::new(0)),
        last_chunk_unix_ms: AtomicU64::new(now_unix_ms()),
        skip_notify: Arc::new(tokio::sync::Notify::new()),
    });

    tokio::spawn(run_broadcaster(Arc::clone(&state)));

    let app = Router::new()
        .route("/", get(get_web_player_page))
        .route("/api/status", get(get_status))
        .route("/status", get(get_status))
        .route("/health", get(get_health))
        .route("/api/playlist", get(get_playlist))
        .route("/api/events", get(get_events_compat))
        .route("/api/crates", get(get_crates_compat))
        .route("/api/control", post(post_control_compat))
        .route("/api/shuffle", post(post_shuffle))
        .route("/api/crossfader", post(post_crossfader_compat))
        .route("/live.mp3", get(get_live_stream))
        .route("/stream", get(get_live_stream))
        .layer(middleware::from_fn(corp_middleware))
        .layer(CorsLayer::permissive())
        .with_state(state);

    let addr = format!("0.0.0.0:{}", port);
    info!(
        "Seven Daughters Siren Radio Broadcaster (Rust 24/7 Live Hub) listening on http://{}",
        addr
    );

    let listener = tokio::net::TcpListener::bind(&addr).await?;
    axum::serve(listener, app).await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_skip_id3v2_header_and_id3v1_tail() {
        let mut buf = Vec::new();
        // ID3v2 header declaring 4-byte tag body (syncsafe 0x00 0x00 0x00 0x04)
        buf.extend_from_slice(b"ID3\x04\x00\x00\x00\x00\x00\x04");
        buf.extend_from_slice(b"META");
        // MPEG1 Layer III 320 kbps 44.1 kHz frame header (0xFF 0xFB 0xE0 0x00)
        buf.extend_from_slice(&[0xFF, 0xFB, 0xE0, 0x00, 0xAA, 0xBB]);
        // ID3v1 tail (128 bytes starting with TAG)
        buf.extend_from_slice(b"TAG");
        buf.extend_from_slice(&[0u8; 125]);

        let (frames, bitrate) = prepare_mp3_frames(&buf);
        assert_eq!(frames, vec![0xFF, 0xFB, 0xE0, 0x00, 0xAA, 0xBB]);
        assert_eq!(bitrate, 320_000);
    }

    #[test]
    fn test_parse_mpeg1_layer3_320kbps_header() {
        // 0xFF 0xFB = MPEG-1 Layer III without CRC; 0xE0 = 320 kbps, 44.1 kHz
        assert_eq!(
            parse_mpeg_bitrate_bps(&[0xFF, 0xFB, 0xE0, 0x00]),
            Some(320_000)
        );
        // 0x90 = 128 kbps
        assert_eq!(
            parse_mpeg_bitrate_bps(&[0xFF, 0xFB, 0x90, 0x00]),
            Some(128_000)
        );
        assert_eq!(parse_mpeg_bitrate_bps(&[0x00, 0x00, 0x00, 0x00]), None);
    }

    #[test]
    fn test_find_mpeg_frame_sync() {
        let data = [0x01, 0x02, 0xFF, 0x00, 0xFF, 0xFB, 0xE0, 0x00, 0x99];
        assert_eq!(find_mpeg_frame_sync(&data), 4);
    }

    #[test]
    fn test_live_headers_include_corp_and_no_range() {
        let headers = live_stream_headers("audio/mpeg");
        assert_eq!(
            headers
                .get("cross-origin-resource-policy")
                .and_then(|v| v.to_str().ok()),
            Some("cross-origin")
        );
        assert_eq!(
            headers
                .get(header::ACCEPT_RANGES)
                .and_then(|v| v.to_str().ok()),
            Some("none")
        );
        assert!(headers.get(header::CONTENT_LENGTH).is_none());
    }

    #[test]
    fn test_vbr_xing_header_frame_skipped_and_true_bitrate_computed() {
        // 64 kbps MPEG-1 Layer III @ 44.1 kHz (0xFF 0xFB 0x50 0x00) => frame size = 208 bytes
        let xing_size = (144 * 64_000usize) / 44_100;
        let mut xing_frame = vec![0u8; xing_size];
        xing_frame[..4].copy_from_slice(&[0xFF, 0xFB, 0x50, 0x00]);
        xing_frame[36..40].copy_from_slice(b"Xing");

        // 256 kbps MPEG-1 Layer III @ 44.1 kHz (0xFF 0xFB 0xD0 0x00) => frame size = 835 bytes
        let audio_size = (144 * 256_000usize) / 44_100;
        let mut audio_frame = vec![0xAAu8; audio_size];
        audio_frame[..4].copy_from_slice(&[0xFF, 0xFB, 0xD0, 0x00]);

        let mut raw = Vec::new();
        raw.extend_from_slice(&xing_frame);
        raw.extend_from_slice(&audio_frame);
        raw.extend_from_slice(&audio_frame);
        raw.extend_from_slice(&audio_frame);

        let (frames, bitrate_bps) = prepare_mp3_frames(&raw);
        assert_eq!(frames.len(), audio_size * 3);
        assert_eq!(&frames[..4], &[0xFF, 0xFB, 0xD0, 0x00]);
        assert!(
            (255_500..=256_500).contains(&bitrate_bps),
            "got {bitrate_bps}"
        );
    }

    #[test]
    fn test_shuffle_tracks_randomizes_and_avoids_immediate_repeat() {
        let base: Vec<PathBuf> = (0..16)
            .map(|i| PathBuf::from(format!("track_{i:02}.mp3")))
            .collect();
        let mut shuffled = base.clone();
        shuffle_tracks(&mut shuffled, 42, None);
        assert_eq!(shuffled.len(), base.len());
        assert_ne!(shuffled, base);

        for seed in 1..25u64 {
            let last = PathBuf::from("track_07.mp3");
            let mut next_cycle = base.clone();
            shuffle_tracks(&mut next_cycle, seed, Some(last.as_path()));
            assert_ne!(next_cycle.first().unwrap(), &last);
        }
    }
}
