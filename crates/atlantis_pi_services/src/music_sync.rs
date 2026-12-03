//! Pure-Rust Autonomous Spotify & YouTube Music Sync Daemon for Screen Pi (`10.0.0.60`).
//!
//! - Reads `/home/zero/theater_radio/crates.json` (or `CRATES_JSON_PATH`)
//! - Optionally syncs Spotify Liked Songs (`/v1/me/tracks`) via OAuth refresh token
//!   or public playlists (`open.spotify.com/embed/playlist/<id>`) from `spotify.env`
//! - Skips tracks already present in `RADIO_MEDIA_DIR` (handling numbered filenames,
//!   `feat.` variants, and `__artist` suffixes)
//! - Fetches missing full-length tracks (> 75s) from YouTube / YouTube Music via `yt-dlp`
//!   and atomically moves verified >500 KB `.mp3` files into `RADIO_MEDIA_DIR`

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const DEFAULT_CRATES_PATH: &str = "/home/zero/theater_radio/crates.json";
const DEFAULT_MEDIA_DIR: &str = "/home/zero/siren-radio/broadcast_engine/audio_output/music";
const DEFAULT_SPOTIFY_ENV: &str = "/home/zero/.config/siren-radio/spotify.env";
const DEFAULT_WORK_DIR: &str = "/tmp/siren_sync_work";
const MIN_VERIFIED_MP3_BYTES: u64 = 500_000;
const DEFAULT_MAX_BATCH: usize = 40;
const MAX_SPOTIFY_TRACKS: usize = 5_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CrateTrack {
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub artist: String,
    #[serde(default)]
    pub bpm: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub album: Option<String>,
    #[serde(default)]
    pub spotify_id: Option<String>,
    #[serde(default)]
    pub cover_url: Option<String>,
    #[serde(default)]
    pub spotify_url: Option<String>,
    #[serde(default)]
    pub spotify_embed_url: Option<String>,
    #[serde(flatten)]
    pub extra: HashMap<String, Value>,
}

#[derive(Debug, Clone)]
struct SyncConfig {
    crates_path: PathBuf,
    media_dir: PathBuf,
    spotify_env_path: PathBuf,
    work_dir: PathBuf,
    yt_dlp_bin: String,
    max_batch: usize,
    dry_run: bool,
}

fn parse_env_file(path: &Path) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Ok(raw) = fs::read_to_string(path) else {
        return map;
    };
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cleaned = trimmed.strip_prefix("export ").unwrap_or(trimmed);
        if let Some((k, v)) = cleaned.split_once('=') {
            let key = k.trim().to_string();
            let val = v.trim().trim_matches('"').trim_matches('\'').trim().to_string();
            if !key.is_empty() && !val.is_empty() {
                map.insert(key, val);
            }
        }
    }
    map
}

fn resolve_setting(file_vars: &HashMap<String, String>, key: &str) -> Option<String> {
    if let Ok(v) = std::env::var(key) {
        let t = v.trim().to_string();
        if !t.is_empty() {
            return Some(t);
        }
    }
    file_vars.get(key).cloned().filter(|s| !s.trim().is_empty())
}

fn resolve_yt_dlp_bin() -> String {
    if let Ok(v) = std::env::var("YT_DLP_BIN") {
        if !v.trim().is_empty() {
            return v;
        }
    }
    let home_local = std::env::var("HOME")
        .map(|h| format!("{}/.local/bin/yt-dlp", h.trim_end_matches('/')))
        .unwrap_or_else(|_| "/home/zero/.local/bin/yt-dlp".to_string());
    if Path::new(&home_local).exists() {
        return home_local;
    }
    "yt-dlp".to_string()
}

pub fn strip_leading_track_num(stem: &str) -> &str {
    let bytes = stem.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i > 0 && i < bytes.len() && (bytes[i] == b'_' || bytes[i] == b'-') {
        &stem[i + 1..]
    } else {
        stem
    }
}

pub fn strip_feat_suffix(input: &str) -> String {
    let lower = input.to_lowercase();
    let mut cut = input.len();
    for marker in [
        " (feat.",
        " (feat ",
        " [feat.",
        " [feat ",
        " - feat.",
        " - feat ",
        "_feat._",
        "_feat_",
        "_-_feat",
        " (ft.",
        " (ft ",
        " feat.",
        " feat ",
    ] {
        if let Some(idx) = lower.find(marker) {
            cut = cut.min(idx);
        }
    }
    input[..cut].trim().to_string()
}

pub fn normalize_alnum(input: &str) -> String {
    input
        .chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect()
}

pub fn slugify_part(input: &str, max_len: usize) -> String {
    let mut out = String::new();
    let mut prev_underscore = false;
    for ch in input.chars().flat_map(|c| c.to_lowercase()) {
        if ch.is_alphanumeric() {
            out.push(ch);
            prev_underscore = false;
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
        if out.len() >= max_len {
            break;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        "track".to_string()
    } else {
        out
    }
}

pub fn build_output_stem(title: &str, artist: &str) -> String {
    let t = slugify_part(title, 64);
    let a = slugify_part(artist, 40);
    format!("{}__{}", t, a)
}

#[derive(Debug, Clone)]
pub struct ExistingLibrary {
    exact_norms: HashSet<String>,
    core_norms: Vec<String>,
}

impl ExistingLibrary {
    pub fn from_filenames<I, S>(stems: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut exact_norms = HashSet::new();
        let mut core_norms = Vec::new();
        for s in stems {
            let no_num = strip_leading_track_num(s.as_ref());
            let head = no_num.split("__").next().unwrap_or(no_num);
            for cand in [no_num, head] {
                let full = normalize_alnum(cand);
                if !full.is_empty() {
                    exact_norms.insert(full.clone());
                }
                let core = normalize_alnum(&strip_feat_suffix(cand));
                if !core.is_empty() {
                    exact_norms.insert(core.clone());
                    if core.len() >= 8 {
                        core_norms.push(core);
                    }
                }
            }
        }
        Self {
            exact_norms,
            core_norms,
        }
    }

    pub fn scan_dir(media_dir: &Path) -> Self {
        let mut stems = Vec::new();
        if let Ok(entries) = fs::read_dir(media_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()).map(|e| e.eq_ignore_ascii_case("mp3")) == Some(true) {
                    if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                        stems.push(stem.to_string());
                    }
                }
            }
        }
        Self::from_filenames(stems)
    }

    pub fn contains_track(&self, title: &str, artist: &str) -> bool {
        let t_full = normalize_alnum(title);
        let t_core = normalize_alnum(&strip_feat_suffix(title));
        let ta_full = normalize_alnum(&format!("{}{}", title, artist));
        let tac_full = normalize_alnum(&format!("{}{}", strip_feat_suffix(title), artist));

        for candidate in [&t_full, &t_core, &ta_full, &tac_full] {
            if !candidate.is_empty() && self.exact_norms.contains(candidate.as_str()) {
                return true;
            }
        }
        if t_core.len() >= 10 {
            for existing in &self.core_norms {
                if existing.starts_with(&t_core) || t_core.starts_with(existing) {
                    return true;
                }
            }
        }
        false
    }
}

pub fn merge_tracks(existing: &mut Vec<CrateTrack>, incoming: Vec<CrateTrack>) -> usize {
    let mut seen_ids: HashSet<String> = existing
        .iter()
        .filter_map(|t| t.spotify_id.as_ref().map(|s| s.trim().to_string()))
        .filter(|s| !s.is_empty())
        .collect();
    let mut seen_keys: HashSet<String> = existing
        .iter()
        .map(|t| format!("{}|{}", normalize_alnum(&t.title), normalize_alnum(&t.artist)))
        .collect();

    let mut added = 0;
    for track in incoming {
        let title_norm = normalize_alnum(&track.title);
        if title_norm.is_empty() {
            continue;
        }
        let key = format!("{}|{}", title_norm, normalize_alnum(&track.artist));
        let id_opt = track
            .spotify_id
            .as_ref()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        if let Some(ref id) = id_opt {
            if seen_ids.contains(id) {
                continue;
            }
        }
        if seen_keys.contains(&key) {
            continue;
        }
        if let Some(id) = id_opt {
            seen_ids.insert(id);
        }
        seen_keys.insert(key);
        existing.push(track);
        added += 1;
    }
    added
}

fn fetch_spotify_liked_tracks(
    client_id: &str,
    client_secret: &str,
    refresh_token: &str,
) -> Result<Vec<CrateTrack>, String> {
    let tok_out = Command::new("curl")
        .args([
            "-fsS",
            "--max-time",
            "15",
            "-X",
            "POST",
            "https://accounts.spotify.com/api/token",
            "-u",
            &format!("{}:{}", client_id, client_secret),
            "-d",
            &format!("grant_type=refresh_token&refresh_token={}", refresh_token),
        ])
        .output()
        .map_err(|e| format!("Failed spawning curl for Spotify OAuth: {}", e))?;

    if !tok_out.status.success() {
        return Err(format!(
            "Spotify OAuth refresh failed (exit {:?})",
            tok_out.status.code()
        ));
    }

    let tok_json: Value = serde_json::from_slice(&tok_out.stdout)
        .map_err(|e| format!("Invalid Spotify token JSON: {}", e))?;
    let access_token = tok_json["access_token"]
        .as_str()
        .ok_or_else(|| "Spotify response missing access_token".to_string())?;

    let mut tracks = Vec::new();
    let mut offset = 0usize;
    while tracks.len() < MAX_SPOTIFY_TRACKS {
        let url = format!("https://api.spotify.com/v1/me/tracks?limit=50&offset={}", offset);
        let page_out = Command::new("curl")
            .args([
                "-fsS",
                "--max-time",
                "15",
                "-H",
                &format!("Authorization: Bearer {}", access_token),
                &url,
            ])
            .output()
            .map_err(|e| format!("Failed fetching Spotify tracks page: {}", e))?;

        if !page_out.status.success() {
            return Err(format!(
                "Spotify /v1/me/tracks offset {} failed (exit {:?})",
                offset,
                page_out.status.code()
            ));
        }

        let page: Value = serde_json::from_slice(&page_out.stdout)
            .map_err(|e| format!("Invalid Spotify tracks page JSON: {}", e))?;
        let Some(items) = page["items"].as_array() else {
            break;
        };
        if items.is_empty() {
            break;
        }
        for item in items {
            let tr = &item["track"];
            let Some(title) = tr["name"].as_str() else {
                continue;
            };
            let artist = tr["artists"]
                .as_array()
                .and_then(|arr| arr.first())
                .and_then(|a| a["name"].as_str())
                .unwrap_or("Unknown Artist")
                .to_string();
            let id = tr["id"].as_str().map(|s| s.to_string());
            let album = tr["album"]["name"].as_str().map(|s| s.to_string());
            let cover = tr["album"]["images"]
                .as_array()
                .and_then(|imgs| imgs.first())
                .and_then(|i| i["url"].as_str())
                .map(|s| s.to_string());

            tracks.push(CrateTrack {
                title: title.to_string(),
                artist,
                bpm: Some("120.0".to_string()),
                source: Some("💚 Liked Songs (Spotify OAuth)".to_string()),
                album,
                spotify_id: id.clone(),
                cover_url: cover,
                spotify_url: id.as_ref().map(|i| format!("https://open.spotify.com/track/{}", i)),
                spotify_embed_url: id.map(|i| format!("https://open.spotify.com/embed/track/{}", i)),
                extra: HashMap::new(),
            });
        }
        if page["next"].is_null() {
            break;
        }
        offset += items.len();
    }
    Ok(tracks)
}

fn fetch_public_spotify_playlist(playlist_id: &str) -> Result<Vec<CrateTrack>, String> {
    let clean_id = playlist_id
        .trim()
        .rsplit('/')
        .next()
        .unwrap_or(playlist_id)
        .split('?')
        .next()
        .unwrap_or(playlist_id)
        .trim();
    if clean_id.is_empty() {
        return Ok(Vec::new());
    }
    let url = format!("https://open.spotify.com/embed/playlist/{}", clean_id);
    let out = Command::new("curl")
        .args([
            "-fsSL",
            "--max-time",
            "15",
            "-A",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
            &url,
        ])
        .output()
        .map_err(|e| format!("Failed fetching Spotify playlist {}: {}", clean_id, e))?;
    if !out.status.success() {
        return Err(format!("Spotify embed HTTP error for {}", clean_id));
    }
    let html = String::from_utf8_lossy(&out.stdout);
    let marker = "id=\"__NEXT_DATA__\"";
    let Some(pos) = html.find(marker) else {
        return Err("Spotify embed missing __NEXT_DATA__".to_string());
    };
    let after_tag = &html[pos..];
    let Some(gt) = after_tag.find('>') else {
        return Err("Malformed __NEXT_DATA__ script tag".to_string());
    };
    let json_start = &after_tag[gt + 1..];
    let Some(end_script) = json_start.find("</script>") else {
        return Err("Unterminated __NEXT_DATA__ script tag".to_string());
    };
    let next_data: Value = serde_json::from_str(json_start[..end_script].trim())
        .map_err(|e| format!("Invalid __NEXT_DATA__ JSON: {}", e))?;
    let entity = &next_data["props"]["pageProps"]["state"]["data"]["entity"];
    let playlist_name = entity["name"]
        .as_str()
        .unwrap_or("Spotify Public Playlist")
        .to_string();
    let Some(track_list) = entity["trackList"].as_array() else {
        return Ok(Vec::new());
    };

    let mut tracks = Vec::new();
    for item in track_list {
        let Some(title) = item["title"].as_str() else {
            continue;
        };
        let artist = item["subtitle"].as_str().unwrap_or("Unknown Artist").to_string();
        let uri_id = item["uri"]
            .as_str()
            .and_then(|u| u.rsplit(':').next())
            .map(|s| s.to_string());
        tracks.push(CrateTrack {
            title: title.to_string(),
            artist,
            bpm: Some("120.0".to_string()),
            source: Some(playlist_name.clone()),
            album: Some(playlist_name.clone()),
            spotify_id: uri_id,
            cover_url: None,
            spotify_url: None,
            spotify_embed_url: None,
            extra: HashMap::new(),
        });
    }
    Ok(tracks)
}

fn save_crates_atomic(path: &Path, tracks: &[CrateTrack]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let tmp_path = path.with_extension("json.tmp");
    let json = serde_json::to_string_pretty(tracks)
        .map_err(|e| format!("Serialize crates error: {}", e))?;
    fs::write(&tmp_path, json).map_err(|e| format!("Write temp crates error: {}", e))?;
    fs::rename(&tmp_path, path).map_err(|e| format!("Rename crates error: {}", e))?;
    Ok(())
}

fn download_track_via_ytdlp(cfg: &SyncConfig, track: &CrateTrack) -> Result<PathBuf, String> {
    fs::create_dir_all(&cfg.work_dir).map_err(|e| format!("Create work dir failed: {}", e))?;
    let stem = build_output_stem(&track.title, &track.artist);
    let tmp_template = cfg.work_dir.join(format!("{}.%(ext)s", stem));
    let tmp_mp3 = cfg.work_dir.join(format!("{}.mp3", stem));
    let _ = fs::remove_file(&tmp_mp3);

    let query = format!("ytsearch1:{} - {} official audio", track.artist, track.title);
    let status = Command::new(&cfg.yt_dlp_bin)
        .args([
            "--no-playlist",
            "-x",
            "--audio-format",
            "mp3",
            "--audio-quality",
            "0",
            "--match-filter",
            "duration > 75 & duration < 900",
            "--no-progress",
            "-o",
            tmp_template.to_string_lossy().as_ref(),
            &query,
        ])
        .status()
        .map_err(|e| format!("Failed invoking yt-dlp ({}): {}", cfg.yt_dlp_bin, e))?;

    if !status.success() {
        let _ = fs::remove_file(&tmp_mp3);
        return Err(format!("yt-dlp exited with {:?}", status.code()));
    }

    let meta = fs::metadata(&tmp_mp3)
        .map_err(|_| format!("yt-dlp produced no MP3 for {}", stem))?;
    if meta.len() < MIN_VERIFIED_MP3_BYTES {
        let _ = fs::remove_file(&tmp_mp3);
        return Err(format!(
            "Downloaded MP3 too small ({} bytes < {}), rejected",
            meta.len(),
            MIN_VERIFIED_MP3_BYTES
        ));
    }

    fs::create_dir_all(&cfg.media_dir).map_err(|e| format!("Create media_dir failed: {}", e))?;
    let dest_tmp = cfg.media_dir.join(format!(".{}.mp3.tmp", stem));
    let dest_final = cfg.media_dir.join(format!("{}.mp3", stem));
    fs::copy(&tmp_mp3, &dest_tmp).map_err(|e| format!("Copy to media_dir failed: {}", e))?;
    let _ = fs::remove_file(&tmp_mp3);
    fs::rename(&dest_tmp, &dest_final).map_err(|e| format!("Rename in media_dir failed: {}", e))?;
    Ok(dest_final)
}

fn parse_config() -> SyncConfig {
    let mut max_batch = std::env::var("MAX_BATCH")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(DEFAULT_MAX_BATCH);
    let mut dry_run = false;

    let args: Vec<String> = std::env::args().collect();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--dry-run" => dry_run = true,
            "--limit" if i + 1 < args.len() => {
                if let Ok(n) = args[i + 1].parse::<usize>() {
                    max_batch = n;
                }
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }

    SyncConfig {
        crates_path: PathBuf::from(
            std::env::var("CRATES_JSON_PATH").unwrap_or_else(|_| DEFAULT_CRATES_PATH.to_string()),
        ),
        media_dir: PathBuf::from(
            std::env::var("RADIO_MEDIA_DIR").unwrap_or_else(|_| DEFAULT_MEDIA_DIR.to_string()),
        ),
        spotify_env_path: PathBuf::from(
            std::env::var("SPOTIFY_ENV_PATH").unwrap_or_else(|_| DEFAULT_SPOTIFY_ENV.to_string()),
        ),
        work_dir: PathBuf::from(
            std::env::var("SIREN_SYNC_WORK_DIR").unwrap_or_else(|_| DEFAULT_WORK_DIR.to_string()),
        ),
        yt_dlp_bin: resolve_yt_dlp_bin(),
        max_batch,
        dry_run,
    }
}

fn main() {
    let cfg = parse_config();
    let file_vars = parse_env_file(&cfg.spotify_env_path);

    let raw_crates = fs::read_to_string(&cfg.crates_path).unwrap_or_else(|e| {
        eprintln!(
            "[siren_music_sync] Failed reading {}: {} (starting empty)",
            cfg.crates_path.display(),
            e
        );
        "[]".to_string()
    });
    let mut tracks: Vec<CrateTrack> = serde_json::from_str(&raw_crates).unwrap_or_else(|e| {
        eprintln!("[siren_music_sync] Invalid crates.json: {}", e);
        Vec::new()
    });
    let initial_crate_count = tracks.len();

    // Optional Spotify OAuth Liked Songs sync (runs when credentials are supplied in spotify.env or env)
    if let (Some(cid), Some(csec), Some(rtok)) = (
        resolve_setting(&file_vars, "SPOTIFY_CLIENT_ID"),
        resolve_setting(&file_vars, "SPOTIFY_CLIENT_SECRET"),
        resolve_setting(&file_vars, "SPOTIFY_REFRESH_TOKEN"),
    ) {
        if !cfg.dry_run {
            match fetch_spotify_liked_tracks(&cid, &csec, &rtok) {
                Ok(liked) => {
                    let fetched = liked.len();
                    let added = merge_tracks(&mut tracks, liked);
                    println!(
                        "[siren_music_sync] Spotify Liked Songs fetched={}, newly merged={}",
                        fetched, added
                    );
                }
                Err(err) => {
                    eprintln!("[siren_music_sync] Spotify OAuth sync skipped: {}", err);
                }
            }
        } else {
            println!("[siren_music_sync] Dry run: Spotify OAuth credentials configured.");
        }
    }

    // Optional Public Spotify Playlist mirror sync
    if let Some(ids) = resolve_setting(&file_vars, "SPOTIFY_PUBLIC_PLAYLIST_IDS") {
        if !cfg.dry_run {
            for pid in ids.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                match fetch_public_spotify_playlist(pid) {
                    Ok(plist_tracks) => {
                        let fetched = plist_tracks.len();
                        let added = merge_tracks(&mut tracks, plist_tracks);
                        println!(
                            "[siren_music_sync] Spotify playlist {} fetched={}, newly merged={}",
                            pid, fetched, added
                        );
                    }
                    Err(err) => {
                        eprintln!(
                            "[siren_music_sync] Playlist {} fetch failed: {}",
                            pid, err
                        );
                    }
                }
            }
        }
    }

    if tracks.len() > initial_crate_count && !cfg.dry_run {
        if let Err(err) = save_crates_atomic(&cfg.crates_path, &tracks) {
            eprintln!("[siren_music_sync] Failed saving updated crates.json: {}", err);
        }
    }

    let library = ExistingLibrary::scan_dir(&cfg.media_dir);
    let mut already_present = 0usize;
    let mut missing: Vec<&CrateTrack> = Vec::new();
    for track in &tracks {
        if library.contains_track(&track.title, &track.artist) {
            already_present += 1;
        } else {
            missing.push(track);
        }
    }

    println!(
        "[siren_music_sync] Catalog: {} tracks | Existing matched: {} | Missing queued: {} | Batch limit: {}",
        tracks.len(),
        already_present,
        missing.len(),
        cfg.max_batch
    );

    if cfg.dry_run {
        for (idx, tr) in missing.iter().take(15).enumerate() {
            println!(
                "  [DRY-RUN {:02}] {} - {} -> {}.mp3",
                idx + 1,
                tr.artist,
                tr.title,
                build_output_stem(&tr.title, &tr.artist)
            );
        }
        return;
    }

    let mut downloaded = 0usize;
    let mut failed = 0usize;
    for track in missing.into_iter().take(cfg.max_batch) {
        println!(
            "[siren_music_sync] Fetching: {} - {}",
            track.artist, track.title
        );
        match download_track_via_ytdlp(&cfg, track) {
            Ok(path) => {
                downloaded += 1;
                println!("[siren_music_sync] Saved -> {}", path.display());
            }
            Err(err) => {
                failed += 1;
                eprintln!(
                    "[siren_music_sync] Failed '{} - {}': {}",
                    track.artist, track.title, err
                );
            }
        }
    }

    println!(
        "[siren_music_sync] Batch complete: downloaded={}, failed={}",
        downloaded, failed
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_and_match_numbered_mp3s() {
        let lib = ExistingLibrary::from_filenames([
            "01_burn_feat._ava_max",
            "02_chineke",
            "03_catch_me_if_you_can_-_feat._jid",
            "24_you_mean_the_world_to_me_feat._leon_thom",
            "starlight_-_skrillex__ring_noo",
            "wtf_goin_feat_21_savage",
        ]);

        assert!(lib.contains_track("BURN (feat. Ava Max)", "BigXthaPlug"));
        assert!(lib.contains_track("CHINEKE", "Tobe Nwigwe"));
        assert!(lib.contains_track("Catch Me If You Can - feat. JID", "Joyce Wrice"));
        assert!(lib.contains_track("You Mean The World To Me (feat. Leon Thomas)", "Someone"));
        assert!(!lib.contains_track("Never Gonna Give You Up", "Rick Astley"));
    }

    #[test]
    fn test_crates_merge_deduplicates_id_and_title_artist() {
        let mut base = vec![CrateTrack {
            title: "BURN (feat. Ava Max)".to_string(),
            artist: "BigXthaPlug".to_string(),
            bpm: Some("124.0".to_string()),
            source: Some("Liked".to_string()),
            album: None,
            spotify_id: Some("oRDqN0NcZNs".to_string()),
            cover_url: None,
            spotify_url: None,
            spotify_embed_url: None,
            extra: HashMap::new(),
        }];

        let incoming = vec![
            CrateTrack {
                title: "BURN (feat. Ava Max)".to_string(),
                artist: "BigXthaPlug".to_string(),
                bpm: None,
                source: None,
                album: None,
                spotify_id: Some("oRDqN0NcZNs".to_string()),
                cover_url: None,
                spotify_url: None,
                spotify_embed_url: None,
                extra: HashMap::new(),
            },
            CrateTrack {
                title: "Fresh Track".to_string(),
                artist: "Seven Daughters".to_string(),
                bpm: Some("128.0".to_string()),
                source: Some("Liked".to_string()),
                album: None,
                spotify_id: Some("fresh123".to_string()),
                cover_url: None,
                spotify_url: None,
                spotify_embed_url: None,
                extra: HashMap::new(),
            },
        ];

        let added = merge_tracks(&mut base, incoming);
        assert_eq!(added, 1);
        assert_eq!(base.len(), 2);
    }

    #[test]
    fn test_output_stem_sanitization() {
        let stem = build_output_stem("BURN (feat. Ava Max)!", "BigXthaPlug / Remix");
        assert_eq!(stem, "burn_feat_ava_max__bigxthaplug_remix");
    }
}
