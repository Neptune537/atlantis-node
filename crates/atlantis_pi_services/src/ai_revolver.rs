//! # Kuroshio Gyre AI Model Revolver Gateway (Pure Rust)
//!
//! Pure Rust AI gateway on port 8084:
//! - Rotates through Free Tier chambers (Groq, OpenRouter DeepSeek/Llama, Cloudflare AI, Ollama LAN)
//! - Direct model routing for Gemini 4 (`gemini-4-hydrogen`, `gemini-4-argon`, `gemini-4-carbon`,
//!   `gemini-3.5-flash-lite`) via the **Gemini Interactions API v1** (`POST /v1/interactions`)
//!   and OpenAI (`gpt-4o`, `o3-mini`)
//! - Supports multimodal image/document inputs and live Server-Sent Events (`stream: true`)
//! - Fetches API keys securely from the ChaCha20-Poly1305 Atlantis Cluster Vault (`:8081`)
//!   using `X-Atlantis-Vault-Token`
//! - Exposes `/health`, `/v1/health`, `/v1/models`, `/v1/chat/completions`, `/chat/completions`,
//!   and MiniMax-H3 video routes (`/v2/video_generation`, `/v1/media/chambers`)

use ai_gate::{
    is_media_only_chamber, media_chamber_modality, AiModelRevolver, ChamberStatus,
    ChamberWeightProfile, RevolverChamber, RevolverFireResult,
};
use axum::{
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Response,
    },
    routing::{get, post},
    Json, Router,
};
use futures_util::stream;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::convert::Infallible;
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::{mpsc, Mutex};
use tower_http::cors::CorsLayer;
use tracing::{info, warn};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessageReq {
    pub role: String,
    pub content: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatCompletionRequest {
    pub messages: Vec<ChatMessageReq>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub stream: Option<bool>,
    #[serde(default)]
    pub max_tokens: Option<usize>,
    #[serde(default)]
    pub temperature: Option<f32>,
    #[serde(default)]
    pub thinking_level: Option<String>,
    #[serde(default)]
    pub chamber_weights: Option<Vec<ChamberWeightProfile>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatCompletionChoice {
    pub index: usize,
    pub message: ChatMessageResp,
    pub finish_reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessageResp {
    pub role: String,
    pub content: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevolverTier {
    Local,
    Free,
    Paid,
}

impl RevolverTier {
    pub fn as_str(self) -> &'static str {
        match self {
            RevolverTier::Local => "local",
            RevolverTier::Free => "free",
            RevolverTier::Paid => "paid",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "local" | "ollama" | "light" | "tier:local" | "kuroshio-light" => {
                Some(RevolverTier::Local)
            }
            "free" | "default" | "normal" | "tier:free" | "kuroshio-normal" => {
                Some(RevolverTier::Free)
            }
            "paid" | "complex" | "heavy" | "tier:paid" | "kuroshio-complex" => {
                Some(RevolverTier::Paid)
            }
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TierUsageBucket {
    pub requests: u64,
    pub fallbacks_down: u64,
    #[serde(default)]
    pub last_model: Option<String>,
    #[serde(default)]
    pub last_chamber: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TierUsageTotals {
    pub local: TierUsageBucket,
    pub free: TierUsageBucket,
    pub paid: TierUsageBucket,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatCompletionResponse {
    pub id: String,
    pub object: String,
    pub model: String,
    pub chamber_used: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tier_used: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<Value>,
    pub choices: Vec<ChatCompletionChoice>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevolverHealthResponse {
    pub status: String,
    pub active_chamber: String,
    pub total_chambers: usize,
    pub is_gemini_fallback: bool,
    pub chambers: Vec<(String, ChamberStatus, u32, u32, bool)>,
    pub tier_policy: Value,
    pub tier_usage: TierUsageTotals,
}

struct GatewayState {
    revolver: Mutex<AiModelRevolver>,
    xai_usage: Mutex<XaiUsageTotals>,
    tier_usage: Mutex<TierUsageTotals>,
    openai_cooldown_until: AtomicU64,
    xai_cooldown_until: AtomicU64,
    local_pool: LocalNodePool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LocalNodeKind {
    OllamaGpu,
    RustCpu,
    LanEdge,
    LanGpu,
}

impl LocalNodeKind {
    fn is_lan_peer(self) -> bool {
        matches!(self, Self::LanEdge | Self::LanGpu)
    }
}

struct LocalNode {
    id: String,
    tier: String,
    kind: LocalNodeKind,
    endpoint_url: String,
    model_name: String,
    max_concurrency: usize,
    in_flight: AtomicUsize,
    total_requests: AtomicU64,
    total_failures: AtomicU64,
    last_latency_ms: AtomicU64,
    cooldown_until_epoch: AtomicU64,
}

impl LocalNode {
    fn new(
        id: impl Into<String>,
        tier: impl Into<String>,
        kind: LocalNodeKind,
        endpoint_url: impl Into<String>,
        model_name: impl Into<String>,
        max_concurrency: usize,
    ) -> Self {
        Self {
            id: id.into(),
            tier: tier.into(),
            kind,
            endpoint_url: endpoint_url.into(),
            model_name: model_name.into(),
            max_concurrency: max_concurrency.max(1),
            in_flight: AtomicUsize::new(0),
            total_requests: AtomicU64::new(0),
            total_failures: AtomicU64::new(0),
            last_latency_ms: AtomicU64::new(0),
            cooldown_until_epoch: AtomicU64::new(0),
        }
    }
}

struct InFlightGuard<'a>(&'a AtomicUsize);

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct LocalNodePool {
    nodes: Vec<LocalNode>,
}

fn parse_concurrency_env(name: &str, default_val: usize) -> usize {
    non_empty_env(name)
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(default_val)
        .max(1)
}

impl LocalNodePool {
    fn from_env() -> Self {
        let mut nodes = Vec::new();

        if non_empty_env("KUROSHIO_DISABLE_OLLAMA_LOCAL").as_deref() != Some("1") {
            let ollama_url = non_empty_env("OLLAMA_URL")
                .unwrap_or_else(|| "http://127.0.0.1:11434/api/chat".to_string());
            let ollama_model =
                non_empty_env("OLLAMA_MODEL").unwrap_or_else(|| "qwen2.5:1.5b".to_string());
            let gpu_conc = parse_concurrency_env("KUROSHIO_GPU_MAX_CONCURRENCY", 2);
            nodes.push(LocalNode::new(
                "workstation_gpu",
                "gpu",
                LocalNodeKind::OllamaGpu,
                ollama_url,
                ollama_model,
                gpu_conc,
            ));
        }

        let cpu_id = non_empty_env("KUROSHIO_LOCAL_NODE_ID")
            .unwrap_or_else(|| "workstation_cpu".to_string());
        let cpu_tier = non_empty_env("KUROSHIO_LOCAL_TIER").unwrap_or_else(|| "cpu".to_string());
        let cpu_url = non_empty_env("KUROSHIO_LOCAL_MODEL_URL")
            .unwrap_or_else(|| "http://127.0.0.1:1235/v1/chat/completions".to_string());
        let cpu_conc = parse_concurrency_env("KUROSHIO_CPU_MAX_CONCURRENCY", 1);
        nodes.push(LocalNode::new(
            cpu_id,
            cpu_tier,
            LocalNodeKind::RustCpu,
            cpu_url,
            "default",
            cpu_conc,
        ));

        if let Some(gpu_url) = non_empty_env("KUROSHIO_UPSTREAM_GPU_URL") {
            let gpu_model = non_empty_env("KUROSHIO_UPSTREAM_GPU_MODEL")
                .unwrap_or_else(|| "kuroshio-gpu".to_string());
            let gpu_conc = parse_concurrency_env("KUROSHIO_UPSTREAM_GPU_MAX_CONCURRENCY", 2);
            nodes.push(LocalNode::new(
                "lan_upstream_gpu",
                "gpu",
                LocalNodeKind::LanGpu,
                gpu_url,
                gpu_model,
                gpu_conc,
            ));
        }

        if let Some(edge_url) = non_empty_env("KUROSHIO_EDGE_MODEL_URL") {
            let edge_model = non_empty_env("KUROSHIO_EDGE_MODEL_NAME")
                .unwrap_or_else(|| "kuroshio-local".to_string());
            let edge_conc = parse_concurrency_env("KUROSHIO_EDGE_MAX_CONCURRENCY", 1);
            nodes.push(LocalNode::new(
                "screen_pi_edge",
                "edge",
                LocalNodeKind::LanEdge,
                edge_url,
                edge_model,
                edge_conc,
            ));
        }

        if let Some(raw_peers) = non_empty_env("KUROSHIO_LOCAL_PEERS") {
            for (idx, entry) in raw_peers.split(',').enumerate() {
                let trimmed = entry.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let (peer_id, peer_url) = match trimmed.split_once('=') {
                    Some((id, url)) => {
                        let id_t = id.trim();
                        let url_t = url.trim();
                        if url_t.is_empty() {
                            continue;
                        }
                        let final_id = if id_t.is_empty() {
                            format!("lan_edge_{}", idx + 1)
                        } else {
                            id_t.to_string()
                        };
                        (final_id, url_t.to_string())
                    }
                    None => (format!("lan_edge_{}", idx + 1), trimmed.to_string()),
                };
                if nodes.iter().any(|n| n.endpoint_url == peer_url) {
                    continue;
                }
                nodes.push(LocalNode::new(
                    peer_id,
                    "edge",
                    LocalNodeKind::LanEdge,
                    peer_url,
                    "kuroshio-local",
                    1,
                ));
            }
        }

        Self { nodes }
    }
}

fn now_epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn is_local_tier_model(req_model: &str) -> bool {
    matches!(
        req_model,
        "kuroshio-local" | "kuroshio-gpu" | "kuroshio-edge" | "kuroshio-cluster-local"
    )
}

fn select_local_candidates(
    pool: &LocalNodePool,
    req_model: &str,
    prompt_chars: usize,
    max_tokens: usize,
    local_hop: u8,
    now_epoch: u64,
) -> Vec<usize> {
    let is_lightweight = prompt_chars <= 400 && max_tokens <= 128;

    let eligible = |idx: usize, allow_cooled: bool| -> bool {
        let node = &pool.nodes[idx];
        if local_hop >= 1 && node.kind.is_lan_peer() {
            return false;
        }
        if !allow_cooled && node.cooldown_until_epoch.load(Ordering::Acquire) > now_epoch {
            return false;
        }
        match req_model {
            "kuroshio-local" => {
                node.kind == LocalNodeKind::RustCpu
                    || (local_hop == 0 && (node.tier == "gpu" || node.tier == "edge"))
            }
            "kuroshio-gpu" => node.tier == "gpu",
            "kuroshio-edge" => {
                node.tier == "edge" || (local_hop == 0 && node.kind == LocalNodeKind::RustCpu)
            }
            "kuroshio-cluster-local" => true,
            _ => false,
        }
    };

    let tier_rank = |node: &LocalNode| -> usize {
        match req_model {
            "kuroshio-local" => {
                if node.kind == LocalNodeKind::RustCpu {
                    0
                } else if node.tier == "gpu" {
                    1
                } else if node.tier == "edge" {
                    2
                } else {
                    3
                }
            }
            "kuroshio-gpu" => match node.tier.as_str() {
                "gpu" => 0,
                _ => 1,
            },
            "kuroshio-edge" => {
                if node.tier == "edge" {
                    0
                } else if node.kind == LocalNodeKind::RustCpu {
                    1
                } else {
                    2
                }
            }
            "kuroshio-cluster-local" => {
                if is_lightweight {
                    match node.tier.as_str() {
                        "edge" => 0,
                        "gpu" => 1,
                        "cpu" => 2,
                        _ => 3,
                    }
                } else {
                    match node.tier.as_str() {
                        "gpu" => 0,
                        "cpu" => 1,
                        "edge" => 2,
                        _ => 3,
                    }
                }
            }
            _ => 9,
        }
    };

    let mut selected: Vec<usize> = (0..pool.nodes.len())
        .filter(|&i| eligible(i, false))
        .collect();

    if selected.is_empty() && matches!(req_model, "kuroshio-gpu" | "kuroshio-local") {
        selected = (0..pool.nodes.len())
            .filter(|&i| eligible(i, true))
            .collect();
    }

    selected.sort_by_key(|&i| {
        let node = &pool.nodes[i];
        let in_flight = node.in_flight.load(Ordering::Acquire);
        let max_c = node.max_concurrency.max(1);
        let has_slot_rank = usize::from(in_flight >= max_c);
        let util_pct = in_flight.saturating_mul(100) / max_c;
        (has_slot_rank, tier_rank(node), util_pct, i)
    });

    selected
}

#[derive(Debug, Default)]
struct XaiUsageTotals {
    successful_requests: u64,
    input_tokens: u64,
    output_tokens: u64,
    billed_cost_ticks: u64,
}

async fn record_xai_usage(state: &GatewayState, usage: Option<&Value>) {
    let mut totals = state.xai_usage.lock().await;
    totals.successful_requests += 1;
    if let Some(usage) = usage {
        totals.input_tokens = totals
            .input_tokens
            .saturating_add(usage["input_tokens"].as_u64().unwrap_or(0));
        totals.output_tokens = totals
            .output_tokens
            .saturating_add(usage["output_tokens"].as_u64().unwrap_or(0));
        totals.billed_cost_ticks = totals
            .billed_cost_ticks
            .saturating_add(usage["cost_in_usd_ticks"].as_u64().unwrap_or(0));
    }
}

const GEMINI_FREE_TIER_MODELS: &[&str] = &[
    "gemini-3.5-flash-lite",
    "gemini-3.1-flash-lite",
    "gemini-2.5-flash-lite",
    "gemini-4-hydrogen",
];

fn normalize_gemini_model(model: &str) -> String {
    let m = model.trim();
    match m {
        "" => "gemini-3.5-flash-lite".to_string(),
        "gemini-2.5-flash-lite" => "gemini-2.5-flash-lite".to_string(),
        "gemini-2.5-flash" | "gemini-3.5-flash" | "gemini-3.6-flash" | "gemini-3.8-flash" => {
            warn!(
                "[AI Revolver] Deprecated/retired model '{}' requested; substituting 'gemini-3.5-flash-lite'",
                m
            );
            "gemini-3.5-flash-lite".to_string()
        }
        _ if m.starts_with("gemini-2.") || m.starts_with("gemini-1.") => {
            warn!(
                "[AI Revolver] Deprecated model '{}' requested; substituting 'gemini-3.5-flash-lite'",
                m
            );
            "gemini-3.5-flash-lite".to_string()
        }
        _ => m.to_string(),
    }
}

fn resolve_vault_token() -> Option<String> {
    if let Ok(tok) = std::env::var("ATLANTIS_VAULT_TOKEN") {
        if !tok.trim().is_empty() {
            return Some(tok.trim().to_string());
        }
    }
    let mut candidates = Vec::new();
    if let Ok(data_dir) = std::env::var("ATLANTIS_DATA_DIR") {
        if !data_dir.trim().is_empty() {
            candidates.push(format!("{}/.vault_cluster_token", data_dir.trim()));
        }
    }
    candidates.push("/home/zero/projects/Kuroshio Gyre/data/.vault_cluster_token".to_string());
    candidates.push("./data/.vault_cluster_token".to_string());

    for p in candidates {
        if Path::new(&p).exists() {
            if let Ok(raw) = std::fs::read_to_string(&p) {
                if !raw.trim().is_empty() {
                    return Some(raw.trim().to_string());
                }
            }
        }
    }
    None
}

async fn resolve_key(env_name: &str) -> Option<String> {
    if let Ok(val) = std::env::var(env_name) {
        if !val.trim().is_empty() {
            return Some(val.trim().to_string());
        }
    }
    fetch_key_from_vault(env_name).await
}

async fn resolve_hf_token() -> Option<String> {
    if let Some(tok) = resolve_key("HF_TOKEN").await {
        return Some(tok);
    }
    if let Some(tok) = resolve_key("HUGGINGFACE_API_KEY").await {
        return Some(tok);
    }
    if let Ok(home) = std::env::var("HOME") {
        let token_path = format!("{}/.cache/huggingface/token", home.trim_end_matches('/'));
        if let Ok(raw) = tokio::fs::read_to_string(&token_path).await {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn is_nvidia_direct_model(model: &str) -> bool {
    let m = model.trim();
    m.starts_with("nvidia/") || m.starts_with("mistralai/") || m.starts_with("z-ai/")
}

fn strip_hf_direct_model(model: &str) -> Option<&str> {
    let m = model.trim();
    if let Some(stripped) = m.strip_prefix("hf:") {
        let clean = stripped.trim();
        return (!clean.is_empty()).then_some(clean);
    }
    if m.starts_with("meta-llama/") || m.starts_with("Qwen/") {
        return Some(m);
    }
    None
}

async fn fetch_all_vault_keys() -> Option<serde_json::Map<String, Value>> {
    let vault_url = std::env::var("ATLANTIS_VAULT_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:8081/api/vault/export".to_string());
    let mut cmd = Command::new("curl");
    cmd.arg("-sS").arg("--max-time").arg("2");
    if let Some(tok) = resolve_vault_token() {
        cmd.arg("-H")
            .arg(format!("X-Atlantis-Vault-Token: {}", tok));
    }
    cmd.arg(&vault_url)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = cmd.spawn().ok()?;
    let output = child.wait_with_output().await.ok()?;
    if !output.status.success() {
        return None;
    }
    let v: Value = serde_json::from_slice(&output.stdout).ok()?;
    v.get("keys")?.as_object().cloned()
}

async fn fetch_key_from_vault(key_name: &str) -> Option<String> {
    let keys = fetch_all_vault_keys().await?;
    keys.get(key_name)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn hf_cache_token_exists() -> bool {
    let Ok(home) = std::env::var("HOME") else {
        return false;
    };
    let token_path = format!("{}/.cache/huggingface/token", home.trim_end_matches('/'));
    std::fs::read_to_string(&token_path)
        .ok()
        .is_some_and(|raw| !raw.trim().is_empty())
}

fn sync_revolver_chamber_config<F>(
    revolver: &mut AiModelRevolver,
    env_present: F,
    vault_keys: Option<&serde_json::Map<String, Value>>,
    hf_cache_present: bool,
) where
    F: Fn(&str) -> bool,
{
    let has_key = |name: &str| -> bool {
        if env_present(name) {
            return true;
        }
        vault_keys
            .and_then(|map| map.get(name))
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.trim().is_empty())
    };

    for chamber in revolver
        .chambers
        .iter_mut()
        .chain(std::iter::once(&mut revolver.gemini_fallback))
    {
        let configured = match chamber.slot_id.as_str() {
            "ollama_local" => true,
            "hf_router" => {
                has_key("HF_TOKEN") || has_key("HUGGINGFACE_API_KEY") || hf_cache_present
            }
            "cloudflare_llama" => {
                has_key("CLOUDFLARE_API_TOKEN") && has_key("CLOUDFLARE_ACCOUNT_ID")
            }
            _ => match chamber.api_key_env_var.as_deref() {
                Some(env_name) => has_key(env_name),
                None => true,
            },
        };

        if !configured {
            chamber.status = ChamberStatus::Unconfigured;
            chamber.cooldown_until_epoch = 0;
        } else if chamber.status == ChamberStatus::Unconfigured {
            chamber.status = ChamberStatus::Ready;
        }
    }
}

async fn refresh_revolver_config(revolver: &mut AiModelRevolver) {
    let vault_keys = fetch_all_vault_keys().await;
    let hf_cache = hf_cache_token_exists();
    sync_revolver_chamber_config(
        revolver,
        |name| non_empty_env(name).is_some(),
        vault_keys.as_ref(),
        hf_cache,
    );
}

async fn refresh_gateway_chamber_config(state: &GatewayState) {
    let vault_keys = fetch_all_vault_keys().await;
    let hf_cache = hf_cache_token_exists();
    let mut rev = state.revolver.lock().await;
    sync_revolver_chamber_config(
        &mut rev,
        |name| non_empty_env(name).is_some(),
        vault_keys.as_ref(),
        hf_cache,
    );
}

async fn record_tier_usage(
    state: &GatewayState,
    tier: RevolverTier,
    model: &str,
    chamber: &str,
    fell_back_down: bool,
) {
    let mut totals = state.tier_usage.lock().await;
    let bucket = match tier {
        RevolverTier::Local => &mut totals.local,
        RevolverTier::Free => &mut totals.free,
        RevolverTier::Paid => &mut totals.paid,
    };
    bucket.requests = bucket.requests.saturating_add(1);
    if fell_back_down {
        bucket.fallbacks_down = bucket.fallbacks_down.saturating_add(1);
    }
    bucket.last_model = Some(model.to_string());
    bucket.last_chamber = Some(chamber.to_string());
}

fn revolver_tier_policy_json() -> Value {
    json!({
        "default_tier": "free",
        "prefer_local_for_light": true,
        "paid_complex_only": true,
        "downward_fallback_only": true,
        "chains": {
            "local": ["local", "free_if_light_and_non_strict"],
            "free": ["free", "local"],
            "paid": ["paid", "free", "local"]
        }
    })
}

fn classify_revolver_tier(
    tier_header: Option<&str>,
    req_model: &str,
    payload: &ChatCompletionRequest,
) -> (RevolverTier, bool) {
    if let Some(raw) = tier_header {
        if let Some(tier) = RevolverTier::parse(raw) {
            return (tier, tier == RevolverTier::Local);
        }
    }
    if let Some(tier) = RevolverTier::parse(req_model) {
        return (tier, tier == RevolverTier::Local);
    }
    // Heuristic for untagged `revolver-auto` / `auto` / empty:
    // short status/chatter prefers local, normal work defaults to free, NEVER silently paid.
    let combined: String = payload
        .messages
        .iter()
        .filter(|m| m.role == "user")
        .map(|m| content_to_plain_text(&m.content))
        .collect::<Vec<_>>()
        .join("\n");
    let trimmed = combined.trim();
    let lower = trimmed.to_ascii_lowercase();
    let complex_markers = [
        "deep audit",
        "architect",
        "multi-step",
        "refactor",
        "root cause",
        "debug ",
        "security audit",
        "synthesize",
    ];
    let has_complex = complex_markers.iter().any(|m| lower.contains(m));
    let light_markers = [
        "status",
        "ping",
        "health",
        "heartbeat",
        "confirm",
        "brief",
        "quick",
    ];
    if !has_complex
        && trimmed.len() < 140
        && (trimmed.len() < 64 || light_markers.iter().any(|m| lower.contains(m)))
    {
        return (RevolverTier::Local, false);
    }
    (RevolverTier::Free, false)
}

fn tier_fallback_chain(tier: RevolverTier, strict_local: bool) -> Vec<RevolverTier> {
    match tier {
        RevolverTier::Paid => vec![RevolverTier::Paid, RevolverTier::Free, RevolverTier::Local],
        RevolverTier::Free => vec![RevolverTier::Free, RevolverTier::Local],
        RevolverTier::Local => {
            if strict_local {
                vec![RevolverTier::Local]
            } else {
                vec![RevolverTier::Local, RevolverTier::Free]
            }
        }
    }
}

async fn get_health(State(state): State<Arc<GatewayState>>) -> Json<RevolverHealthResponse> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    refresh_gateway_chamber_config(&state).await;

    let mut rev = state.revolver.lock().await;
    let summary = rev.status_summary(now);
    let total = rev.chambers.len();
    let current_slot = summary
        .iter()
        .find(|(slot_id, status, _, _, avail)| {
            *avail && *status == ChamberStatus::Ready && !is_media_only_chamber(slot_id)
        })
        .map(|(slot_id, ..)| slot_id.clone())
        .or_else(|| {
            rev.chambers
                .get(rev.current_cylinder_index)
                .filter(|c| !is_media_only_chamber(&c.slot_id))
                .map(|c| c.slot_id.clone())
        })
        .unwrap_or_else(|| "gemini_free_tier".to_string());
    drop(rev);
    let tier_usage = state.tier_usage.lock().await.clone();

    Json(RevolverHealthResponse {
        status: "ok".to_string(),
        active_chamber: current_slot,
        total_chambers: total,
        is_gemini_fallback: false,
        chambers: summary,
        tier_policy: revolver_tier_policy_json(),
        tier_usage,
    })
}

async fn get_models() -> Json<Value> {
    let ollama_model = non_empty_env("OLLAMA_MODEL").unwrap_or_else(|| "qwen2.5:1.5b".to_string());
    let nvidia_model = non_empty_env("NVIDIA_MODEL")
        .unwrap_or_else(|| "nvidia/nemotron-3.5-lightning-30b-a3b".to_string());
    let hf_model = non_empty_env("HF_MODEL")
        .unwrap_or_else(|| "meta-llama/Llama-3.3-70B-Instruct:cheapest".to_string());

    let mut models: Vec<(String, &str)> = GEMINI_FREE_TIER_MODELS
        .iter()
        .map(|&m| (m.to_string(), "google"))
        .collect();
    models.extend([
        ("gemini-4-argon".to_string(), "google"),
        ("gemini-4-carbon".to_string(), "google"),
        ("gpt-4o".to_string(), "openai"),
        ("o3-mini".to_string(), "openai"),
        ("grok-4.7".to_string(), "xai"),
        ("grok-4.3".to_string(), "xai"),
        (nvidia_model, "nvidia"),
        (
            "nvidia/nemotron-3.5-super-vl-120b-a12b".to_string(),
            "nvidia",
        ),
        (hf_model, "huggingface"),
        (
            "Qwen/Qwen3-Coder-30B-A3B-Instruct:cheapest".to_string(),
            "huggingface",
        ),
        ("revolver-auto".to_string(), "kuroshio-revolver"),
        ("tier:local".to_string(), "kuroshio-tier-local"),
        ("tier:free".to_string(), "kuroshio-tier-free"),
        ("tier:paid".to_string(), "kuroshio-tier-paid"),
        (
            "kuroshio-cluster-local".to_string(),
            "kuroshio-local-cluster",
        ),
        ("kuroshio-gpu".to_string(), "kuroshio-vulkan-gpu"),
        ("kuroshio-local".to_string(), "kuroshio-rust-local"),
        ("kuroshio-edge".to_string(), "kuroshio-lan-edge"),
        (ollama_model, "ollama-local"),
        ("MiniMax-H3".to_string(), "comfyui-offline-video"),
        ("minimax_h3".to_string(), "comfyui-offline-video"),
        ("MiniMax-H3-Image".to_string(), "comfyui-offline-image"),
        ("minimax_h3_image".to_string(), "comfyui-offline-image"),
        ("ComfyUI".to_string(), "comfyui-tool"),
        ("comfyui".to_string(), "comfyui-tool"),
        ("MiniMax-M4".to_string(), "minimax-m4-offline"),
        ("minimax_m4".to_string(), "minimax-m4-offline"),
        ("unlimited_svg".to_string(), "vault-image-to-svg"),
        ("baidu/Unlimited-SVG".to_string(), "vault-image-to-svg"),
        ("ben3".to_string(), "vault-bg-remove"),
        ("PramaLLC/BEN3".to_string(), "vault-bg-remove"),
        ("anystitch".to_string(), "vault-panorama"),
        ("lightnav".to_string(), "vault-embodied-nav"),
        ("molmo3_4b".to_string(), "vault-vlm-pending"),
        ("allenai/Molmo3-4B".to_string(), "vault-vlm-pending"),
        ("visionpsy2".to_string(), "vault-vlm-gguf"),
        ("VisionPsy2-850M".to_string(), "vault-vlm-gguf"),
        ("velvetvoice".to_string(), "vault-tts"),
        ("VelvetVoice".to_string(), "vault-tts"),
        ("qwen25_coder".to_string(), "vault-chat-ondemand"),
        ("qwen2.5-coder-1.5b".to_string(), "vault-chat-ondemand"),
        ("Qwen2.5-Coder-1.5B".to_string(), "vault-chat-ondemand"),
        ("kokoro".to_string(), "vault-tts"),
        ("kokoro-82m-tts".to_string(), "vault-tts"),
        ("Kokoro-82M-TTS".to_string(), "vault-tts"),
        ("edgerock_4b".to_string(), "vault-vlm-gguf"),
        ("EdgeRock-4B".to_string(), "vault-vlm-gguf"),
        ("minicpm_v26".to_string(), "vault-vlm-gguf"),
        ("MiniCPM-V-2.6".to_string(), "vault-vlm-gguf"),
        ("qwen25_vl_3b".to_string(), "vault-vlm-gguf"),
        ("Qwen2.5-VL-3B".to_string(), "vault-vlm-gguf"),
        ("haru_4b_speech".to_string(), "vault-speech-gguf"),
        ("Haru-4B-Speech".to_string(), "vault-speech-gguf"),
        ("lfm3_omni_2b".to_string(), "vault-omni-gguf"),
        ("LFM3-Omni-2B".to_string(), "vault-omni-gguf"),
    ]);

    let mut seen = std::collections::HashSet::new();
    let mut data = Vec::new();
    for (id, owned_by) in models {
        if seen.insert(id.clone()) {
            let modality = match owned_by {
                "comfyui-offline-video" => "video",
                "comfyui-offline-image" => "image",
                "comfyui-tool" => "tool",
                "minimax-m4-offline" => "chat_offline_pending",
                "vault-image-to-svg" => "image_to_svg",
                "vault-bg-remove" => "bg_remove",
                "vault-panorama" => "panorama_stitch",
                "vault-embodied-nav" => "embodied_nav",
                "vault-vlm-pending" => "vlm_grounding_pending",
                "vault-vlm-gguf" => "vlm_edge_gguf",
                "vault-tts" => "tts",
                "vault-chat-ondemand" => "chat_ondemand_gguf",
                "vault-speech-gguf" => "speech_gguf",
                "vault-omni-gguf" => "omni_gguf",
                _ => "chat",
            };
            data.push(json!({
                "id": id,
                "object": "model",
                "owned_by": owned_by,
                "modality": modality
            }));
        }
    }
    Json(json!({ "object": "list", "data": data }))
}

async fn get_budgets(State(state): State<Arc<GatewayState>>) -> Json<Value> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    refresh_gateway_chamber_config(&state).await;
    let rev = state.revolver.lock().await;
    let entries: Vec<_> = rev.chambers.iter().chain(std::iter::once(&rev.gemini_fallback))
        .map(|chamber| {
            let window = |limit: u32, used: u32, started: u64, duration: u64| {
                let reset = started.saturating_add(duration);
                let current = started > 0 && now < reset;
                let used = if current { used } else { 0 };
                json!({"limit":(limit > 0).then_some(limit),"used":used,
                    "remaining":(limit > 0).then(|| limit.saturating_sub(used)),
                    "reset_at":(limit > 0 && current).then_some(reset)})
            };
            let mut probe = chamber.clone();
            let available = probe.is_available(now);
            json!({
                "id": chamber.slot_id,
                "available": available,
                "cooldown_until": (chamber.cooldown_until_epoch > now).then_some(chamber.cooldown_until_epoch),
                "minute": window(chamber.rate_limit_rpm, chamber.current_minute_requests, chamber.minute_window_start, 60),
                "day": window(chamber.rate_limit_rpd, chamber.current_day_requests, chamber.day_window_start, 86_400)
            })
        }).collect();
    drop(rev);
    let xai = state.xai_usage.lock().await;
    let mut entries = entries;
    entries.push(json!({
        "id": "xai_paid",
        "source": "gateway_observed_since_process_start",
        "successful_requests": xai.successful_requests,
        "input_tokens": xai.input_tokens,
        "output_tokens": xai.output_tokens,
        "billed_cost_usd": xai.billed_cost_ticks as f64 / 10_000_000_000.0,
        "external_remaining_quota": "unknown"
    }));
    drop(xai);
    let tier_usage = state.tier_usage.lock().await.clone();
    Json(json!({
        "sampled_at": now,
        "source": "gateway_local_budget",
        "tier_policy": revolver_tier_policy_json(),
        "tier_usage": tier_usage,
        "entries": entries
    }))
}

async fn get_local_nodes(State(state): State<Arc<GatewayState>>) -> Json<Value> {
    let now = now_epoch_secs();
    let nodes: Vec<Value> = state
        .local_pool
        .nodes
        .iter()
        .map(|node| {
            let cooldown = node.cooldown_until_epoch.load(Ordering::Acquire);
            let available = cooldown <= now;
            json!({
                "id": node.id,
                "tier": node.tier,
                "endpoint": node.endpoint_url,
                "model": node.model_name,
                "max_concurrency": node.max_concurrency,
                "in_flight": node.in_flight.load(Ordering::Acquire),
                "available": available,
                "cooldown_until": (!available).then_some(cooldown),
                "total_requests": node.total_requests.load(Ordering::Acquire),
                "total_failures": node.total_failures.load(Ordering::Acquire),
                "last_latency_ms": node.last_latency_ms.load(Ordering::Acquire),
            })
        })
        .collect();
    Json(json!({
        "sampled_at": now,
        "nodes": nodes
    }))
}

async fn get_via_curl_timeout(
    url: &str,
    headers: &[(&str, String)],
    timeout_secs: u64,
) -> Result<(u16, String), String> {
    let mut cmd = Command::new("curl");
    cmd.arg("-4")
        .arg("-sS")
        .arg("--max-time")
        .arg(timeout_secs.to_string())
        .arg("-X")
        .arg("GET")
        .arg("-w")
        .arg("\n%{http_code}");

    for (k, v) in headers {
        cmd.arg("-H").arg(format!("{}: {}", k, v));
    }

    cmd.arg(url).stdout(Stdio::piped()).stderr(Stdio::piped());

    let output = cmd
        .output()
        .await
        .map_err(|e| format!("Failed to spawn curl: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("curl exited {}: {}", output.status, stderr.trim()));
    }

    let raw = String::from_utf8_lossy(&output.stdout);
    let mut parts = raw.rsplitn(2, '\n');
    let code_str = parts.next().unwrap_or("0").trim();
    let body = parts.next().unwrap_or("").to_string();
    let status_code = code_str.parse::<u16>().unwrap_or(0);
    Ok((status_code, body))
}

async fn post_via_curl(
    url: &str,
    headers: &[(&str, String)],
    body_json: &str,
) -> Result<(u16, String), String> {
    post_via_curl_timeout(url, headers, body_json, 15).await
}

async fn post_via_curl_timeout(
    url: &str,
    headers: &[(&str, String)],
    body_json: &str,
    timeout_secs: u64,
) -> Result<(u16, String), String> {
    let mut cmd = Command::new("curl");
    cmd.arg("-4")
        .arg("-sS")
        .arg("--max-time")
        .arg(timeout_secs.to_string())
        .arg("-X")
        .arg("POST")
        .arg("-w")
        .arg("\n%{http_code}")
        .arg("-H")
        .arg("Content-Type: application/json");

    for (k, v) in headers {
        cmd.arg("-H").arg(format!("{}: {}", k, v));
    }

    cmd.arg("--data-binary")
        .arg("@-")
        .arg(url)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn curl: {}", e))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(body_json.as_bytes())
            .await
            .map_err(|e| format!("Failed writing curl stdin: {}", e))?;
        drop(stdin);
    }

    let output = child
        .wait_with_output()
        .await
        .map_err(|e| format!("curl wait error: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("curl exited {}: {}", output.status, stderr.trim()));
    }

    let raw = String::from_utf8_lossy(&output.stdout);
    let mut parts = raw.rsplitn(2, '\n');
    let code_str = parts.next().unwrap_or("0").trim();
    let body = parts.next().unwrap_or("").to_string();
    let status_code = code_str.parse::<u16>().unwrap_or(0);
    Ok((status_code, body))
}

fn content_to_plain_text(val: &Value) -> String {
    if let Some(s) = val.as_str() {
        return s.to_string();
    }
    if let Some(arr) = val.as_array() {
        let mut out = Vec::new();
        for item in arr {
            if let Some(t) = item["text"].as_str() {
                out.push(t.to_string());
            }
        }
        return out.join("\n");
    }
    val.to_string()
}

fn parse_data_uri(uri: &str) -> Option<(String, String)> {
    let rest = uri.strip_prefix("data:")?;
    let (meta, data) = rest.split_once(',')?;
    let mime = meta
        .split(';')
        .next()
        .unwrap_or("image/png")
        .trim()
        .to_string();
    Some((mime, data.trim().to_string()))
}

/// Converts OpenAI-style messages (including text and base64 image_url parts)
/// into Gemini Interactions API `(system_instruction, input_blocks)`.
pub fn build_gemini_interactions_input(messages: &[ChatMessageReq]) -> (Option<String>, Value) {
    let mut sys_parts = Vec::new();
    let mut content_blocks: Vec<Value> = Vec::new();

    for msg in messages {
        if msg.role == "system" {
            let txt = content_to_plain_text(&msg.content);
            if !txt.trim().is_empty() {
                sys_parts.push(txt);
            }
            continue;
        }
        let prefix = if msg.role == "assistant" {
            "Assistant: "
        } else {
            ""
        };
        if let Some(s) = msg.content.as_str() {
            if !s.trim().is_empty() {
                content_blocks.push(json!({ "type": "text", "text": format!("{}{}", prefix, s) }));
            }
        } else if let Some(arr) = msg.content.as_array() {
            for item in arr {
                match item["type"].as_str() {
                    Some("text") => {
                        if let Some(t) = item["text"].as_str() {
                            content_blocks.push(
                                json!({ "type": "text", "text": format!("{}{}", prefix, t) }),
                            );
                        }
                    }
                    Some("image_url") => {
                        if let Some(url) = item["image_url"]["url"].as_str() {
                            if let Some((mime, b64)) = parse_data_uri(url) {
                                content_blocks.push(json!({
                                    "type": "image",
                                    "mime_type": mime,
                                    "data": b64
                                }));
                            }
                        }
                    }
                    Some("image") | Some("document") => {
                        content_blocks.push(item.clone());
                    }
                    _ => {}
                }
            }
        }
    }

    let system_instruction = if sys_parts.is_empty() {
        None
    } else {
        Some(sys_parts.join("\n"))
    };

    let input = if content_blocks.len() == 1 && content_blocks[0]["type"] == "text" {
        json!(content_blocks[0]["text"].as_str().unwrap_or(""))
    } else if content_blocks.is_empty() {
        json!("")
    } else {
        Value::Array(content_blocks)
    };

    (system_instruction, input)
}

pub fn extract_gemini_interactions_text(raw_json: &str) -> Result<String, String> {
    let v: Value = serde_json::from_str(raw_json).map_err(|e| e.to_string())?;
    let mut parts = Vec::new();
    if let Some(steps) = v["steps"].as_array() {
        for step in steps {
            if step["type"].as_str() == Some("model_output") {
                if let Some(contents) = step["content"].as_array() {
                    for c in contents {
                        if c["type"].as_str() == Some("text") {
                            if let Some(t) = c["text"].as_str() {
                                parts.push(t.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    if parts.is_empty() {
        if let Some(outputs) = v["outputs"].as_array() {
            for out in outputs {
                if out["type"].as_str() == Some("text") {
                    if let Some(t) = out["text"].as_str() {
                        if !t.trim().is_empty() {
                            parts.push(t.to_string());
                        }
                    }
                }
            }
        }
    }
    if parts.is_empty() {
        return Err("Gemini Interactions response missing model_output text".to_string());
    }
    Ok(parts.join(""))
}

fn build_gemini_body(payload: &ChatCompletionRequest, model: &str, stream: bool) -> Value {
    let (system_instruction, input) = build_gemini_interactions_input(&payload.messages);
    let mut gen_cfg = json!({
        "max_output_tokens": payload.max_tokens.unwrap_or(2048),
    });
    if let Some(tl) = &payload.thinking_level {
        if !tl.trim().is_empty() {
            gen_cfg["thinking_level"] = json!(tl.trim());
        }
    }
    let mut body = json!({
        "model": model,
        "input": input,
        "generation_config": gen_cfg,
    });
    if let Some(sys) = system_instruction {
        body["system_instruction"] = json!(sys);
    }
    if stream {
        body["stream"] = json!(true);
    }
    body
}

async fn invoke_gemini_interactions(
    model: &str,
    payload: &ChatCompletionRequest,
) -> Result<(String, String), (u16, String)> {
    let key = resolve_key("GEMINI_API_KEY").await.ok_or((
        0,
        "GEMINI_API_KEY not configured in env or vault".to_string(),
    ))?;
    let norm_model = normalize_gemini_model(model);
    let mut candidates = vec![norm_model.clone()];
    for &free_model in GEMINI_FREE_TIER_MODELS {
        if !candidates.iter().any(|existing| existing == free_model) {
            candidates.push(free_model.to_string());
        }
    }

    let mut last_err = (0u16, "No candidate model succeeded".to_string());
    for candidate in candidates {
        let body = build_gemini_body(payload, &candidate, false);
        let headers = [("x-goog-api-key", key.clone())];
        match post_via_curl(
            "https://generativelanguage.googleapis.com/v1beta/interactions",
            &headers,
            &body.to_string(),
        )
        .await
        {
            Ok((200, resp_body)) => {
                if let Ok(txt) = extract_gemini_interactions_text(&resp_body) {
                    return Ok((txt, candidate));
                }
            }
            Ok((code, resp_body)) => {
                last_err = (code, resp_body);
            }
            Err(e) => {
                last_err = (0, e);
            }
        }
    }
    Err(last_err)
}

async fn invoke_openai_direct(
    model: &str,
    payload: &ChatCompletionRequest,
) -> Result<String, (u16, String)> {
    let key = resolve_key("OPENAI_API_KEY").await.ok_or((
        0,
        "OPENAI_API_KEY not configured in env or vault".to_string(),
    ))?;
    let req_body = json!({
        "model": model,
        "messages": payload.messages,
        "max_tokens": payload.max_tokens.unwrap_or(2048),
        "temperature": payload.temperature.unwrap_or(0.2),
    });
    let headers = [("Authorization", format!("Bearer {}", key))];
    let (code, body) = post_via_curl(
        "https://api.openai.com/v1/chat/completions",
        &headers,
        &req_body.to_string(),
    )
    .await
    .map_err(|e| (0, e))?;

    if code == 200 {
        let v: Value = serde_json::from_str(&body).map_err(|e| (200, e.to_string()))?;
        if let Some(text) = v["choices"][0]["message"]["content"].as_str() {
            return Ok(text.to_string());
        }
        return Err((200, "OpenAI response missing choices[0]".to_string()));
    }
    Err((code, body))
}

fn build_xai_responses_body(payload: &ChatCompletionRequest, model: &str) -> Value {
    let input: Vec<Value> = payload
        .messages
        .iter()
        .map(|message| json!({ "role": message.role, "content": xai_input_content(&message.content) }))
        .collect();
    let mut body = json!({
        "model": model,
        "input": input,
        "max_output_tokens": payload.max_tokens.unwrap_or(2048),
    });
    if let Some(temperature) = payload.temperature {
        body["temperature"] = json!(temperature);
    }
    body
}

fn xai_input_content(content: &Value) -> Value {
    let Some(parts) = content.as_array() else {
        return content.clone();
    };
    Value::Array(
        parts
            .iter()
            .map(|part| match part["type"].as_str() {
                Some("text") => json!({ "type": "input_text", "text": part["text"] }),
                Some("image_url") => {
                    let image_url = part["image_url"]
                        .as_str()
                        .or_else(|| part["image_url"]["url"].as_str())
                        .unwrap_or_default();
                    json!({ "type": "input_image", "image_url": image_url })
                }
                _ => part.clone(),
            })
            .collect(),
    )
}

fn extract_xai_responses_text(raw_json: &str) -> Result<(String, Option<Value>), String> {
    let response: Value = serde_json::from_str(raw_json).map_err(|error| error.to_string())?;
    let mut text = String::new();
    if let Some(output) = response["output"].as_array() {
        for item in output {
            if let Some(contents) = item["content"].as_array() {
                for content in contents {
                    if content["type"].as_str() == Some("output_text") {
                        if let Some(part) = content["text"].as_str() {
                            text.push_str(part);
                        }
                    }
                }
            }
        }
    }
    if text.is_empty() {
        return Err("xAI Responses API returned no output_text".to_string());
    }
    Ok((text, response.get("usage").cloned()))
}

async fn invoke_xai_responses(
    model: &str,
    payload: &ChatCompletionRequest,
) -> Result<(String, Option<Value>), (u16, String)> {
    let key = resolve_key("XAI_API_KEY")
        .await
        .ok_or((0, "XAI_API_KEY not configured in env or vault".to_string()))?;
    let request_body = build_xai_responses_body(payload, model);
    let headers = [("Authorization", format!("Bearer {}", key))];
    let (code, body) = post_via_curl_timeout(
        "https://api.x.ai/v1/responses",
        &headers,
        &request_body.to_string(),
        120,
    )
    .await
    .map_err(|error| (0, error))?;
    if code == 200 {
        return extract_xai_responses_text(&body).map_err(|error| (200, error));
    }
    Err((code, body))
}

async fn invoke_openai_compatible(
    endpoint_url: &str,
    api_key: &str,
    model: &str,
    payload: &ChatCompletionRequest,
    default_max_tokens: usize,
    default_temperature: f32,
    timeout_secs: u64,
) -> Result<(String, String), (u16, String)> {
    let flat_messages: Vec<Value> = payload
        .messages
        .iter()
        .map(|m| json!({ "role": m.role, "content": content_to_plain_text(&m.content) }))
        .collect();
    let req_body = json!({
        "model": model,
        "messages": flat_messages,
        "temperature": payload.temperature.unwrap_or(default_temperature),
        "max_tokens": payload.max_tokens.unwrap_or(default_max_tokens),
    });
    let headers = [("Authorization", format!("Bearer {}", api_key))];
    let (code, body) =
        post_via_curl_timeout(endpoint_url, &headers, &req_body.to_string(), timeout_secs)
            .await
            .map_err(|e| (0, e))?;
    if code == 200 {
        let v: Value = serde_json::from_str(&body).map_err(|e| (200, e.to_string()))?;
        if let Some(text) = v["choices"][0]["message"]["content"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
        {
            return Ok((text.to_string(), model.to_string()));
        }
        return Err((
            200,
            "OpenAI-compatible response missing choices[0].message.content".to_string(),
        ));
    }
    Err((code, body))
}

async fn resolve_minimax_m4_local_url() -> Option<String> {
    if let Some(url) = non_empty_env("MINIMAX_M4_LOCAL_URL") {
        return Some(url.trim_end_matches('/').to_string());
    }
    resolve_key("MINIMAX_M4_LOCAL_URL")
        .await
        .map(|u| u.trim_end_matches('/').to_string())
}

fn default_model_vault_root() -> std::path::PathBuf {
    if let Some(p) = non_empty_env("KUROSHIO_MODEL_VAULT") {
        return std::path::PathBuf::from(p);
    }
    // Prefer Atlantis data dir sibling used on zero; fall back to relative.
    let candidates = [
        "/home/zero/projects/Kuroshio Gyre/data/model-vault",
        "./data/model-vault",
    ];
    for c in candidates {
        let p = std::path::PathBuf::from(c);
        if p.is_dir() {
            return p;
        }
    }
    std::path::PathBuf::from("/home/zero/projects/Kuroshio Gyre/data/model-vault")
}

fn vault_dir_has_weight_files(path: &Path, recurse_one_level: bool) -> bool {
    let is_weight = |n: &str| {
        let n = n.to_lowercase();
        n.ends_with(".safetensors")
            || n.ends_with(".gguf")
            || n.ends_with(".pth")
            || n.ends_with(".pt")
            || n == "config.json"
    };
    let Ok(rd) = std::fs::read_dir(path) else {
        return false;
    };
    for entry in rd.filter_map(|e| e.ok()) {
        let name = entry.file_name().to_string_lossy().to_string();
        if entry.path().is_file() && is_weight(&name) {
            return true;
        }
        if recurse_one_level && entry.path().is_dir() {
            if let Ok(sub) = std::fs::read_dir(entry.path()) {
                for child in sub.filter_map(|e| e.ok()) {
                    let cn = child.file_name().to_string_lossy().to_string();
                    if child.path().is_file() && is_weight(&cn) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// When vault assets exist on disk, export path envs so chambers leave Unconfigured.
fn bind_model_vault_path_envs() {
    let root = default_model_vault_root();
    let bindings = [
        ("UNLIMITED_SVG_PATH", "Unlimited-SVG"),
        ("BEN3_PATH", "BEN3/ben3.pth"),
        ("ANYSTITCH_PATH", "AnyStitch"),
        ("LIGHTNAV_PATH", "LightNav-0.5"),
        ("MOLMO3_4B_PATH", "Molmo3-4B"),
        ("VISIONPSY2_PATH", "VisionPsy2-850M-GGUF"),
        ("VELVETVOICE_PATH", "VelvetVoice"),
        ("QWEN25_CODER_PATH", "Qwen2.5-Coder-1.5B-GGUF"),
        ("KOKORO_TTS_PATH", "Kokoro-82M-TTS-GGUF"),
        ("EDGEROCK_4B_PATH", "EdgeRock-4B-GGUF"),
        ("MINICPM_V26_PATH", "MiniCPM-V-2.6-GGUF"),
        ("QWEN25_VL_3B_PATH", "Qwen2.5-VL-3B-Instruct-GGUF"),
        ("HARU_4B_SPEECH_PATH", "Haru-4B-Speech-GGUF"),
        ("LFM3_OMNI_2B_PATH", "LFM3-Omni-2B-GGUF"),
    ];
    for (env_name, rel) in bindings {
        if non_empty_env(env_name).is_some() {
            continue;
        }
        let path = root.join(rel);
        let ready = if path.is_file() {
            true
        } else if path.is_dir() {
            // Directory chambers need at least one weight-ish file, except AnyStitch (code+tooling).
            if env_name == "ANYSTITCH_PATH" {
                path.join("stitch.py").is_file() || path.join("README.md").is_file()
            } else if env_name == "MOLMO3_4B_PATH" {
                // Skip empty placeholder dirs — require top-level safetensors/GGUF.
                vault_dir_has_weight_files(&path, false)
            } else if env_name == "VELVETVOICE_PATH" {
                // Weights live one level down (tts_backbone/*.pt, text_normalizer/*.gguf).
                path.join("tts_backbone/velvet_small.pt").is_file()
                    || path.join("tts_backbone/velvet_mini.pt").is_file()
                    || vault_dir_has_weight_files(&path, true)
            } else if env_name == "QWEN25_CODER_PATH" {
                path.join("Qwen2.5-Coder-1.5B-Instruct-Q4_K_M.gguf")
                    .is_file()
                    || vault_dir_has_weight_files(&path, true)
            } else if env_name == "KOKORO_TTS_PATH" {
                path.join("kokoro-82m-q8_0.gguf").is_file()
                    || vault_dir_has_weight_files(&path, true)
            } else {
                vault_dir_has_weight_files(&path, true)
            }
        } else {
            false
        };
        if ready {
            std::env::set_var(env_name, path.to_string_lossy().as_ref());
            info!("[AI Revolver] Bound {} => {}", env_name, path.display());
        }
    }
}

fn minimax_m4_chat_completions_url(base: &str) -> String {
    let b = base.trim_end_matches('/');
    if b.ends_with("/chat/completions") {
        b.to_string()
    } else if b.ends_with("/v1") {
        format!("{b}/chat/completions")
    } else {
        format!("{b}/v1/chat/completions")
    }
}

fn default_coder_runtime_url() -> String {
    non_empty_env("KUROSHIO_CODER_MODEL_URL")
        .unwrap_or_else(|| "http://127.0.0.1:1236/v1/chat/completions".to_string())
}

fn is_ondemand_coder_model(req_model: &str) -> bool {
    matches!(
        req_model,
        "qwen25_coder"
            | "qwen2.5-coder-1.5b"
            | "Qwen2.5-Coder-1.5B"
            | "Qwen2.5-Coder-1.5B-Instruct"
    )
}

async fn invoke_ondemand_coder(
    payload: &ChatCompletionRequest,
) -> Result<(String, String), (u16, String)> {
    let path = non_empty_env("QWEN25_CODER_PATH").ok_or((
        503,
        "qwen25_coder: vault GGUF not bound (expected data/model-vault/Qwen2.5-Coder-1.5B-GGUF). :1235 stays on Qwen2.5-1.5B Instruct.".to_string(),
    ))?;
    let endpoint = default_coder_runtime_url();
    let model = non_empty_env("KUROSHIO_CODER_MODEL_NAME")
        .unwrap_or_else(|| "Qwen2.5-Coder-1.5B-Instruct".to_string());
    match invoke_openai_compatible(&endpoint, "local", &model, payload, 2048, 0.2, 90).await {
        Ok(ok) => Ok(ok),
        Err((code, msg)) => Err((
            if code == 0 { 503 } else { code },
            format!(
                "qwen25_coder on-demand runtime unavailable at {endpoint} (vault={path}). Start optional unit kuroshio-model-coder.service on :1236; do not displace :1235 Instruct. Upstream: {msg}"
            ),
        )),
    }
}

async fn try_invoke_chamber(
    chamber: &RevolverChamber,
    payload: &ChatCompletionRequest,
) -> Result<(String, String), (u16, String)> {
    if chamber.slot_id == "minimax_m4" {
        // Explicit-only offline chat: local OpenAI-compatible / Ollama / GGUF server.
        // Hosted api.minimax.io is not the primary path.
        let Some(base) = resolve_minimax_m4_local_url().await else {
            return Err((
                503,
                "minimax_m4: MiniMax-M4 open weights not on HF/Comfy-Org yet (~1.4 TB at 4-bit when they ship). Set MINIMAX_M4_LOCAL_URL to a local OpenAI-compatible runtime when available. Hosted API is not the primary offline path. Excluded from free chat spin.".to_string(),
            ));
        };
        let endpoint = minimax_m4_chat_completions_url(&base);
        let model = non_empty_env("MINIMAX_M4_MODEL").unwrap_or_else(|| chamber.model_name.clone());
        return invoke_openai_compatible(&endpoint, "local", &model, payload, 2048, 0.7, 120).await;
    }
    if chamber.slot_id == "qwen25_coder" {
        return invoke_ondemand_coder(payload).await;
    }
    if is_media_only_chamber(&chamber.slot_id) {
        return Err((
            400,
            format!(
                "Chamber {} ({}) is offline Comfy/media; use /v2/video_generation, /v1/images/generations, or /v1/tools/comfyui (dry_run). Not free-tier chat spin.",
                chamber.slot_id, chamber.model_name
            ),
        ));
    }

    if chamber.slot_id == "gemini_free_tier" {
        return invoke_gemini_interactions(&chamber.model_name, payload).await;
    }

    if chamber.slot_id == "hf_router" {
        let token = resolve_hf_token().await.ok_or((
            0,
            "Key HF_TOKEN not set in env, vault, or ~/.cache/huggingface/token".to_string(),
        ))?;
        let model = non_empty_env("HF_MODEL").unwrap_or_else(|| chamber.model_name.clone());
        return invoke_openai_compatible(
            &chamber.endpoint_url,
            &token,
            &model,
            payload,
            1024,
            0.7,
            30,
        )
        .await;
    }

    let api_key = match &chamber.api_key_env_var {
        Some(env_name) => Some(
            resolve_key(env_name)
                .await
                .ok_or((0, format!("Key {} not set in env or vault", env_name)))?,
        ),
        None => None,
    };

    // Text-only flattened messages for OpenAI-compatible/Ollama chambers
    let flat_messages: Vec<Value> = payload
        .messages
        .iter()
        .map(|m| json!({ "role": m.role, "content": content_to_plain_text(&m.content) }))
        .collect();

    if chamber.slot_id == "ollama_local" {
        let ollama_url =
            std::env::var("OLLAMA_URL").unwrap_or_else(|_| chamber.endpoint_url.clone());
        let ollama_model =
            non_empty_env("OLLAMA_MODEL").unwrap_or_else(|| chamber.model_name.clone());
        let keep_alive = non_empty_env("OLLAMA_KEEP_ALIVE").unwrap_or_else(|| "10m".to_string());
        let ollama_body = json!({
            "model": ollama_model,
            "messages": flat_messages,
            "stream": false,
            "keep_alive": keep_alive,
            "options": {
                "num_predict": payload.max_tokens.unwrap_or(360),
                "temperature": payload.temperature.unwrap_or(0.35),
            }
        });
        let (code, body) = post_via_curl_timeout(&ollama_url, &[], &ollama_body.to_string(), 30)
            .await
            .map_err(|e| (0, e))?;
        if code == 200 {
            let v: Value = serde_json::from_str(&body).map_err(|e| (200, e.to_string()))?;
            if let Some(text) = v["message"]["content"].as_str() {
                return Ok((text.to_string(), ollama_model));
            }
            return Err((200, "Ollama response missing message.content".to_string()));
        }
        return Err((code, body));
    }

    if chamber.slot_id == "cloudflare_llama" {
        let token = api_key.ok_or((0, "CLOUDFLARE_API_TOKEN not set".to_string()))?;
        let account_id = resolve_key("CLOUDFLARE_ACCOUNT_ID")
            .await
            .unwrap_or_default();
        if account_id.trim().is_empty() {
            return Err((0, "CLOUDFLARE_ACCOUNT_ID not set".to_string()));
        }
        let url = format!(
            "https://api.cloudflare.com/client/v4/accounts/{}/ai/run/{}",
            account_id.trim(),
            chamber.model_name
        );
        let cf_body = json!({ "messages": flat_messages });
        let headers = [("Authorization", format!("Bearer {}", token))];
        let (code, body) = post_via_curl(&url, &headers, &cf_body.to_string())
            .await
            .map_err(|e| (0, e))?;
        if code == 200 {
            let v: Value = serde_json::from_str(&body).map_err(|e| (200, e.to_string()))?;
            if let Some(text) = v["result"]["response"].as_str() {
                return Ok((text.to_string(), chamber.model_name.clone()));
            }
            return Err((
                200,
                "Cloudflare AI response missing result.response".to_string(),
            ));
        }
        return Err((code, body));
    }

    let key = api_key.ok_or((0, "Missing API key".to_string()))?;
    if chamber.slot_id == "nvidia_nim" {
        let model = non_empty_env("NVIDIA_MODEL").unwrap_or_else(|| chamber.model_name.clone());
        return invoke_openai_compatible(
            &chamber.endpoint_url,
            &key,
            &model,
            payload,
            1024,
            0.7,
            30,
        )
        .await;
    }

    invoke_openai_compatible(
        &chamber.endpoint_url,
        &key,
        &chamber.model_name,
        payload,
        1024,
        0.7,
        15,
    )
    .await
}

async fn invoke_local_node(
    node: &LocalNode,
    flat_messages: &[Value],
    max_tokens: usize,
    temperature: f32,
    local_hop: u8,
) -> Result<String, String> {
    match node.kind {
        LocalNodeKind::OllamaGpu => {
            let keep_alive =
                non_empty_env("OLLAMA_KEEP_ALIVE").unwrap_or_else(|| "10m".to_string());
            let body = json!({
                "model": node.model_name,
                "messages": flat_messages,
                "stream": false,
                "keep_alive": keep_alive,
                "options": {
                    "num_predict": max_tokens,
                    "temperature": temperature,
                }
            });
            let (code, resp_body) =
                post_via_curl_timeout(&node.endpoint_url, &[], &body.to_string(), 45).await?;
            if code == 200 {
                let v: Value = serde_json::from_str(&resp_body)
                    .map_err(|e| format!("Invalid Ollama JSON: {e}"))?;
                if let Some(text) = v["message"]["content"]
                    .as_str()
                    .map(str::to_owned)
                    .filter(|s| !s.trim().is_empty())
                {
                    return Ok(text);
                }
                return Err("Ollama response missing message.content".to_string());
            }
            Err(format!("status={code}: {resp_body}"))
        }
        LocalNodeKind::RustCpu => {
            let body = json!({
                "model": node.model_name,
                "messages": flat_messages,
                "stream": false,
                "max_tokens": max_tokens,
                "temperature": temperature,
            });
            let (code, resp_body) =
                post_via_curl_timeout(&node.endpoint_url, &[], &body.to_string(), 60).await?;
            if code == 200 {
                let v: Value = serde_json::from_str(&resp_body)
                    .map_err(|e| format!("Invalid Rust CPU JSON: {e}"))?;
                if let Some(text) = v["choices"][0]["message"]["content"]
                    .as_str()
                    .map(str::to_owned)
                    .filter(|s| !s.trim().is_empty())
                {
                    return Ok(text);
                }
                return Err(
                    "Local Rust runtime response missing choices[0].message.content".to_string(),
                );
            }
            Err(format!("status={code}: {resp_body}"))
        }
        LocalNodeKind::LanEdge | LocalNodeKind::LanGpu => {
            let body = json!({
                "model": node.model_name,
                "messages": flat_messages,
                "stream": false,
                "max_tokens": max_tokens,
                "temperature": temperature,
            });
            let headers = [(
                "X-Kuroshio-Local-Hop",
                local_hop.saturating_add(1).to_string(),
            )];
            let timeout_secs = if node.kind == LocalNodeKind::LanGpu {
                45
            } else {
                30
            };
            let (code, resp_body) = post_via_curl_timeout(
                &node.endpoint_url,
                &headers,
                &body.to_string(),
                timeout_secs,
            )
            .await?;
            if code == 200 {
                let v: Value = serde_json::from_str(&resp_body)
                    .map_err(|e| format!("Invalid LAN peer JSON: {e}"))?;
                if let Some(text) = v["choices"][0]["message"]["content"]
                    .as_str()
                    .map(str::to_owned)
                    .filter(|s| !s.trim().is_empty())
                {
                    return Ok(text);
                }
                return Err("LAN peer node response missing choices[0].message.content".to_string());
            }
            Err(format!("status={code}: {resp_body}"))
        }
    }
}

async fn dispatch_local_tier(
    state: &GatewayState,
    req_model: &str,
    payload: &ChatCompletionRequest,
    local_hop: u8,
) -> ChatCompletionResponse {
    let flat_messages: Vec<Value> = payload
        .messages
        .iter()
        .map(|m| json!({ "role": m.role, "content": content_to_plain_text(&m.content) }))
        .collect();
    let prompt_chars: usize = flat_messages
        .iter()
        .filter_map(|m| m["content"].as_str())
        .map(str::len)
        .sum();
    let max_tokens = payload.max_tokens.unwrap_or(360);
    let temperature = payload.temperature.unwrap_or(0.35);
    let now = now_epoch_secs();

    let candidates = select_local_candidates(
        &state.local_pool,
        req_model,
        prompt_chars,
        max_tokens,
        local_hop,
        now,
    );

    for idx in candidates {
        let node = &state.local_pool.nodes[idx];
        node.in_flight.fetch_add(1, Ordering::AcqRel);
        let _guard = InFlightGuard(&node.in_flight);
        node.total_requests.fetch_add(1, Ordering::AcqRel);
        let started = Instant::now();

        match invoke_local_node(node, &flat_messages, max_tokens, temperature, local_hop).await {
            Ok(answer) => {
                let elapsed_ms = started.elapsed().as_millis() as u64;
                node.last_latency_ms.store(elapsed_ms, Ordering::Release);
                node.cooldown_until_epoch.store(0, Ordering::Release);

                let chamber_used = match req_model {
                    "kuroshio-local" => {
                        if node.kind == LocalNodeKind::RustCpu {
                            "kuroshio_rust_local".to_string()
                        } else {
                            format!("kuroshio_local_failover_{}", node.id)
                        }
                    }
                    "kuroshio-gpu" => {
                        if node.kind == LocalNodeKind::LanGpu {
                            "kuroshio_gpu_lan".to_string()
                        } else {
                            "kuroshio_gpu_local".to_string()
                        }
                    }
                    "kuroshio-edge" => {
                        if node.kind == LocalNodeKind::LanEdge {
                            "kuroshio_edge_lan".to_string()
                        } else if node.tier == "edge" {
                            "kuroshio_edge_local".to_string()
                        } else {
                            "kuroshio_edge_local_fallback".to_string()
                        }
                    }
                    "kuroshio-cluster-local" => format!("kuroshio_cluster_{}", node.id),
                    _ => format!("kuroshio_local_{}", node.id),
                };

                record_tier_usage(state, RevolverTier::Local, req_model, &chamber_used, false)
                    .await;
                return ChatCompletionResponse {
                    id: format!("chatcmpl-{}", uuid::Uuid::new_v4()),
                    object: "chat.completion".to_string(),
                    model: req_model.to_string(),
                    chamber_used,
                    tier_used: Some("local".to_string()),
                    usage: None,
                    choices: vec![ChatCompletionChoice {
                        index: 0,
                        message: ChatMessageResp {
                            role: "assistant".to_string(),
                            content: answer,
                        },
                        finish_reason: "stop".to_string(),
                    }],
                };
            }
            Err(error) => {
                let elapsed_ms = started.elapsed().as_millis() as u64;
                node.last_latency_ms.store(elapsed_ms, Ordering::Release);
                node.total_failures.fetch_add(1, Ordering::AcqRel);
                node.cooldown_until_epoch
                    .store(now_epoch_secs().saturating_add(30), Ordering::Release);
                warn!(
                    "[AI Revolver] Local node '{}' ({}) failed for '{}': {}",
                    node.id, node.tier, req_model, error
                );
            }
        }
    }

    let (chamber_used, content) = match req_model {
        "kuroshio-gpu" => (
            "kuroshio_gpu_local_unavailable",
            "The local GPU model is unavailable. This request was not sent to another provider.",
        ),
        "kuroshio-edge" => (
            "kuroshio_edge_unavailable",
            "No local LAN edge model node answered. This request was not sent to another provider.",
        ),
        "kuroshio-cluster-local" => (
            "kuroshio_cluster_local_unavailable",
            "All local cluster LLM nodes are unavailable. This request was not sent to another provider.",
        ),
        _ => (
            "kuroshio_rust_local_unavailable",
            "The local Rust model is unavailable. This request was not sent to another provider.",
        ),
    };

    ChatCompletionResponse {
        id: format!("chatcmpl-{}", uuid::Uuid::new_v4()),
        object: "chat.completion".to_string(),
        model: req_model.to_string(),
        chamber_used: chamber_used.to_string(),
        tier_used: Some("fallback".to_string()),
        usage: None,
        choices: vec![ChatCompletionChoice {
            index: 0,
            message: ChatMessageResp {
                role: "assistant".to_string(),
                content: content.to_string(),
            },
            finish_reason: "stop".to_string(),
        }],
    }
}

async fn try_local_tier_chamber(
    state: &GatewayState,
    payload: &ChatCompletionRequest,
) -> Option<(String, String, String)> {
    let ollama_chamber = {
        let rev = state.revolver.lock().await;
        rev.chambers
            .iter()
            .find(|c| c.slot_id == "ollama_local")
            .cloned()
    };
    if let Some(chamber) = ollama_chamber {
        match try_invoke_chamber(&chamber, payload).await {
            Ok((text, used_model)) => {
                return Some((text, used_model, "ollama_local".to_string()));
            }
            Err((code, msg)) => {
                warn!(
                    "[AI Revolver] Local tier ollama_local unavailable (status={}): {}",
                    code, msg
                );
            }
        }
    }
    None
}

async fn try_paid_tier_chambers(
    state: &GatewayState,
    payload: &ChatCompletionRequest,
    now: u64,
) -> Option<(String, String, String, Option<Value>)> {
    if state.openai_cooldown_until.load(Ordering::Acquire) <= now {
        if resolve_key("OPENAI_API_KEY").await.is_some() {
            match invoke_openai_direct("gpt-4o-mini", payload).await {
                Ok(text) => {
                    return Some((
                        text,
                        "gpt-4o-mini".to_string(),
                        "openai_paid".to_string(),
                        None,
                    ));
                }
                Err((code, msg)) => {
                    let cd = match code {
                        401 | 403 => 3_600,
                        402 | 429 => 3_600,
                        _ => 120,
                    };
                    state
                        .openai_cooldown_until
                        .store(now.saturating_add(cd), Ordering::Release);
                    warn!(
                        "[AI Revolver] Paid OpenAI failed (status={}), cooling down {}s: {}",
                        code, cd, msg
                    );
                }
            }
        }
    }
    if state.xai_cooldown_until.load(Ordering::Acquire) <= now {
        if resolve_key("XAI_API_KEY").await.is_some() {
            match invoke_xai_responses("grok-4.7", payload).await {
                Ok((text, usage)) => {
                    record_xai_usage(state, usage.as_ref()).await;
                    return Some((text, "grok-4.7".to_string(), "xai_paid".to_string(), usage));
                }
                Err((code, msg)) => {
                    let cd = match code {
                        401 | 403 | 402 | 429 => 3_600,
                        _ => 120,
                    };
                    state
                        .xai_cooldown_until
                        .store(now.saturating_add(cd), Ordering::Release);
                    warn!(
                        "[AI Revolver] Paid xAI failed (status={}), cooling down {}s: {}",
                        code, cd, msg
                    );
                }
            }
        }
    }
    None
}

async fn try_free_tier_chambers(
    state: &GatewayState,
    payload: &ChatCompletionRequest,
    now: u64,
) -> Option<(String, String, String)> {
    // 1. Try Gemini free-tier models first (fast, reliable default free tier)
    if let Ok((gemini_text, used_model)) =
        invoke_gemini_interactions("gemini-3.5-flash-lite", payload).await
    {
        return Some((gemini_text, used_model, "gemini_free_tier".to_string()));
    }

    // 2. Spin revolver cylinder across configured, available non-local free cloud chambers
    let available_cloud_chambers = {
        let mut rev = state.revolver.lock().await;
        let mut count = 0usize;
        for c in &mut rev.chambers {
            if c.slot_id != "ollama_local"
                && !is_media_only_chamber(&c.slot_id)
                && c.is_available(now)
            {
                count += 1;
            }
        }
        count
    };
    for _ in 0..available_cloud_chambers {
        let fire_result: RevolverFireResult = {
            let mut rev = state.revolver.lock().await;
            if let Some(ref w) = payload.chamber_weights {
                rev.spin_and_fire_weighted(w, now)
            } else {
                rev.spin_and_fire(now)
            }
        };
        let slot_id = fire_result.chamber.slot_id.clone();
        if slot_id == "ollama_local"
            || is_media_only_chamber(&slot_id)
            || fire_result.is_gemini_fallback
        {
            let mut rev = state.revolver.lock().await;
            rev.rollback_chamber_fire(&slot_id);
            continue;
        }
        info!(
            "[AI Revolver] Free-tier chamber fired: {} ({})",
            slot_id, fire_result.chamber.model_name
        );

        match try_invoke_chamber(&fire_result.chamber, payload).await {
            Ok((reply_content, used_model)) => {
                return Some((reply_content, used_model, slot_id));
            }
            Err((429, msg)) => {
                warn!(
                    "[AI Revolver] Chamber {} rate-limited (HTTP 429), placing on 60s cooldown: {}",
                    slot_id, msg
                );
                let mut rev = state.revolver.lock().await;
                rev.rollback_chamber_fire(&slot_id);
                rev.trip_chamber(&slot_id, now, 60);
            }
            Err((402, msg)) => {
                warn!(
                    "[AI Revolver] Chamber {} credit/trial quota exhausted (HTTP 402), placing on 3600s cooldown: {}",
                    slot_id, msg
                );
                let mut rev = state.revolver.lock().await;
                rev.rollback_chamber_fire(&slot_id);
                rev.trip_chamber(&slot_id, now, 3600);
            }
            Err((0, msg)) if msg.contains("not set") => {
                warn!(
                    "[AI Revolver] Chamber {} unconfigured ({}), marking Unconfigured",
                    slot_id, msg
                );
                let mut rev = state.revolver.lock().await;
                rev.rollback_chamber_fire(&slot_id);
                rev.set_chamber_status(&slot_id, ChamberStatus::Unconfigured);
            }
            Err((401 | 403, msg)) => {
                let auth_cooldown = std::env::var("AI_REVOLVER_AUTH_COOLDOWN_SECS")
                    .ok()
                    .and_then(|v| v.trim().parse::<u64>().ok())
                    .filter(|&v| v > 0)
                    .unwrap_or(3_600);
                warn!(
                    "[AI Revolver] Chamber {} auth failed (401/403), placing on {}s cooldown: {}",
                    slot_id, auth_cooldown, msg
                );
                let mut rev = state.revolver.lock().await;
                rev.rollback_chamber_fire(&slot_id);
                rev.trip_chamber(&slot_id, now, auth_cooldown);
            }
            Err((code, msg)) => {
                warn!(
                    "[AI Revolver] Chamber {} unavailable (status={}): {}",
                    slot_id, code, msg
                );
                let mut rev = state.revolver.lock().await;
                rev.rollback_chamber_fire(&slot_id);
            }
        }
    }
    None
}

async fn resolve_non_streaming(
    state: &GatewayState,
    payload: &ChatCompletionRequest,
    local_hop: u8,
    tier_header: Option<&str>,
) -> ChatCompletionResponse {
    let req_model = payload.model.as_deref().unwrap_or("").trim();

    if is_local_tier_model(req_model) {
        return dispatch_local_tier(state, req_model, payload, local_hop).await;
    }

    // Explicit on-demand Coder GGUF — never routes through :1235 Instruct.
    if is_ondemand_coder_model(req_model) {
        match invoke_ondemand_coder(payload).await {
            Ok((text, used_model)) => {
                record_tier_usage(
                    state,
                    RevolverTier::Local,
                    &used_model,
                    "qwen25_coder",
                    false,
                )
                .await;
                return ChatCompletionResponse {
                    id: format!("chatcmpl-{}", uuid::Uuid::new_v4()),
                    object: "chat.completion".to_string(),
                    model: used_model,
                    chamber_used: "qwen25_coder".to_string(),
                    tier_used: Some("local".to_string()),
                    usage: None,
                    choices: vec![ChatCompletionChoice {
                        index: 0,
                        message: ChatMessageResp {
                            role: "assistant".to_string(),
                            content: text,
                        },
                        finish_reason: "stop".to_string(),
                    }],
                };
            }
            Err((code, msg)) => {
                warn!(
                    "[AI Revolver] On-demand coder failed (status={}): {}",
                    code, msg
                );
                return ChatCompletionResponse {
                    id: format!("chatcmpl-{}", uuid::Uuid::new_v4()),
                    object: "chat.completion".to_string(),
                    model: req_model.to_string(),
                    chamber_used: "qwen25_coder_unavailable".to_string(),
                    tier_used: Some("fallback".to_string()),
                    usage: None,
                    choices: vec![ChatCompletionChoice {
                        index: 0,
                        message: ChatMessageResp {
                            role: "assistant".to_string(),
                            content: msg,
                        },
                        finish_reason: "stop".to_string(),
                    }],
                };
            }
        }
    }

    // Direct Gemini 4 Interactions API v1 routing when requested
    if req_model.starts_with("gemini-") {
        let norm_model = normalize_gemini_model(req_model);
        match invoke_gemini_interactions(&norm_model, payload).await {
            Ok((text, used_model)) => {
                record_tier_usage(
                    state,
                    RevolverTier::Free,
                    &used_model,
                    "gemini_interactions_v1",
                    false,
                )
                .await;
                return ChatCompletionResponse {
                    id: format!("chatcmpl-{}", uuid::Uuid::new_v4()),
                    object: "chat.completion".to_string(),
                    model: used_model,
                    chamber_used: "gemini_interactions_v1".to_string(),
                    tier_used: Some("free".to_string()),
                    usage: None,
                    choices: vec![ChatCompletionChoice {
                        index: 0,
                        message: ChatMessageResp {
                            role: "assistant".to_string(),
                            content: text,
                        },
                        finish_reason: "stop".to_string(),
                    }],
                };
            }
            Err((code, msg)) => {
                warn!(
                    "[AI Revolver] Direct Gemini {} failed (status={}): {}; falling back to Revolver",
                    norm_model, code, msg
                );
            }
        }
    }

    // Direct OpenAI routing when gpt-* / o1* / o3* / o4* requested
    if req_model.starts_with("gpt-")
        || req_model.starts_with("o1")
        || req_model.starts_with("o3")
        || req_model.starts_with("o4")
    {
        match invoke_openai_direct(req_model, payload).await {
            Ok(text) => {
                record_tier_usage(state, RevolverTier::Paid, req_model, "openai_direct", false)
                    .await;
                return ChatCompletionResponse {
                    id: format!("chatcmpl-{}", uuid::Uuid::new_v4()),
                    object: "chat.completion".to_string(),
                    model: req_model.to_string(),
                    chamber_used: "openai_direct".to_string(),
                    tier_used: Some("paid".to_string()),
                    usage: None,
                    choices: vec![ChatCompletionChoice {
                        index: 0,
                        message: ChatMessageResp {
                            role: "assistant".to_string(),
                            content: text,
                        },
                        finish_reason: "stop".to_string(),
                    }],
                };
            }
            Err((code, msg)) => {
                warn!(
                    "[AI Revolver] Direct OpenAI {} failed (status={}): {}; falling back to Revolver",
                    req_model, code, msg
                );
            }
        }
    }

    // Grok requests use xAI's current Responses API behind our existing
    // OpenAI-compatible request contract.
    if req_model.starts_with("grok-") {
        match invoke_xai_responses(req_model, payload).await {
            Ok((text, usage)) => {
                record_xai_usage(state, usage.as_ref()).await;
                record_tier_usage(
                    state,
                    RevolverTier::Paid,
                    req_model,
                    "xai_responses_v1",
                    false,
                )
                .await;
                return ChatCompletionResponse {
                    id: format!("chatcmpl-{}", uuid::Uuid::new_v4()),
                    object: "chat.completion".to_string(),
                    model: req_model.to_string(),
                    chamber_used: "xai_responses_v1".to_string(),
                    tier_used: Some("paid".to_string()),
                    usage,
                    choices: vec![ChatCompletionChoice {
                        index: 0,
                        message: ChatMessageResp {
                            role: "assistant".to_string(),
                            content: text,
                        },
                        finish_reason: "stop".to_string(),
                    }],
                };
            }
            Err((code, error)) => {
                warn!(
                    "[AI Revolver] Direct xAI {} failed (status={}): {}",
                    req_model, code, error
                );
                return ChatCompletionResponse {
                    id: format!("chatcmpl-{}", uuid::Uuid::new_v4()),
                    object: "chat.completion".to_string(),
                    model: req_model.to_string(),
                    chamber_used: "xai_error_no_cross_provider_fallback".to_string(),
                    tier_used: Some("fallback".to_string()),
                    usage: None,
                    choices: vec![ChatCompletionChoice {
                        index: 0,
                        message: ChatMessageResp {
                            role: "assistant".to_string(),
                            content: "Grok is unavailable or not configured. The request was not sent to another AI provider.".to_string(),
                        },
                        finish_reason: "stop".to_string(),
                    }],
                };
            }
        }
    }

    // Direct NVIDIA NIM routing when nvidia/*, mistralai/*, or z-ai/* requested
    if is_nvidia_direct_model(req_model) {
        if let Some(key) = resolve_key("NVIDIA_API_KEY").await {
            match invoke_openai_compatible(
                "https://integrate.api.nvidia.com/v1/chat/completions",
                &key,
                req_model,
                payload,
                2048,
                0.2,
                30,
            )
            .await
            {
                Ok((text, used_model)) => {
                    record_tier_usage(
                        state,
                        RevolverTier::Free,
                        &used_model,
                        "nvidia_nim_direct",
                        false,
                    )
                    .await;
                    return ChatCompletionResponse {
                        id: format!("chatcmpl-{}", uuid::Uuid::new_v4()),
                        object: "chat.completion".to_string(),
                        model: used_model,
                        chamber_used: "nvidia_nim_direct".to_string(),
                        tier_used: Some("free".to_string()),
                        usage: None,
                        choices: vec![ChatCompletionChoice {
                            index: 0,
                            message: ChatMessageResp {
                                role: "assistant".to_string(),
                                content: text,
                            },
                            finish_reason: "stop".to_string(),
                        }],
                    };
                }
                Err((code, msg)) => {
                    warn!(
                        "[AI Revolver] Direct NVIDIA NIM {} failed (status={}): {}; falling back to Revolver",
                        req_model, code, msg
                    );
                }
            }
        } else {
            warn!(
                "[AI Revolver] NVIDIA_API_KEY unavailable for {}; falling back to Revolver",
                req_model
            );
        }
    }

    // Direct Hugging Face Inference Router routing when hf:*, meta-llama/*, or Qwen/* requested
    if let Some(hf_model) = strip_hf_direct_model(req_model) {
        if let Some(token) = resolve_hf_token().await {
            match invoke_openai_compatible(
                "https://router.huggingface.co/v1/chat/completions",
                &token,
                hf_model,
                payload,
                2048,
                0.2,
                30,
            )
            .await
            {
                Ok((text, used_model)) => {
                    record_tier_usage(
                        state,
                        RevolverTier::Free,
                        &used_model,
                        "hf_router_direct",
                        false,
                    )
                    .await;
                    return ChatCompletionResponse {
                        id: format!("chatcmpl-{}", uuid::Uuid::new_v4()),
                        object: "chat.completion".to_string(),
                        model: used_model,
                        chamber_used: "hf_router_direct".to_string(),
                        tier_used: Some("free".to_string()),
                        usage: None,
                        choices: vec![ChatCompletionChoice {
                            index: 0,
                            message: ChatMessageResp {
                                role: "assistant".to_string(),
                                content: text,
                            },
                            finish_reason: "stop".to_string(),
                        }],
                    };
                }
                Err((code, msg)) => {
                    warn!(
                        "[AI Revolver] Direct Hugging Face {} failed (status={}): {}; falling back to Revolver",
                        hf_model, code, msg
                    );
                }
            }
        } else {
            warn!(
                "[AI Revolver] HF_TOKEN unavailable for {}; falling back to Revolver",
                hf_model
            );
        }
    }

    // Explicit tiered routing with strict downward-only fallback (Paid -> Free -> Local; Free -> Local; Local -> Free for light)
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let (requested_tier, strict_local) = classify_revolver_tier(tier_header, req_model, payload);
    let chain = tier_fallback_chain(requested_tier, strict_local);
    info!(
        "[AI Revolver] Tiered routing: req_model='{}', requested_tier={}, chain={:?}",
        req_model,
        requested_tier.as_str(),
        chain
    );

    for (idx, tier) in chain.iter().copied().enumerate() {
        let fell_back_down = idx > 0 && tier != RevolverTier::Paid;
        match tier {
            RevolverTier::Paid => {
                if let Some((text, used_model, chamber, usage)) =
                    try_paid_tier_chambers(state, payload, now).await
                {
                    record_tier_usage(state, RevolverTier::Paid, &used_model, &chamber, false)
                        .await;
                    return ChatCompletionResponse {
                        id: format!("chatcmpl-{}", uuid::Uuid::new_v4()),
                        object: "chat.completion".to_string(),
                        model: used_model,
                        chamber_used: chamber,
                        tier_used: Some("paid".to_string()),
                        usage,
                        choices: vec![ChatCompletionChoice {
                            index: 0,
                            message: ChatMessageResp {
                                role: "assistant".to_string(),
                                content: text,
                            },
                            finish_reason: "stop".to_string(),
                        }],
                    };
                }
            }
            RevolverTier::Free => {
                if let Some((text, used_model, chamber)) =
                    try_free_tier_chambers(state, payload, now).await
                {
                    record_tier_usage(
                        state,
                        RevolverTier::Free,
                        &used_model,
                        &chamber,
                        fell_back_down && requested_tier == RevolverTier::Paid,
                    )
                    .await;
                    return ChatCompletionResponse {
                        id: format!("chatcmpl-{}", uuid::Uuid::new_v4()),
                        object: "chat.completion".to_string(),
                        model: used_model,
                        chamber_used: chamber,
                        tier_used: Some("free".to_string()),
                        usage: None,
                        choices: vec![ChatCompletionChoice {
                            index: 0,
                            message: ChatMessageResp {
                                role: "assistant".to_string(),
                                content: text,
                            },
                            finish_reason: "stop".to_string(),
                        }],
                    };
                }
            }
            RevolverTier::Local => {
                if let Some((text, used_model, chamber)) =
                    try_local_tier_chamber(state, payload).await
                {
                    record_tier_usage(
                        state,
                        RevolverTier::Local,
                        &used_model,
                        &chamber,
                        fell_back_down,
                    )
                    .await;
                    return ChatCompletionResponse {
                        id: format!("chatcmpl-{}", uuid::Uuid::new_v4()),
                        object: "chat.completion".to_string(),
                        model: used_model,
                        chamber_used: chamber,
                        tier_used: Some("local".to_string()),
                        usage: None,
                        choices: vec![ChatCompletionChoice {
                            index: 0,
                            message: ChatMessageResp {
                                role: "assistant".to_string(),
                                content: text,
                            },
                            finish_reason: "stop".to_string(),
                        }],
                    };
                }
            }
        }
    }

    let fallback = AiModelRevolver::default().gemini_fallback;
    let prompt_preview = payload
        .messages
        .last()
        .map(|m| content_to_plain_text(&m.content))
        .unwrap_or_else(|| "status".to_string());

    let reply_content = format!(
        "Kuroshio Revolver offline fallback [{}]: no upstream API credentials or local Ollama endpoint answered for prompt \"{}\". Store GEMINI_API_KEY, NVIDIA_API_KEY, HF_TOKEN, GROQ_API_KEY, CLOUDFLARE_API_TOKEN, OPENROUTER_API_KEY, OPENAI_API_KEY, or XAI_API_KEY in the Atlantis Vault (:8081/api/vault/keys) or start Ollama on 127.0.0.1:11434. MiniMax-H3 / H3-Image / Comfy / Orbit are offline ComfyUI media (COMFYUI_URL). MiniMax-M4 is explicit-only via MINIMAX_M4_LOCAL_URL (weights not public yet).",
        fallback.model_name,
        prompt_preview.trim()
    );

    ChatCompletionResponse {
        id: format!("chatcmpl-{}", uuid::Uuid::new_v4()),
        object: "chat.completion".to_string(),
        model: fallback.model_name,
        chamber_used: format!("{}_offline_fallback", fallback.slot_id),
        tier_used: Some("fallback".to_string()),
        usage: None,
        choices: vec![ChatCompletionChoice {
            index: 0,
            message: ChatMessageResp {
                role: "assistant".to_string(),
                content: reply_content,
            },
            finish_reason: "stop".to_string(),
        }],
    }
}

async fn try_stream_gemini_sse(
    model: &str,
    payload: &ChatCompletionRequest,
    tx: &mpsc::Sender<String>,
) -> bool {
    let key = match resolve_key("GEMINI_API_KEY").await {
        Some(k) => k,
        None => return false,
    };
    let norm_model = normalize_gemini_model(model);
    let body = build_gemini_body(payload, &norm_model, true);

    let mut cmd = Command::new("curl");
    cmd.arg("-sS")
        .arg("--no-buffer")
        .arg("--max-time")
        .arg("120")
        .arg("-X")
        .arg("POST")
        .arg("-H")
        .arg("Content-Type: application/json")
        .arg("-H")
        .arg(format!("x-goog-api-key: {}", key))
        .arg("--data-binary")
        .arg("@-")
        .arg("https://generativelanguage.googleapis.com/v1/interactions")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(_) => return false,
    };
    if let Some(mut stdin) = child.stdin.take() {
        if stdin.write_all(body.to_string().as_bytes()).await.is_err() {
            return false;
        }
        drop(stdin);
    }

    let stdout = match child.stdout.take() {
        Some(s) => s,
        None => return false,
    };
    let mut lines = BufReader::new(stdout).lines();
    let chunk_id = format!("chatcmpl-{}", uuid::Uuid::new_v4());
    let mut emitted_any = false;

    while let Ok(Some(line)) = lines.next_line().await {
        let trimmed = line.trim();
        if let Some(data_str) = trimmed.strip_prefix("data:") {
            let data_trimmed = data_str.trim();
            if data_trimmed == "[DONE]" {
                break;
            }
            if let Ok(v) = serde_json::from_str::<Value>(data_trimmed) {
                if v["event_type"].as_str() == Some("step.delta")
                    && v["delta"]["type"].as_str() == Some("text")
                {
                    if let Some(txt) = v["delta"]["text"].as_str() {
                        emitted_any = true;
                        let chunk = json!({
                            "id": chunk_id,
                            "object": "chat.completion.chunk",
                            "model": norm_model,
                            "choices": [{
                                "index": 0,
                                "delta": { "content": txt },
                                "finish_reason": null
                            }]
                        });
                        if tx.send(chunk.to_string()).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    }
    let _ = child.wait().await;
    emitted_any
}

async fn try_stream_openai_sse(
    model: &str,
    payload: &ChatCompletionRequest,
    tx: &mpsc::Sender<String>,
) -> bool {
    let key = match resolve_key("OPENAI_API_KEY").await {
        Some(k) => k,
        None => return false,
    };
    let req_body = json!({
        "model": model,
        "messages": payload.messages,
        "max_tokens": payload.max_tokens.unwrap_or(2048),
        "temperature": payload.temperature.unwrap_or(0.2),
        "stream": true
    });

    let mut cmd = Command::new("curl");
    cmd.arg("-sS")
        .arg("--no-buffer")
        .arg("--max-time")
        .arg("120")
        .arg("-X")
        .arg("POST")
        .arg("-H")
        .arg("Content-Type: application/json")
        .arg("-H")
        .arg(format!("Authorization: Bearer {}", key))
        .arg("--data-binary")
        .arg("@-")
        .arg("https://api.openai.com/v1/chat/completions")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(_) => return false,
    };
    if let Some(mut stdin) = child.stdin.take() {
        if stdin
            .write_all(req_body.to_string().as_bytes())
            .await
            .is_err()
        {
            return false;
        }
        drop(stdin);
    }
    let stdout = match child.stdout.take() {
        Some(s) => s,
        None => return false,
    };
    let mut lines = BufReader::new(stdout).lines();
    let mut emitted_any = false;

    while let Ok(Some(line)) = lines.next_line().await {
        let trimmed = line.trim();
        if let Some(data_str) = trimmed.strip_prefix("data:") {
            let data_trimmed = data_str.trim();
            if data_trimmed == "[DONE]" {
                break;
            }
            if let Ok(v) = serde_json::from_str::<Value>(data_trimmed) {
                if v["choices"][0]["delta"]["content"].as_str().is_some() {
                    emitted_any = true;
                    if tx.send(data_trimmed.to_string()).await.is_err() {
                        break;
                    }
                }
            }
        }
    }
    let _ = child.wait().await;
    emitted_any
}

fn is_minimax_m4_model(req_model: &str) -> bool {
    matches!(
        req_model,
        "minimax_m4" | "MiniMax-M4" | "minimax4" | "MiniMax-M4 Offline Local"
    )
}

async fn post_chat_completion(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    Json(payload): Json<ChatCompletionRequest>,
) -> Response {
    let local_hop: u8 = headers
        .get("x-kuroshio-local-hop")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u8>().ok())
        .unwrap_or(0);
    let tier_header: Option<String> = headers
        .get("x-kuroshio-tier")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    // Explicit MiniMax-M4 / minimax4 — local offline only; do not fall through to free-spin chat.
    let req_model_early = payload.model.as_deref().unwrap_or("").trim();
    if is_minimax_m4_model(req_model_early) {
        refresh_gateway_chamber_config(&state).await;
        let chamber = {
            let rev = state.revolver.lock().await;
            rev.chambers
                .iter()
                .find(|c| c.slot_id == "minimax_m4")
                .cloned()
        };
        let Some(chamber) = chamber else {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({
                    "error": "minimax_m4 chamber missing from revolver pool",
                    "chamber_id": "minimax_m4",
                    "model": "MiniMax-M4"
                })),
            )
                .into_response();
        };
        match try_invoke_chamber(&chamber, &payload).await {
            Ok((text, used_model)) => {
                record_tier_usage(
                    state.as_ref(),
                    RevolverTier::Local,
                    &used_model,
                    "minimax_m4",
                    false,
                )
                .await;
                return (
                    StatusCode::OK,
                    Json(ChatCompletionResponse {
                        id: format!("chatcmpl-{}", uuid::Uuid::new_v4()),
                        object: "chat.completion".to_string(),
                        model: used_model,
                        chamber_used: "minimax_m4".to_string(),
                        tier_used: Some("local".to_string()),
                        usage: None,
                        choices: vec![ChatCompletionChoice {
                            index: 0,
                            message: ChatMessageResp {
                                role: "assistant".to_string(),
                                content: text,
                            },
                            finish_reason: "stop".to_string(),
                        }],
                    }),
                )
                    .into_response();
            }
            Err((code, msg)) => {
                let status = StatusCode::from_u16(code).unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
                return (
                    status,
                    Json(json!({
                        "error": msg,
                        "chamber_id": "minimax_m4",
                        "model": "MiniMax-M4",
                        "aliases": ["minimax4", "minimax_m4", "MiniMax-M4"],
                        "key_required": "MINIMAX_M4_LOCAL_URL",
                        "hosted_api_primary": false,
                        "weights_status": "not_public_yet"
                    })),
                )
                    .into_response();
            }
        }
    }

    if payload.stream == Some(true) {
        let (tx, rx) = mpsc::channel::<String>(64);
        let state_clone = Arc::clone(&state);
        let tier_header_clone = tier_header.clone();
        tokio::spawn(async move {
            let req_model = payload.model.as_deref().unwrap_or("").trim().to_string();
            let streamed = if req_model.starts_with("gemini-") {
                try_stream_gemini_sse(&req_model, &payload, &tx).await
            } else if req_model.starts_with("gpt-")
                || req_model.starts_with("o1")
                || req_model.starts_with("o3")
                || req_model.starts_with("o4")
            {
                try_stream_openai_sse(&req_model, &payload, &tx).await
            } else {
                false
            };

            if !streamed {
                let resp = resolve_non_streaming(
                    &state_clone,
                    &payload,
                    local_hop,
                    tier_header_clone.as_deref(),
                )
                .await;
                let text = resp
                    .choices
                    .first()
                    .map(|c| c.message.content.clone())
                    .unwrap_or_default();
                let chunk = json!({
                    "id": resp.id,
                    "object": "chat.completion.chunk",
                    "model": resp.model,
                    "chamber_used": resp.chamber_used,
                    "tier_used": resp.tier_used,
                    "choices": [{
                        "index": 0,
                        "delta": { "content": text },
                        "finish_reason": "stop"
                    }]
                });
                let _ = tx.send(chunk.to_string()).await;
            }
            let _ = tx.send("[DONE]".to_string()).await;
        });

        let event_stream = stream::unfold(rx, |mut rx| async move {
            rx.recv()
                .await
                .map(|data| (Ok::<Event, Infallible>(Event::default().data(data)), rx))
        });

        return Sse::new(event_stream)
            .keep_alive(KeepAlive::default())
            .into_response();
    }

    let resp = resolve_non_streaming(&state, &payload, local_hop, tier_header.as_deref()).await;
    (StatusCode::OK, Json(resp)).into_response()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VideoGenerationRequest {
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub content: Option<Value>,
    #[serde(default)]
    pub resolution: Option<String>,
    #[serde(default)]
    pub duration: Option<u32>,
    #[serde(default)]
    pub ratio: Option<String>,
    #[serde(default)]
    pub generate_audio: Option<bool>,
    /// When true, only verify chamber + key presence; do not call MiniMax (no paid render).
    #[serde(default)]
    pub dry_run: Option<bool>,
}

fn minimax_h3_chamber<'a>(rev: &'a AiModelRevolver) -> Option<&'a RevolverChamber> {
    rev.chambers.iter().find(|c| c.slot_id == "minimax_h3")
}

async fn resolve_comfyui_base_url() -> Option<String> {
    if let Some(url) = non_empty_env("COMFYUI_URL") {
        return Some(url.trim_end_matches('/').to_string());
    }
    resolve_key("COMFYUI_URL")
        .await
        .map(|u| u.trim_end_matches('/').to_string())
}

async fn get_media_chambers(State(state): State<Arc<GatewayState>>) -> Json<Value> {
    refresh_gateway_chamber_config(&state).await;
    let now = now_epoch_secs();
    let comfy_url = resolve_comfyui_base_url().await;
    let rev = state.revolver.lock().await;
    let chambers: Vec<Value> = rev
        .chambers
        .iter()
        .filter(|c| is_media_only_chamber(&c.slot_id))
        .map(|c| {
            let mut probe = c.clone();
            let available = probe.is_available(now);
            let endpoint = match c.slot_id.as_str() {
                "comfyui" | "minimax_h3" | "minimax_h3_image" => {
                    comfy_url.clone().unwrap_or_else(|| c.endpoint_url.clone())
                }
                _ => c.endpoint_url.clone(),
            };
            let gate = c.api_key_env_var.clone().unwrap_or_default();
            json!({
                "id": c.slot_id,
                "model": c.model_name,
                "provider": c.provider_name,
                "endpoint": endpoint,
                "modality": media_chamber_modality(&c.slot_id),
                "api_key_env": c.api_key_env_var,
                "status": format!("{:?}", c.status),
                "available": available,
                "key_required": if gate.is_empty() { Value::Null } else { json!(gate) },
            })
        })
        .collect();
    Json(json!({
        "object": "media_chamber_list",
        "default_chat_tier_unchanged": true,
        "data": chambers
    }))
}

async fn post_video_generation(
    State(state): State<Arc<GatewayState>>,
    Json(req): Json<VideoGenerationRequest>,
) -> Response {
    refresh_gateway_chamber_config(&state).await;
    let dry_run = req.dry_run.unwrap_or(true);
    let (chamber_snap, status) = {
        let rev = state.revolver.lock().await;
        match minimax_h3_chamber(&rev) {
            Some(c) => (c.clone(), c.status),
            None => {
                return (
                    StatusCode::NOT_FOUND,
                    Json(json!({
                        "error": "minimax_h3 chamber missing from revolver pool",
                        "chamber_id": "minimax_h3",
                        "model": "MiniMax-H3"
                    })),
                )
                    .into_response();
            }
        }
    };

    let base = resolve_comfyui_base_url()
        .await
        .unwrap_or_else(|| chamber_snap.endpoint_url.clone());
    let url_present = resolve_comfyui_base_url().await.is_some();
    let mut reachable = false;
    if url_present {
        let probe = format!("{}/system_stats", base.trim_end_matches('/'));
        if let Ok((code, _)) = get_via_curl_timeout(&probe, &[], 3).await {
            reachable = code == 200;
        }
    }

    // Primary path is offline Comfy open weights — not hosted api.minimax.io.
    (
        StatusCode::OK,
        Json(json!({
            "object": "video_generation_offline_comfy",
            "chamber_id": chamber_snap.slot_id,
            "model": "MiniMax-H3",
            "modality": "video",
            "runtime": "comfyui_offline",
            "comfyui_url": base,
            "url_present": url_present,
            "comfy_reachable": reachable,
            "status": format!("{:?}", status),
            "available": url_present && status != ChamberStatus::Unconfigured && reachable,
            "key_required": "COMFYUI_URL",
            "weights": {
                "hf_repo": "Comfy-Org/MiniMax-H3",
                "recommended": "models/diffusion_models/minimax_h3_fl2va_pruned_int8_convrot.safetensors (~21 GiB)",
                "bf16_approx": "~66 GiB — needs Triton OK + free space",
                "orbit_lora": "models/loras/minimax_h3_flf2v_lora_v1.safetensors (pablodawson/MiniMax-H3-360-Orbit-LoRA)"
            },
            "dry_run": dry_run,
            "upstream_prompt_submitted": false,
            "hosted_api_demoted": true,
            "catalog": "carousel_rust_office/data/minimax_comfy_assets.json",
            "note": "Offline MiniMax-H3 via local ComfyUI. Set COMFYUI_URL; install Comfy ≥0.30 (0.47.1 recommended) on GPU workstation; Pis only point at that URL."
        })),
    )
        .into_response()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageGenerationRequest {
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub prompt: Option<String>,
    #[serde(default)]
    pub dry_run: Option<bool>,
}

async fn post_image_generation(
    State(state): State<Arc<GatewayState>>,
    Json(req): Json<ImageGenerationRequest>,
) -> Response {
    refresh_gateway_chamber_config(&state).await;
    let dry_run = req.dry_run.unwrap_or(true);
    let (chamber_snap, status) = {
        let rev = state.revolver.lock().await;
        match rev
            .chambers
            .iter()
            .find(|c| c.slot_id == "minimax_h3_image")
        {
            Some(c) => (c.clone(), c.status),
            None => {
                return (
                    StatusCode::NOT_FOUND,
                    Json(json!({
                        "error": "minimax_h3_image chamber missing",
                        "chamber_id": "minimax_h3_image",
                        "model": "MiniMax-H3-Image"
                    })),
                )
                    .into_response();
            }
        }
    };

    let base = resolve_comfyui_base_url()
        .await
        .unwrap_or_else(|| chamber_snap.endpoint_url.clone());
    let url_present = resolve_comfyui_base_url().await.is_some();
    (
        StatusCode::OK,
        Json(json!({
            "object": "image_generation_offline_comfy",
            "chamber_id": chamber_snap.slot_id,
            "model": "MiniMax-H3-Image",
            "modality": "image",
            "runtime": "comfyui_offline",
            "comfyui_url": base,
            "url_present": url_present,
            "status": format!("{:?}", status),
            "available": url_present && status != ChamberStatus::Unconfigured,
            "key_required": "COMFYUI_URL",
            "weights": {
                "hf_repo": "MiniMaxAI/MiniMax-H3-Image",
                "comfy_path_hint": "per Comfy H3-Image template under models/"
            },
            "dry_run": dry_run,
            "upstream_prompt_submitted": false,
            "hosted_api_demoted": true,
            "catalog": "carousel_rust_office/data/minimax_comfy_assets.json",
            "note": "Offline MiniMax-H3-Image via local ComfyUI open weights — not hosted api.minimax.io."
        })),
    )
        .into_response()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComfyUiDryRunRequest {
    #[serde(default)]
    pub dry_run: Option<bool>,
}

async fn post_comfyui_tool(
    State(state): State<Arc<GatewayState>>,
    Json(req): Json<ComfyUiDryRunRequest>,
) -> Response {
    refresh_gateway_chamber_config(&state).await;
    let dry_run = req.dry_run.unwrap_or(true);
    let (chamber_snap, status) = {
        let rev = state.revolver.lock().await;
        match rev.chambers.iter().find(|c| c.slot_id == "comfyui") {
            Some(c) => (c.clone(), c.status),
            None => {
                return (
                    StatusCode::NOT_FOUND,
                    Json(json!({
                        "error": "comfyui chamber missing",
                        "chamber_id": "comfyui"
                    })),
                )
                    .into_response();
            }
        }
    };

    let base = resolve_comfyui_base_url()
        .await
        .unwrap_or_else(|| chamber_snap.endpoint_url.clone());
    let url_present = resolve_comfyui_base_url().await.is_some();

    if dry_run || status == ChamberStatus::Unconfigured || !url_present {
        let mut reachable = false;
        let mut probe_status: Option<u16> = None;
        let mut probe_error: Option<String> = None;
        if url_present {
            let probe_url = format!("{}/system_stats", base.trim_end_matches('/'));
            match get_via_curl_timeout(&probe_url, &[], 3).await {
                Ok((code, _)) => {
                    probe_status = Some(code);
                    reachable = code == 200;
                }
                Err(e) => probe_error = Some(e),
            }
        }
        return (
            StatusCode::OK,
            Json(json!({
                "object": "comfyui_tool_dry_run",
                "chamber_id": "comfyui",
                "model": "ComfyUI",
                "modality": "tool",
                "endpoint": base,
                "url_present": url_present,
                "status": format!("{:?}", status),
                "reachable": reachable,
                "probe_status": probe_status,
                "probe_error": probe_error,
                "key_required": "COMFYUI_URL",
                "upstream_prompt_submitted": false,
                "orbit_lora": {
                    "id": "minimax_h3_360_orbit_lora",
                    "hf_repo": "pablodawson/MiniMax-H3-360-Orbit-LoRA",
                    "file": "minimax_h3_flf2v_lora_v1.safetensors",
                    "size_approx": "~155 MiB",
                    "comfy_relative_path": "models/loras/minimax_h3_flf2v_lora_v1.safetensors",
                    "requires_base_approx": "~21 GiB Comfy-Org/MiniMax-H3 FL2VA pruned int8",
                    "applies_to_hosted_minimax_api": false,
                    "downloaded": false,
                    "catalog": "carousel_rust_office/data/minimax_comfy_assets.json"
                },
                "note": "Set COMFYUI_URL in env or Atlantis vault (e.g. http://10.0.0.237:8188). Orbit LoRA is Comfy-side (not hosted MiniMax API). Do not install heavy Comfy/H3 base on Pi RAM; point Pis at workstation/GPU Comfy. No multi-GiB download without free-space check + Triton OK."
            })),
        )
            .into_response();
    }

    (
        StatusCode::NOT_IMPLEMENTED,
        Json(json!({
            "error": "Full ComfyUI /prompt submit not enabled in this lean pool wiring; use dry_run or call ComfyUI directly",
            "chamber_id": "comfyui",
            "endpoint": base,
            "hint": "POST /v1/tools/comfyui with {\"dry_run\":true} for health/routing proof"
        })),
    )
        .into_response()
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();

    let port = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(8084);

    let mut revolver = AiModelRevolver::default();
    if let Some(ollama) = revolver
        .chambers
        .iter_mut()
        .find(|c| c.slot_id == "ollama_local")
    {
        if let Some(model) = non_empty_env("OLLAMA_MODEL") {
            ollama.model_name = model;
        }
        if let Some(url) = non_empty_env("OLLAMA_URL") {
            ollama.endpoint_url = url;
        }
    }
    if let Some(nvidia) = revolver
        .chambers
        .iter_mut()
        .find(|c| c.slot_id == "nvidia_nim")
    {
        if let Some(model) = non_empty_env("NVIDIA_MODEL") {
            nvidia.model_name = model;
        }
    }
    if let Some(hf) = revolver
        .chambers
        .iter_mut()
        .find(|c| c.slot_id == "hf_router")
    {
        if let Some(model) = non_empty_env("HF_MODEL") {
            hf.model_name = model;
        }
    }
    if let Some(url) = non_empty_env("COMFYUI_URL") {
        let base = url.trim_end_matches('/').to_string();
        for slot in ["comfyui", "minimax_h3", "minimax_h3_image"] {
            if let Some(c) = revolver.chambers.iter_mut().find(|c| c.slot_id == slot) {
                c.endpoint_url = base.clone();
            }
        }
    }
    if let Some(m4) = revolver
        .chambers
        .iter_mut()
        .find(|c| c.slot_id == "minimax_m4")
    {
        if let Some(url) = non_empty_env("MINIMAX_M4_LOCAL_URL") {
            m4.endpoint_url = url.trim_end_matches('/').to_string();
        }
    }
    // Bind Kuroshio model-vault paths into gate envs when local files exist (no secrets).
    bind_model_vault_path_envs();
    for (slot, env_name) in [
        ("unlimited_svg", "UNLIMITED_SVG_PATH"),
        ("ben3", "BEN3_PATH"),
        ("anystitch", "ANYSTITCH_PATH"),
        ("lightnav", "LIGHTNAV_PATH"),
        ("molmo3_4b", "MOLMO3_4B_PATH"),
        ("visionpsy2", "VISIONPSY2_PATH"),
        ("velvetvoice", "VELVETVOICE_PATH"),
        ("qwen25_coder", "QWEN25_CODER_PATH"),
        ("kokoro", "KOKORO_TTS_PATH"),
        ("edgerock_4b", "EDGEROCK_4B_PATH"),
        ("minicpm_v26", "MINICPM_V26_PATH"),
        ("qwen25_vl_3b", "QWEN25_VL_3B_PATH"),
        ("haru_4b_speech", "HARU_4B_SPEECH_PATH"),
        ("lfm3_omni_2b", "LFM3_OMNI_2B_PATH"),
    ] {
        if let Some(c) = revolver.chambers.iter_mut().find(|c| c.slot_id == slot) {
            if let Some(path) = non_empty_env(env_name) {
                if slot == "qwen25_coder" {
                    // Keep HTTP on-demand endpoint; path gate is separate from :1235 Instruct.
                    c.endpoint_url = default_coder_runtime_url();
                } else {
                    c.endpoint_url = format!("file://{}", path);
                }
            }
        }
    }
    refresh_revolver_config(&mut revolver).await;

    let state = Arc::new(GatewayState {
        revolver: Mutex::new(revolver),
        xai_usage: Mutex::new(XaiUsageTotals::default()),
        tier_usage: Mutex::new(TierUsageTotals::default()),
        openai_cooldown_until: AtomicU64::new(0),
        xai_cooldown_until: AtomicU64::new(0),
        local_pool: LocalNodePool::from_env(),
    });

    let app = Router::new()
        .route("/health", get(get_health))
        .route("/v1/health", get(get_health))
        .route("/v1/models", get(get_models))
        .route("/v1/budgets", get(get_budgets))
        .route("/v1/local/nodes", get(get_local_nodes))
        .route("/v1/media/chambers", get(get_media_chambers))
        .route("/v2/video_generation", post(post_video_generation))
        .route("/v1/images/generations", post(post_image_generation))
        .route("/v1/tools/comfyui", post(post_comfyui_tool))
        .route("/v1/chat/completions", post(post_chat_completion))
        .route("/chat/completions", post(post_chat_completion))
        .layer(DefaultBodyLimit::max(16 * 1024 * 1024))
        .layer(CorsLayer::permissive())
        .with_state(state);

    let addr = format!("0.0.0.0:{}", port);
    info!(
        "Kuroshio AI Revolver Gateway (Rust) listening on http://{}",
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
    fn test_normalize_legacy_gemini_models() {
        assert_eq!(
            normalize_gemini_model("gemini-2.5-flash"),
            "gemini-3.5-flash-lite"
        );
        assert_eq!(
            normalize_gemini_model("gemini-2.5-pro"),
            "gemini-3.5-flash-lite"
        );
        assert_eq!(
            normalize_gemini_model("gemini-3.5-flash"),
            "gemini-3.5-flash-lite"
        );
        assert_eq!(
            normalize_gemini_model("gemini-3.8-flash"),
            "gemini-3.5-flash-lite"
        );
        assert_eq!(
            normalize_gemini_model("gemini-3.6-flash"),
            "gemini-3.5-flash-lite"
        );
        assert_eq!(
            normalize_gemini_model("gemini-2.5-flash-lite"),
            "gemini-2.5-flash-lite"
        );
        assert_eq!(
            normalize_gemini_model("gemini-1.5-pro"),
            "gemini-3.5-flash-lite"
        );
        assert_eq!(normalize_gemini_model("gemini-4-carbon"), "gemini-4-carbon");
        assert_eq!(normalize_gemini_model("gemini-4-argon"), "gemini-4-argon");
    }

    #[test]
    fn test_extract_gemini_interactions_outputs_fallback() {
        let resp = r#"{
            "id": "v1_out",
            "model": "gemini-3.8-flash",
            "status": "completed",
            "outputs": [
                { "type": "thought", "summary": "Internal" },
                { "type": "text", "text": "Hello from outputs!" }
            ]
        }"#;
        let text = extract_gemini_interactions_text(resp).unwrap();
        assert_eq!(text, "Hello from outputs!");
    }

    #[test]
    fn test_build_gemini_interactions_input_multimodal() {
        let msgs = vec![
            ChatMessageReq {
                role: "system".to_string(),
                content: json!("You are Kuroshio AI."),
            },
            ChatMessageReq {
                role: "user".to_string(),
                content: json!([
                    { "type": "text", "text": "Inspect this image" },
                    { "type": "image_url", "image_url": { "url": "data:image/png;base64,AAAA" } }
                ]),
            },
        ];
        let (sys, input) = build_gemini_interactions_input(&msgs);
        assert_eq!(sys.as_deref(), Some("You are Kuroshio AI."));
        let arr = input.as_array().expect("multimodal array");
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0]["type"], "text");
        assert_eq!(arr[1]["type"], "image");
        assert_eq!(arr[1]["mime_type"], "image/png");
        assert_eq!(arr[1]["data"], "AAAA");
    }

    #[test]
    fn test_extract_gemini_interactions_text() {
        let resp = r#"{
            "id": "v1_abc",
            "model": "gemini-4-hydrogen",
            "status": "completed",
            "steps": [
                { "type": "thought", "summary": "Thinking..." },
                { "type": "model_output", "content": [{ "type": "text", "text": "Hello Nautilus!" }] }
            ]
        }"#;
        let text = extract_gemini_interactions_text(resp).unwrap();
        assert_eq!(text, "Hello Nautilus!");
    }

    #[test]
    fn test_build_xai_responses_request_and_extract_usage() {
        let request = ChatCompletionRequest {
            messages: vec![ChatMessageReq {
                role: "user".to_string(),
                content: json!("Review this Rust function"),
            }],
            model: Some("grok-4.7".to_string()),
            stream: Some(false),
            max_tokens: Some(256),
            temperature: Some(0.2),
            thinking_level: None,
            chamber_weights: None,
        };
        let body = build_xai_responses_body(&request, "grok-4.7");
        assert_eq!(body["model"], "grok-4.7");
        assert_eq!(body["input"][0]["role"], "user");
        assert_eq!(body["max_output_tokens"], 256);
        assert_eq!(body["input"][0]["content"], "Review this Rust function");

        let response = r#"{"output":[{"type":"message","content":[{"type":"output_text","text":"Looks good."}]}],"usage":{"input_tokens":12,"output_tokens":4,"total_tokens":16,"cost_in_usd_ticks":123}}"#;
        let (text, usage) = extract_xai_responses_text(response).unwrap();
        assert_eq!(text, "Looks good.");
        assert_eq!(usage.unwrap()["total_tokens"], 16);
    }

    #[test]
    fn test_xai_input_maps_openai_image_parts() {
        let converted = xai_input_content(&json!([
            { "type": "text", "text": "Inspect" },
            { "type": "image_url", "image_url": { "url": "data:image/png;base64,AAAA" } }
        ]));
        assert_eq!(converted[0]["type"], "input_text");
        assert_eq!(converted[1]["type"], "input_image");
        assert_eq!(converted[1]["image_url"], "data:image/png;base64,AAAA");
    }

    #[test]
    fn test_nvidia_and_huggingface_direct_model_routing_helpers() {
        assert!(is_nvidia_direct_model(
            "nvidia/nemotron-3.5-lightning-30b-a3b"
        ));
        assert!(is_nvidia_direct_model("mistralai/mistral-large-4-1t-a52b"));
        assert!(is_nvidia_direct_model("z-ai/glm-5.3-flash"));
        assert!(!is_nvidia_direct_model("gemini-3.8-flash"));

        assert_eq!(
            strip_hf_direct_model("hf:meta-llama/Llama-3.3-70B-Instruct:cheapest"),
            Some("meta-llama/Llama-3.3-70B-Instruct:cheapest")
        );
        assert_eq!(
            strip_hf_direct_model("meta-llama/Llama-3.3-70B-Instruct:cheapest"),
            Some("meta-llama/Llama-3.3-70B-Instruct:cheapest")
        );
        assert_eq!(
            strip_hf_direct_model("Qwen/Qwen3-Coder-30B-A3B-Instruct:cheapest"),
            Some("Qwen/Qwen3-Coder-30B-A3B-Instruct:cheapest")
        );
        assert_eq!(strip_hf_direct_model("hf:   "), None);
        assert_eq!(strip_hf_direct_model("revolver-auto"), None);
    }

    fn make_test_pool() -> LocalNodePool {
        LocalNodePool {
            nodes: vec![
                LocalNode::new(
                    "workstation_gpu",
                    "gpu",
                    LocalNodeKind::OllamaGpu,
                    "http://127.0.0.1:11434/api/chat",
                    "qwen2.5:1.5b",
                    2,
                ),
                LocalNode::new(
                    "workstation_cpu",
                    "cpu",
                    LocalNodeKind::RustCpu,
                    "http://127.0.0.1:1235/v1/chat/completions",
                    "default",
                    1,
                ),
                LocalNode::new(
                    "screen_pi_edge",
                    "edge",
                    LocalNodeKind::LanEdge,
                    "http://10.0.0.60:8084/v1/chat/completions",
                    "kuroshio-local",
                    1,
                ),
            ],
        }
    }

    #[test]
    fn test_kuroshio_local_prefers_cpu_and_fails_over_when_saturated_or_cooled() {
        let pool = make_test_pool();
        let now = 1_000;

        // Idle: CPU primary first, then GPU, then Edge
        let order: Vec<&str> = select_local_candidates(&pool, "kuroshio-local", 50, 64, 0, now)
            .into_iter()
            .map(|i| pool.nodes[i].id.as_str())
            .collect();
        assert_eq!(
            order,
            vec!["workstation_cpu", "workstation_gpu", "screen_pi_edge"]
        );

        // CPU saturated -> spills over to GPU and Edge before saturated CPU
        pool.nodes[1].in_flight.store(1, Ordering::Release);
        let saturated_order: Vec<&str> =
            select_local_candidates(&pool, "kuroshio-local", 50, 64, 0, now)
                .into_iter()
                .map(|i| pool.nodes[i].id.as_str())
                .collect();
        assert_eq!(
            saturated_order,
            vec!["workstation_gpu", "screen_pi_edge", "workstation_cpu"]
        );

        // CPU cooled down -> excluded in favor of GPU and Edge
        pool.nodes[1].in_flight.store(0, Ordering::Release);
        pool.nodes[1]
            .cooldown_until_epoch
            .store(now + 30, Ordering::Release);
        let cooled_order: Vec<&str> =
            select_local_candidates(&pool, "kuroshio-local", 50, 64, 0, now)
                .into_iter()
                .map(|i| pool.nodes[i].id.as_str())
                .collect();
        assert_eq!(cooled_order, vec!["workstation_gpu", "screen_pi_edge"]);
    }

    #[test]
    fn test_cluster_local_tier_routing_and_gpu_spillover() {
        let pool = make_test_pool();
        let now = 2_000;

        // Lightweight prompt -> edge first, then gpu, then cpu
        let light: Vec<&str> =
            select_local_candidates(&pool, "kuroshio-cluster-local", 120, 64, 0, now)
                .into_iter()
                .map(|i| pool.nodes[i].id.as_str())
                .collect();
        assert_eq!(
            light,
            vec!["screen_pi_edge", "workstation_gpu", "workstation_cpu"]
        );

        // Heavy prompt -> gpu first, then cpu, then edge
        let heavy: Vec<&str> =
            select_local_candidates(&pool, "kuroshio-cluster-local", 600, 256, 0, now)
                .into_iter()
                .map(|i| pool.nodes[i].id.as_str())
                .collect();
        assert_eq!(
            heavy,
            vec!["workstation_gpu", "workstation_cpu", "screen_pi_edge"]
        );

        // Heavy prompt with GPU at max concurrency -> spills to cpu, then edge, then saturated gpu
        pool.nodes[0].in_flight.store(2, Ordering::Release);
        let spill: Vec<&str> =
            select_local_candidates(&pool, "kuroshio-cluster-local", 600, 256, 0, now)
                .into_iter()
                .map(|i| pool.nodes[i].id.as_str())
                .collect();
        assert_eq!(
            spill,
            vec!["workstation_cpu", "screen_pi_edge", "workstation_gpu"]
        );
    }

    #[test]
    fn test_local_hop_prevents_lan_edge_loops_and_gpu_is_strict() {
        let pool = make_test_pool();
        let now = 3_000;

        let hopped: Vec<&str> =
            select_local_candidates(&pool, "kuroshio-cluster-local", 50, 32, 1, now)
                .into_iter()
                .map(|i| pool.nodes[i].id.as_str())
                .collect();
        assert!(!hopped.contains(&"screen_pi_edge"));
        assert_eq!(hopped, vec!["workstation_gpu", "workstation_cpu"]);

        let gpu_only: Vec<&str> = select_local_candidates(&pool, "kuroshio-gpu", 50, 32, 0, now)
            .into_iter()
            .map(|i| pool.nodes[i].id.as_str())
            .collect();
        assert_eq!(gpu_only, vec!["workstation_gpu"]);

        let edge_order: Vec<&str> = select_local_candidates(&pool, "kuroshio-edge", 50, 32, 0, now)
            .into_iter()
            .map(|i| pool.nodes[i].id.as_str())
            .collect();
        assert_eq!(edge_order, vec!["screen_pi_edge", "workstation_cpu"]);
    }

    #[test]
    fn test_screen_pi_role_offloads_heavy_to_lan_gpu_and_blocks_hop_loop() {
        let pool = LocalNodePool {
            nodes: vec![
                LocalNode::new(
                    "screen_pi_local",
                    "edge",
                    LocalNodeKind::RustCpu,
                    "http://127.0.0.1:1235/v1/chat/completions",
                    "default",
                    1,
                ),
                LocalNode::new(
                    "lan_upstream_gpu",
                    "gpu",
                    LocalNodeKind::LanGpu,
                    "http://10.0.0.237:8084/v1/chat/completions",
                    "kuroshio-gpu",
                    2,
                ),
            ],
        };
        let now = 4_000;

        let light: Vec<&str> =
            select_local_candidates(&pool, "kuroshio-cluster-local", 100, 64, 0, now)
                .into_iter()
                .map(|i| pool.nodes[i].id.as_str())
                .collect();
        assert_eq!(light, vec!["screen_pi_local", "lan_upstream_gpu"]);

        let heavy: Vec<&str> =
            select_local_candidates(&pool, "kuroshio-cluster-local", 100, 256, 0, now)
                .into_iter()
                .map(|i| pool.nodes[i].id.as_str())
                .collect();
        assert_eq!(heavy, vec!["lan_upstream_gpu", "screen_pi_local"]);

        let hopped_local: Vec<&str> =
            select_local_candidates(&pool, "kuroshio-local", 100, 64, 1, now)
                .into_iter()
                .map(|i| pool.nodes[i].id.as_str())
                .collect();
        assert_eq!(hopped_local, vec!["screen_pi_local"]);

        let gpu_hop0: Vec<&str> = select_local_candidates(&pool, "kuroshio-gpu", 50, 32, 0, now)
            .into_iter()
            .map(|i| pool.nodes[i].id.as_str())
            .collect();
        assert_eq!(gpu_hop0, vec!["lan_upstream_gpu"]);

        let gpu_hop1: Vec<&str> = select_local_candidates(&pool, "kuroshio-gpu", 50, 32, 1, now)
            .into_iter()
            .map(|i| pool.nodes[i].id.as_str())
            .collect();
        assert!(gpu_hop1.is_empty());
    }

    #[test]
    fn test_tiered_routing_classification_and_downward_fallback_chains() {
        let light_req = ChatCompletionRequest {
            messages: vec![ChatMessageReq {
                role: "user".to_string(),
                content: json!("Quick status check?"),
            }],
            model: Some("revolver-auto".to_string()),
            stream: None,
            max_tokens: None,
            temperature: None,
            thinking_level: None,
            chamber_weights: None,
        };
        assert_eq!(
            classify_revolver_tier(None, "revolver-auto", &light_req),
            (RevolverTier::Local, false)
        );
        assert_eq!(
            tier_fallback_chain(RevolverTier::Local, false),
            vec![RevolverTier::Local, RevolverTier::Free]
        );
        assert_eq!(
            tier_fallback_chain(RevolverTier::Local, true),
            vec![RevolverTier::Local]
        );

        let normal_req = ChatCompletionRequest {
            messages: vec![ChatMessageReq {
                role: "user".to_string(),
                content: json!(
                    "Write a clear summary of today's office deployment updates and list three follow-up items for the release checklist."
                ),
            }],
            model: Some("revolver-auto".to_string()),
            stream: None,
            max_tokens: None,
            temperature: None,
            thinking_level: None,
            chamber_weights: None,
        };
        assert_eq!(
            classify_revolver_tier(None, "revolver-auto", &normal_req),
            (RevolverTier::Free, false)
        );
        // Free falls back DOWN to Local, NEVER up to Paid
        assert_eq!(
            tier_fallback_chain(RevolverTier::Free, false),
            vec![RevolverTier::Free, RevolverTier::Local]
        );

        // Explicit tier header / virtual model for Paid falls back DOWN Paid -> Free -> Local
        assert_eq!(
            classify_revolver_tier(Some("paid"), "revolver-auto", &normal_req),
            (RevolverTier::Paid, false)
        );
        assert_eq!(
            classify_revolver_tier(None, "tier:paid", &normal_req),
            (RevolverTier::Paid, false)
        );
        assert_eq!(
            tier_fallback_chain(RevolverTier::Paid, false),
            vec![RevolverTier::Paid, RevolverTier::Free, RevolverTier::Local]
        );
    }

    #[test]
    fn test_ondemand_coder_model_aliases() {
        assert!(is_ondemand_coder_model("qwen25_coder"));
        assert!(is_ondemand_coder_model("qwen2.5-coder-1.5b"));
        assert!(is_ondemand_coder_model("Qwen2.5-Coder-1.5B"));
        assert!(!is_ondemand_coder_model("kuroshio-local"));
        assert!(!is_ondemand_coder_model("qwen2.5:1.5b"));
        let url = default_coder_runtime_url();
        assert!(
            url.contains("1236"),
            "coder runtime must not use Instruct :1235"
        );
    }

    #[test]
    fn test_sync_chamber_config_marks_missing_keys_unconfigured() {
        let mut revolver = AiModelRevolver::default();
        let mut vault = serde_json::Map::new();
        vault.insert("GEMINI_API_KEY".to_string(), json!("gem-test-key"));
        vault.insert("CLOUDFLARE_API_TOKEN".to_string(), json!("cf-token"));
        // Deliberately omit CLOUDFLARE_ACCOUNT_ID first

        sync_revolver_chamber_config(&mut revolver, |_| false, Some(&vault), false);
        let summary = revolver.status_summary(500_000);
        let status_of = |slot: &str| {
            summary
                .iter()
                .find(|(id, ..)| id == slot)
                .map(|(_, st, _, _, avail)| (*st, *avail))
                .unwrap()
        };

        assert_eq!(
            status_of("groq_llama70b"),
            (ChamberStatus::Unconfigured, false)
        );
        assert_eq!(
            status_of("openrouter_deepseek_r1"),
            (ChamberStatus::Unconfigured, false)
        );
        assert_eq!(
            status_of("openrouter_llama33"),
            (ChamberStatus::Unconfigured, false)
        );
        assert_eq!(
            status_of("nvidia_nim"),
            (ChamberStatus::Unconfigured, false)
        );
        assert_eq!(status_of("hf_router"), (ChamberStatus::Unconfigured, false));
        // Cloudflare requires both token AND account ID
        assert_eq!(
            status_of("cloudflare_llama"),
            (ChamberStatus::Unconfigured, false)
        );
        assert_eq!(status_of("ollama_local"), (ChamberStatus::Ready, true));
        assert_eq!(status_of("gemini_free_tier"), (ChamberStatus::Ready, true));

        // Now add CLOUDFLARE_ACCOUNT_ID and HF cache token -> both transition back to Ready
        vault.insert("CLOUDFLARE_ACCOUNT_ID".to_string(), json!("cf-acct"));
        sync_revolver_chamber_config(&mut revolver, |_| false, Some(&vault), true);
        let summary2 = revolver.status_summary(500_001);
        let status_of2 = |slot: &str| {
            summary2
                .iter()
                .find(|(id, ..)| id == slot)
                .map(|(_, st, _, _, avail)| (*st, *avail))
                .unwrap()
        };
        assert_eq!(status_of2("cloudflare_llama"), (ChamberStatus::Ready, true));
        assert_eq!(status_of2("hf_router"), (ChamberStatus::Ready, true));
    }
}
