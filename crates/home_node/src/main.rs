mod tui;

use axum::{
    body::Bytes,
    extract::{
        ws::{Message, WebSocket},
        ConnectInfo, DefaultBodyLimit, Path, Query, State, WebSocketUpgrade,
    },
    http::{header, HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{delete, get, post},
    Json, Router,
};
use futures_util::StreamExt;
use home_node::ClubHomeNode;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, RwLock};
use tower_http::cors::CorsLayer;
use tracing::{error, info, Level};
use tracing_subscriber::FmtSubscriber;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditReportResponse {
    pub status: String,
    pub total_user_balances: f64,
    pub total_platform_liabilities: f64,
    pub total_treasury_balances: f64,
    pub reconciled_assets: f64,
    pub is_balanced: bool,
    pub allocations_valid: bool,
    pub governance_valid: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryPayload {
    pub cpu_usage_percent: f32,
    pub cpu_temp_celsius: Option<f32>,
    pub free_ram_mb: u64,
    pub total_ram_mb: u64,
    pub p99_latency_ms: f32,
    pub poh_score: f32,
    pub node_id: String,
    pub raft_term: u64,
    pub committed_log_index: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RailWebSocketMessage {
    pub r#type: String,
    pub payload: TelemetryPayload,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateTaskRequest {
    pub buyer_did: String,
    pub buyer_account: Uuid,
    pub budget_amount: f64,
    #[serde(default)]
    pub asset: Option<atlantis_protocol::AtlantisAsset>,
    #[serde(default)]
    pub category: Option<atlantis_protocol::JobCategory>,
    #[serde(default)]
    pub min_poh_score: Option<f32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraduateInitiateRequest {
    pub node_did: String,
    pub callsign: String,
    pub role: home_node::ClubOfficerRole,
    #[serde(default)]
    pub permissions: Vec<String>,
    pub validity_days: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateRoleRequest {
    pub node_did: String,
    pub new_role: home_node::ClubOfficerRole,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapClubProfileRequest {
    pub profile: atlantis_protocol::ClubProfile,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddSocialOfficerRequest {
    pub actor_did: String,
    pub officer_did: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssueMemberInviteRequest {
    pub actor_did: String,
    pub role_on_join: atlantis_protocol::ClubRole,
    pub tier_on_join: atlantis_protocol::MembershipTier,
    pub max_redemptions: u32,
    pub expires_at_s: u64,
    pub invite_code: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedeemMemberInviteRequest {
    pub invite_id: Uuid,
    pub invite_code: String,
    pub member_did: String,
    pub callsign: String,
    #[serde(default)]
    pub validity_days: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrantMembershipRequest {
    pub actor_did: String,
    pub member_did: String,
    pub callsign: String,
    pub role: atlantis_protocol::ClubRole,
    pub tier: atlantis_protocol::MembershipTier,
    #[serde(default)]
    pub expires_at_s: Option<u64>,
    #[serde(default)]
    pub validity_days: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssueMembershipPassRequest {
    pub actor_did: String,
    pub member_did: String,
    pub callsign: String,
    pub role: atlantis_protocol::ClubRole,
    pub tier: atlantis_protocol::MembershipTier,
    pub valid_until_s: u64,
    #[serde(default)]
    pub validity_days: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvisionStoreStakeRequest {
    pub node_account: Uuid,
    pub network_pool_treasury: Uuid,
    #[serde(default = "default_annual_stake")]
    pub annual_stake_usd: f64,
}

fn default_annual_stake() -> f64 {
    12.0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonthlyStakeDripRequest {
    pub escrow_id: Uuid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LaunchDaemonApprovalRequest {
    pub spec: home_node::DaemonServiceSpec,
    pub officer_did: String,
    pub auto_restart: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergeStoreAppRequest {
    pub baseline_files: std::collections::BTreeMap<String, String>,
    pub local_files: std::collections::BTreeMap<String, String>,
    pub upstream_files: std::collections::BTreeMap<String, String>,
    pub strategy: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergeStoreAppResponse {
    pub cleanly_merged_files: Vec<String>,
    pub conflict_count: usize,
    pub conflicts: Vec<home_node::MergeConflict>,
    pub merged_files: std::collections::BTreeMap<String, Option<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcLoginRequest {
    pub id_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlignAccountsRequest {
    pub primary_id_token: String,
    pub secondary_id_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssueWalletChallengeRequest {
    pub principal_did: String,
    pub wallet_pubkey_hex: String,
    pub ttl_s: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkSolanaWalletRequest {
    pub challenge: home_node::SolanaWalletLinkChallenge,
    pub signature_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncJwksRequest {
    pub jwks_json: String,
}

pub struct AppState {
    pub sessions: std::sync::Mutex<home_node::sessions::SessionStore>,
    pub founding_guild: std::sync::Mutex<home_node::founding_guild::FoundingGuildStore>,
    pub founding_guild_campaign_id: Uuid,
    pub founding_guild_approved_issuers: Vec<String>,
    pub home_node: RwLock<ClubHomeNode>,
    pub service_gate: RwLock<home_node::ServiceApprovalGate>,
    pub key_vault: Arc<home_node::network_vault::NetworkKeyVault>,
    pub maps_gateway: Arc<home_node::maps_gateway::MapsRenderGateway>,
    pub lora_gate: RwLock<home_node::car_sentry::LoraMeshSecurityGate>,
    pub telemetry_tx: broadcast::Sender<RailWebSocketMessage>,
    pub sysinfo_state: std::sync::Mutex<sysinfo::System>,
    pub components_state: std::sync::Mutex<sysinfo::Components>,
}

fn read_system_telemetry(
    node_id: &str,
    raft_term: u64,
    committed_log_index: u64,
    sys: &mut sysinfo::System,
    components: &mut sysinfo::Components,
) -> TelemetryPayload {
    sys.refresh_cpu_usage();
    sys.refresh_memory();
    components.refresh(false);

    let cpu_usage_percent = sys.global_cpu_usage();
    let free_ram_mb = sys.available_memory() / 1024 / 1024;
    let total_ram_mb = sys.total_memory() / 1024 / 1024;

    // Detect thermal sensor dynamically across Linux, macOS, and Windows via sysinfo,
    // with thermal_zone0 fallback on embedded Linux boards
    let cpu_temp_celsius = components
        .iter()
        .find(|c| {
            let label = c.label().to_lowercase();
            label.contains("cpu") || label.contains("core") || label.contains("soc")
        })
        .and_then(|c| c.temperature())
        .or_else(|| components.iter().next().and_then(|c| c.temperature()))
        .or_else(|| {
            std::fs::read_to_string("/sys/class/thermal/thermal_zone0/temp")
                .ok()
                .and_then(|s| s.trim().parse::<f32>().ok().map(|m| m / 1000.0))
        });

    // Compute dynamic Proof-of-Health (PoH) score from live vitals
    let temp_penalty = match cpu_temp_celsius {
        Some(t) if t > 80.0 => (t - 80.0) * 1.5,
        Some(t) if t > 65.0 => (t - 65.0) * 0.5,
        _ => 0.0,
    };
    let cpu_penalty = if cpu_usage_percent > 85.0 {
        (cpu_usage_percent - 85.0) * 0.8
    } else {
        0.0
    };
    let ram_ratio = if total_ram_mb > 0 {
        free_ram_mb as f32 / total_ram_mb as f32
    } else {
        1.0
    };
    let ram_penalty = if ram_ratio < 0.15 {
        (0.15 - ram_ratio) * 100.0
    } else {
        0.0
    };

    let p99_latency_ms = 4.0;
    let poh_score = (100.0 - temp_penalty - cpu_penalty - ram_penalty).clamp(10.0, 99.9);

    TelemetryPayload {
        cpu_usage_percent,
        cpu_temp_celsius,
        free_ram_mb,
        total_ram_mb,
        p99_latency_ms,
        poh_score,
        node_id: node_id.to_string(),
        raft_term,
        committed_log_index,
    }
}

async fn get_audit_report(State(state): State<Arc<AppState>>) -> Json<AuditReportResponse> {
    let node = state.home_node.read().await;
    match node.ledger.verify_audit_invariants() {
        Ok(report) => Json(AuditReportResponse {
            status: "success".to_string(),
            total_user_balances: report.total_account_balances,
            total_platform_liabilities: report.active_escrow_locked,
            total_treasury_balances: *node
                .ledger
                .balances
                .get(&node.club_treasury_account)
                .unwrap_or(&0.0),
            reconciled_assets: report.total_account_balances + report.active_escrow_locked,
            is_balanced: report.invariants_passed,
            allocations_valid: true,
            governance_valid: true,
        }),
        Err(e) => {
            error!("Ledger invariant verification error: {}", e);
            Json(AuditReportResponse {
                status: "error".to_string(),
                total_user_balances: 0.0,
                total_platform_liabilities: 0.0,
                total_treasury_balances: 0.0,
                reconciled_assets: 0.0,
                is_balanced: false,
                allocations_valid: false,
                governance_valid: false,
            })
        }
    }
}

async fn get_marketplace_tasks(
    State(state): State<Arc<AppState>>,
) -> Json<Vec<atlantis_protocol::KuroshioEventEnvelope>> {
    let node = state.home_node.read().await;
    Json(node.consensus.log_entries.clone())
}

async fn post_create_task(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<CreateTaskRequest>,
) -> Result<Json<atlantis_protocol::KuroshioEventEnvelope>, (StatusCode, String)> {
    let mut node = state.home_node.write().await;
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let category =
        payload
            .category
            .unwrap_or_else(|| atlantis_protocol::JobCategory::ComputeTask {
                shader_or_pipeline: "dem_tile_baking_wgsl".to_string(),
                input_uri: "gyre://tiles/dem/tile_34_82.bin".to_string(),
            });

    let asset = payload
        .asset
        .unwrap_or(atlantis_protocol::AtlantisAsset::Usdc);
    let min_poh = payload.min_poh_score.unwrap_or(50.0);

    match node.dispatch_marketplace_job(
        payload.buyer_did,
        payload.buyer_account,
        category,
        payload.budget_amount,
        asset,
        min_poh,
        timestamp,
    ) {
        Ok((_vault, envelope)) => Ok(Json(envelope)),
        Err(e) => Err((StatusCode::BAD_REQUEST, format!("Ledger Error: {}", e))),
    }
}

async fn post_approve_daemon(
    State(state): State<Arc<AppState>>,
    Json(req): Json<LaunchDaemonApprovalRequest>,
) -> Result<Json<home_node::ServiceApprovalRecord>, (StatusCode, String)> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let mut gate = state.service_gate.write().await;
    let record = gate.approve_service(
        &req.spec,
        req.officer_did,
        now,
        req.auto_restart.unwrap_or(true),
    );
    info!(
        "[Service Gate] Approved service {} with fingerprint {}",
        record.service_id, record.approved_fingerprint
    );
    Ok(Json(record))
}

async fn get_service_schema() -> impl IntoResponse {
    Json(serde_json::json!({
        "$schema": "http://json-schema.org/draft-07/schema#",
        "title": "DaemonServiceSpec",
        "description": "Deterministic launch specification for background daemons under Chrysalis & Home Node supervision",
        "type": "object",
        "required": [
            "service_id",
            "command",
            "working_dir",
            "setup_steps",
            "env_vars",
            "ready_probe_url_or_path"
        ],
        "properties": {
            "service_id": { "type": "string", "description": "Unique identifier for the daemon" },
            "command": { "type": "string", "description": "Shell command to launch the daemon" },
            "working_dir": { "type": "string", "description": "Working directory from which to launch" },
            "setup_steps": { "type": "array", "items": { "type": "string" }, "description": "Commands to execute prior to launch" },
            "env_vars": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Environment key-values" },
            "ready_probe_url_or_path": { "type": "string", "description": "HTTP health URL or file path indicating daemon readiness" }
        }
    }))
}

async fn post_verify_daemon_launch(
    State(state): State<Arc<AppState>>,
    Json(spec): Json<home_node::DaemonServiceSpec>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let gate = state.service_gate.read().await;
    match gate.verify_launch(&spec) {
        Ok(()) => Ok(Json(
            serde_json::json!({ "status": "authorized", "fingerprint": spec.compute_fingerprint() }),
        )),
        Err(e) => Err((StatusCode::FORBIDDEN, e.to_string())),
    }
}

async fn post_3way_app_merge(
    Json(req): Json<MergeStoreAppRequest>,
) -> Result<Json<MergeStoreAppResponse>, (StatusCode, String)> {
    let mut baseline = home_node::FileTree::new();
    for (k, v) in req.baseline_files {
        baseline.insert(k, v.into_bytes());
    }
    let mut mine = home_node::FileTree::new();
    for (k, v) in req.local_files {
        mine.insert(k, v.into_bytes());
    }
    let mut theirs = home_node::FileTree::new();
    for (k, v) in req.upstream_files {
        theirs.insert(k, v.into_bytes());
    }

    let strat = match req.strategy.as_deref() {
        Some("mine") => home_node::MergeResolutionStrategy::KeepMine,
        Some("theirs") => home_node::MergeResolutionStrategy::TakeTheirs,
        _ => home_node::MergeResolutionStrategy::WriteConflictMarkers,
    };

    let outcome = home_node::merge_3way_trees(&baseline, &mine, &theirs, strat);

    let mut merged_utf8 = std::collections::BTreeMap::new();
    for (k, v) in outcome.files {
        merged_utf8.insert(
            k,
            v.map(|bytes| String::from_utf8_lossy(&bytes).to_string()),
        );
    }

    Ok(Json(MergeStoreAppResponse {
        cleanly_merged_files: outcome.cleanly_merged_files,
        conflict_count: outcome.conflicts.len(),
        conflicts: outcome.conflicts,
        merged_files: merged_utf8,
    }))
}

fn bearer(headers: &HeaderMap) -> Result<&str, (StatusCode, String)> {
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or((StatusCode::UNAUTHORIZED, "Bearer session required".into()))
}

fn authenticate_session(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<String, (StatusCode, String)> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Clock unavailable".into()))?
        .as_secs();
    state
        .sessions
        .lock()
        .map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "Session store unavailable".into(),
            )
        })?
        .authenticate(bearer(headers)?, now)
        .map_err(|_| {
            (
                StatusCode::UNAUTHORIZED,
                "Invalid or expired session".into(),
            )
        })
}

#[derive(Deserialize)]
struct LogoutRequest {
    #[serde(default)]
    all_sessions: bool,
}

async fn post_auth_logout(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<LogoutRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let principal = authenticate_session(&state, &headers)?;
    let mut store = state.sessions.lock().map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "Session store unavailable".into(),
        )
    })?;
    if req.all_sessions {
        store.revoke_all(&principal)
    } else {
        store.revoke(bearer(&headers)?)
    }
    .map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "Session revocation failed".into(),
        )
    })?;
    Ok(StatusCode::NO_CONTENT)
}

async fn get_auth_me(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let principal = authenticate_session(&state, &headers)?;
    let wallet = state
        .sessions
        .lock()
        .map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "Identity store unavailable".into(),
            )
        })?
        .wallet(&principal)
        .map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "Wallet lookup failed".into(),
            )
        })?;
    Ok(Json(serde_json::json!({
        "principal_did": principal,
        "linked_solana_wallet": wallet,
    })))
}

async fn post_auth_oidc_login(
    State(state): State<Arc<AppState>>,
    Json(req): Json<OidcLoginRequest>,
) -> Result<Json<home_node::VerifiedAtlantisSession>, (StatusCode, String)> {
    let mut node = state.home_node.write().await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs());
    node.jwks_verifier.ensure_google_keys().await.map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "Identity provider keys unavailable".into(),
        )
    })?;
    let mut session = node
        .jwks_verifier
        .verify_and_bind_jwt_at(&req.id_token, now)
        .map_err(|e| (StatusCode::UNAUTHORIZED, e))?;
    let now = now.ok_or((StatusCode::SERVICE_UNAVAILABLE, "Clock unavailable".into()))?;
    let (token, expires) = state
        .sessions
        .lock()
        .map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "Session store unavailable".into(),
            )
        })?
        .issue(&session.did, now, session.expires_at_s)
        .map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "Session persistence failed".into(),
            )
        })?;
    session.linked_solana_wallet = state
        .sessions
        .lock()
        .map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "Identity store unavailable".into(),
            )
        })?
        .wallet(&session.did)
        .map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "Wallet lookup failed".into(),
            )
        })?;
    session.session_token = token;
    session.expires_at_s = expires;
    Ok(Json(session))
}

async fn post_auth_align_accounts(
    State(state): State<Arc<AppState>>,
    Json(req): Json<AlignAccountsRequest>,
) -> Result<Json<home_node::VerifiedAtlantisSession>, (StatusCode, String)> {
    let _ = (state, req);
    Err((
        StatusCode::FORBIDDEN,
        "Account alignment requires durable migration support".into(),
    ))
}

async fn post_auth_issue_challenge(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<IssueWalletChallengeRequest>,
) -> Result<Json<home_node::SolanaWalletLinkChallenge>, (StatusCode, String)> {
    let principal = authenticate_session(&state, &headers)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if principal != req.principal_did {
        return Err((
            StatusCode::FORBIDDEN,
            "Account does not own wallet challenge".into(),
        ));
    }
    state
        .sessions
        .lock()
        .map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "Identity store unavailable".into(),
            )
        })?
        .issue_wallet_challenge(
            &principal,
            &req.wallet_pubkey_hex,
            now,
            req.ttl_s.unwrap_or(300),
        )
        .map(Json)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))
}

async fn post_auth_sync_jwks(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SyncJwksRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let _ = (state, req);
    Err((
        StatusCode::FORBIDDEN,
        "Client-supplied signing keys are forbidden".into(),
    ))
}

async fn post_auth_link_wallet(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<LinkSolanaWalletRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let principal = authenticate_session(&state, &headers)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if principal != req.challenge.principal_did {
        return Err((
            StatusCode::FORBIDDEN,
            "Account does not own wallet challenge".into(),
        ));
    }
    state
        .sessions
        .lock()
        .map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "Identity store unavailable".into(),
            )
        })?
        .link_wallet(&principal, &req.challenge, &req.signature_hex, now)
        .map(|wallet| {
            Json(serde_json::json!({
                "status": "LINKED",
                "principal_did": principal,
                "linked_solana_wallet": wallet,
            }))
        })
        .map_err(|e| (StatusCode::BAD_REQUEST, e))
}

async fn post_redeem_founding_guild(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<home_node::founding_guild::RedeemRequest>,
) -> impl IntoResponse {
    let principal = match authenticate_session(&state, &headers) {
        Ok(p) => p,
        Err((status, msg)) => return (status, Json(serde_json::json!({ "error": msg }))),
    };
    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    home_node::founding_guild::execute_redeem_http(
        &state.founding_guild,
        &principal,
        state.founding_guild_campaign_id,
        &state.founding_guild_approved_issuers,
        &req.pass,
        now_s,
    )
}

async fn get_club_officers(
    State(state): State<Arc<AppState>>,
) -> Json<Vec<home_node::OperativeRecord>> {
    let node = state.home_node.read().await;
    Json(node.registry.list_officers())
}

async fn post_graduate_initiate(
    State(state): State<Arc<AppState>>,
    Json(req): Json<GraduateInitiateRequest>,
) -> Result<Json<atlantis_protocol::ClubGraduationCertificate>, (StatusCode, String)> {
    let mut node = state.home_node.write().await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let validity_duration = req.validity_days.unwrap_or(365) * 86400;

    node.registry
        .graduate_initiate(
            &req.node_did,
            &req.callsign,
            req.role,
            req.permissions,
            now,
            validity_duration,
            atlantis_protocol::LocationDisclosurePolicy::ObfuscatedSector { sector_id: 1001 },
        )
        .map(Json)
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Graduation Error: {}", e),
            )
        })
}

async fn post_assign_role(
    State(state): State<Arc<AppState>>,
    Json(req): Json<UpdateRoleRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let mut node = state.home_node.write().await;
    node.registry
        .assign_officer_role(&req.node_did, req.new_role)
        .map(|_| StatusCode::OK)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))
}

async fn get_club_profile(
    State(state): State<Arc<AppState>>,
) -> Result<Json<atlantis_protocol::ClubProfile>, (StatusCode, String)> {
    let node = state.home_node.read().await;
    node.club_profile.clone().map(Json).ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            "club profile not bootstrapped".into(),
        )
    })
}

async fn get_club_members(
    State(state): State<Arc<AppState>>,
) -> Json<Vec<atlantis_protocol::ClubMemberGrant>> {
    let node = state.home_node.read().await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    Json(
        node.membership
            .list_active_members(now)
            .into_iter()
            .cloned()
            .collect(),
    )
}

async fn post_bootstrap_club_profile(
    State(state): State<Arc<AppState>>,
    Json(req): Json<BootstrapClubProfileRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let mut node = state.home_node.write().await;
    node.bootstrap_club_profile(req.profile)
        .map(|_| StatusCode::OK)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))
}

async fn post_add_social_officer(
    State(state): State<Arc<AppState>>,
    Json(req): Json<AddSocialOfficerRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let mut node = state.home_node.write().await;
    node.add_social_officer(&req.actor_did, &req.officer_did)
        .map(|_| StatusCode::OK)
        .map_err(|e| (StatusCode::FORBIDDEN, e.to_string()))
}

async fn post_issue_member_invite(
    State(state): State<Arc<AppState>>,
    Json(req): Json<IssueMemberInviteRequest>,
) -> Result<Json<atlantis_protocol::ClubInvite>, (StatusCode, String)> {
    let mut node = state.home_node.write().await;
    node.issue_member_invite(
        &req.actor_did,
        req.role_on_join,
        req.tier_on_join,
        req.max_redemptions,
        req.expires_at_s,
        &req.invite_code,
    )
    .map(Json)
    .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))
}

async fn post_redeem_member_invite(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RedeemMemberInviteRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let mut node = state.home_node.write().await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let validity = req.validity_days.unwrap_or(365).saturating_mul(86400);
    let (grant, cert) = node
        .redeem_member_invite(
            req.invite_id,
            &req.invite_code,
            &req.member_did,
            &req.callsign,
            now,
            validity,
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(serde_json::json!({
        "grant": grant,
        "certificate": cert,
    })))
}

async fn post_grant_membership(
    State(state): State<Arc<AppState>>,
    Json(req): Json<GrantMembershipRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let mut node = state.home_node.write().await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let validity = req.validity_days.unwrap_or(365).saturating_mul(86400);
    let (grant, cert) = node
        .grant_membership(
            &req.actor_did,
            &req.member_did,
            &req.callsign,
            req.role,
            req.tier,
            now,
            req.expires_at_s,
            validity,
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(serde_json::json!({
        "grant": grant,
        "certificate": cert,
    })))
}

async fn post_issue_membership_pass(
    State(state): State<Arc<AppState>>,
    Json(req): Json<IssueMembershipPassRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let mut node = state.home_node.write().await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let validity = req.validity_days.unwrap_or(365).saturating_mul(86400);
    let (pass, grant, cert) = node
        .issue_and_admit_membership_pass(
            &req.actor_did,
            &req.member_did,
            &req.callsign,
            req.role,
            req.tier,
            now,
            req.valid_until_s,
            validity,
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(serde_json::json!({
        "pass": pass,
        "grant": grant,
        "certificate": cert,
    })))
}

// ============================================================================
// CHARTER QUANTITATIVE ENGINE PLUGIN ENDPOINTS (FOR NAUTILUS OFFICE DAEMONS)
// ============================================================================

async fn get_charter_strategies(
    State(state): State<Arc<AppState>>,
) -> Json<Vec<home_node::CharterStrategy>> {
    let node = state.home_node.read().await;
    let strats: Vec<_> = node
        .charter_plugin
        .state
        .active_strategies
        .values()
        .cloned()
        .collect();
    Json(strats)
}

#[derive(Deserialize)]
struct ToggleCharterStrategyRequest {
    strategy_id: String,
    activated: bool,
}

async fn post_toggle_charter_strategy(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ToggleCharterStrategyRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let mut node = state.home_node.write().await;
    node.charter_plugin
        .set_strategy_active(&req.strategy_id, req.activated)
        .map(|_| StatusCode::OK)
        .map_err(|e| (StatusCode::NOT_FOUND, e))
}

#[derive(Deserialize)]
struct OfficeMarketTotemRequest {
    pair_id: u32,
    strategy_id: String,
    camera_ecef: [f64; 3],
}

async fn post_charter_office_totem(
    State(state): State<Arc<AppState>>,
    Json(req): Json<OfficeMarketTotemRequest>,
) -> Result<Json<home_node::OfficeMarketTotem3D>, (StatusCode, String)> {
    let mut node = state.home_node.write().await;
    let office_ecef = node
        .siren_radio_daemon
        .fortress
        .get_room_absolute_ecef("room_team7_office")
        .unwrap_or(node.siren_radio_daemon.fortress.ecef_coords);

    match node.charter_plugin.compute_office_totem_3d(
        office_ecef,
        req.camera_ecef,
        req.pair_id,
        &req.strategy_id,
    ) {
        Some(totem) => Ok(Json(totem)),
        None => Err((
            StatusCode::NOT_FOUND,
            format!("Strategy '{}' not found", req.strategy_id),
        )),
    }
}

async fn get_fortress_studio_state(
    State(state): State<Arc<AppState>>,
) -> Json<home_node::LemuriaStudioRoomState> {
    let node = state.home_node.read().await;
    Json(node.studio_room.state.clone())
}

#[derive(Deserialize)]
struct StudioProjectionRequest {
    camera_ecef: [f64; 3],
}

async fn post_fortress_studio_projection(
    State(state): State<Arc<AppState>>,
    Json(req): Json<StudioProjectionRequest>,
) -> Json<home_node::StudioHolodeckProjection3D> {
    let node = state.home_node.read().await;
    let room_ecef = node
        .siren_radio_daemon
        .fortress
        .get_room_absolute_ecef("room_lemuria_studio")
        .unwrap_or(node.siren_radio_daemon.fortress.ecef_coords);
    Json(
        node.studio_room
            .compute_holodeck_projection_3d(room_ecef, req.camera_ecef),
    )
}

async fn post_provision_store_stake(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ProvisionStoreStakeRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    // Gate pre-launch billing per CYAN_ECONOMY_PROPOSAL.md:
    let billing_enabled = std::env::var("ATLANTIS_BILLING_ENABLED")
        .map(|v| v == "1" || v == "true")
        .unwrap_or(false);
    if !billing_enabled {
        return Err((
            StatusCode::FORBIDDEN,
            "Pre-launch preview mode: store stake billing and recurring charges are currently disabled.".to_string(),
        ));
    }

    let mut node = state.home_node.write().await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_730_000_000);

    let current_bal = node
        .ledger
        .balances
        .get(&req.node_account)
        .copied()
        .unwrap_or(0.0);
    if current_bal < req.annual_stake_usd {
        return Err((
            StatusCode::PAYMENT_REQUIRED,
            format!(
                "Insufficient funds: account {} has ${:.2}, requires ${:.2} deposit before staking",
                req.node_account, current_bal, req.annual_stake_usd
            ),
        ));
    }
    if !node
        .ledger
        .balances
        .contains_key(&req.network_pool_treasury)
    {
        node.ledger.seed_account(req.network_pool_treasury, 0.0);
    }

    let ClubHomeNode {
        ref mut ledger,
        ref mut subscription_ledger,
        ..
    } = *node;

    match subscription_ledger.provision_google_pay_annual_node_stake(
        ledger,
        req.node_account,
        req.network_pool_treasury,
        req.annual_stake_usd,
        now,
    ) {
        Ok((vault, drip_tx)) => {
            let pool_bal = ledger
                .balances
                .get(&req.network_pool_treasury)
                .copied()
                .unwrap_or(0.0);
            Ok(Json(serde_json::json!({
                "status": "PROVISIONED",
                "escrow_vault_id": vault.id,
                "locked_amount_usd": vault.locked_amount,
                "month_1_drip_tx": drip_tx.id,
                "network_pool_balance_usd": pool_bal
            })))
        }
        Err(e) => Err((
            StatusCode::BAD_REQUEST,
            format!("Stake provisioning failed: {}", e),
        )),
    }
}

async fn post_monthly_stake_drip(
    State(state): State<Arc<AppState>>,
    Json(req): Json<MonthlyStakeDripRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let billing_enabled = std::env::var("ATLANTIS_BILLING_ENABLED")
        .map(|v| v == "1" || v == "true")
        .unwrap_or(false);
    if !billing_enabled {
        return Err((
            StatusCode::FORBIDDEN,
            "Pre-launch preview mode: monthly network pool drips are currently disabled."
                .to_string(),
        ));
    }

    let mut node = state.home_node.write().await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_730_000_000);

    let ClubHomeNode {
        ref mut ledger,
        ref mut subscription_ledger,
        ..
    } = *node;

    match subscription_ledger.drip_monthly_stake_to_network_pool(ledger, req.escrow_id, now) {
        Ok(tx) => Ok(Json(serde_json::json!({
            "status": "DRIPPED",
            "transaction_id": tx.id,
            "drip_amount_usd": tx.amount,
            "destination_treasury": tx.credit_account
        }))),
        Err(e) => Err((
            StatusCode::BAD_REQUEST,
            format!("Monthly drip failed: {}", e),
        )),
    }
}

async fn ws_execution_rail_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_execution_rail_socket(socket, state))
}

async fn handle_execution_rail_socket(mut socket: WebSocket, state: Arc<AppState>) {
    let mut rx = state.telemetry_tx.subscribe();

    // Send initial snapshot
    let initial_msg_str = {
        let node = state.home_node.read().await;
        let mut sys = state.sysinfo_state.lock().unwrap();
        let mut components = state.components_state.lock().unwrap();
        let initial_payload = read_system_telemetry(
            &node.club_node_id,
            node.consensus.current_term,
            node.consensus.committed_log_index,
            &mut sys,
            &mut components,
        );
        let msg = RailWebSocketMessage {
            r#type: "Telemetry".to_string(),
            payload: initial_payload,
        };
        serde_json::to_string(&msg).ok()
    };

    if let Some(json_str) = initial_msg_str {
        let _ = socket.send(Message::Text(json_str)).await;
    }

    loop {
        tokio::select! {
            telemetry_res = rx.recv() => {
                match telemetry_res {
                    Ok(telemetry_msg) => {
                        if let Ok(json_str) = serde_json::to_string(&telemetry_msg) {
                            if socket.send(Message::Text(json_str)).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            client_msg = socket.next() => {
                match client_msg {
                    Some(Ok(Message::Ping(payload))) => {
                        let _ = socket.send(Message::Pong(payload)).await;
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    _ => {}
                }
            }
        }
    }
}

fn extract_vault_token(headers: &HeaderMap) -> Option<String> {
    if let Some(v) = headers
        .get("x-atlantis-vault-token")
        .and_then(|h| h.to_str().ok())
    {
        if !v.trim().is_empty() {
            return Some(v.trim().to_string());
        }
    }
    if let Some(auth) = headers.get("authorization").and_then(|h| h.to_str().ok()) {
        if let Some(tok) = auth.trim().strip_prefix("Bearer ") {
            if !tok.trim().is_empty() {
                return Some(tok.trim().to_string());
            }
        }
    }
    None
}

// Vault API Handlers for Cluster Network Secret Store
async fn get_vault_keys(
    State(state): State<Arc<AppState>>,
) -> Json<Vec<home_node::network_vault::VaultKeyEntry>> {
    Json(state.key_vault.list_masked())
}

async fn post_set_vault_key(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<home_node::network_vault::SetKeyRequest>,
) -> Result<Json<home_node::network_vault::VaultKeyEntry>, (StatusCode, String)> {
    state
        .key_vault
        .set_key(payload)
        .map(Json)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))
}

async fn delete_vault_key(
    State(state): State<Arc<AppState>>,
    Path(key_name): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let deleted = state
        .key_vault
        .delete_key(&key_name)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    Ok(Json(serde_json::json!({
        "deleted": deleted,
        "key_name": key_name
    })))
}

async fn get_vault_export(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<home_node::network_vault::KeyExportBundle>, (StatusCode, String)> {
    let candidate = extract_vault_token(&headers).unwrap_or_default();
    if !state.key_vault.verify_cluster_token(&candidate) {
        return Err((
            StatusCode::UNAUTHORIZED,
            "Invalid or missing X-Atlantis-Vault-Token".to_string(),
        ));
    }
    let node_id = state.home_node.read().await.consensus.node_id.clone();
    Ok(Json(state.key_vault.export_cluster_bundle(&node_id)))
}

async fn post_vault_import(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(bundle): Json<home_node::network_vault::KeyExportBundle>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let candidate = extract_vault_token(&headers).unwrap_or_default();
    if !state.key_vault.verify_cluster_token(&candidate) {
        return Err((
            StatusCode::UNAUTHORIZED,
            "Invalid or missing X-Atlantis-Vault-Token".to_string(),
        ));
    }
    let count = state
        .key_vault
        .import_cluster_bundle(bundle)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    Ok(Json(
        serde_json::json!({ "status": "ok", "imported_keys": count }),
    ))
}

/// Read-only Wi-Fi profiles (includes PSK) for local reconnect tooling.
/// Requires loopback peer + valid `X-Atlantis-Vault-Token`.
async fn get_vault_wifi_profiles(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<Vec<home_node::network_vault::WifiProfile>>, (StatusCode, String)> {
    if !home_node::network_vault::is_loopback_socket_addr(addr) {
        return Err((
            StatusCode::FORBIDDEN,
            "wifi-profiles is loopback-only".to_string(),
        ));
    }
    let candidate = extract_vault_token(&headers).unwrap_or_default();
    if !state.key_vault.verify_cluster_token(&candidate) {
        return Err((
            StatusCode::UNAUTHORIZED,
            "Invalid or missing X-Atlantis-Vault-Token".to_string(),
        ));
    }
    let profiles = state.key_vault.list_wifi_profiles();
    // Metadata only — never log raw PSKs.
    info!(
        count = profiles.len(),
        peer = %addr,
        "[vault] wifi-profiles listed"
    );
    Ok(Json(profiles))
}

/// OFF-168: `reconnect_home_network` for kuroshio-actuator / levi / gigpet.
/// Loopback + vault token. Default `dry_run: true`. Never returns raw PSKs.
async fn post_reconnect_home_network(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<home_node::reconnect_home_network::ReconnectRequest>,
) -> Result<Json<home_node::reconnect_home_network::ReconnectReport>, (StatusCode, String)> {
    if !home_node::network_vault::is_loopback_socket_addr(addr) {
        return Err((
            StatusCode::FORBIDDEN,
            "reconnect-home is loopback-only".to_string(),
        ));
    }
    let candidate = extract_vault_token(&headers).unwrap_or_default();
    if !state.key_vault.verify_cluster_token(&candidate) {
        return Err((
            StatusCode::UNAUTHORIZED,
            "Invalid or missing X-Atlantis-Vault-Token".to_string(),
        ));
    }

    let profiles = state.key_vault.list_wifi_profiles();
    let creds = home_node::reconnect_home_network::creds_from_vault_profiles(&profiles);

    let nmcli: Box<dyn home_node::reconnect_home_network::NmcliBackend> = if req.dry_run {
        Box::new(home_node::reconnect_home_network::DryRunNmcli::default())
    } else {
        Box::new(home_node::reconnect_home_network::LiveNmcli)
    };
    let mesh = if req.dry_run {
        home_node::reconnect_home_network::DefaultMeshBackend::default()
    } else {
        home_node::reconnect_home_network::DefaultMeshBackend::inspect_host()
    };

    let report =
        home_node::reconnect_home_network::run_reconnect(&creds, &req, nmcli.as_ref(), &mesh);
    Ok(Json(report))
}

/// Actuator-compatible local dispatch for `reconnect_home_network` only.
/// Accepts the same `{directive, signatures?}` envelope shape as kuroshio-actuator
/// but executes only this action (loopback + vault token). Quorum verification for
/// live mutations remains the job of `:8900` kuroshio-actuator.
async fn post_local_actuator_reconnect(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(payload): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !home_node::network_vault::is_loopback_socket_addr(addr) {
        return Err((
            StatusCode::FORBIDDEN,
            "local actuator reconnect is loopback-only".to_string(),
        ));
    }
    let candidate = extract_vault_token(&headers).unwrap_or_default();
    if !state.key_vault.verify_cluster_token(&candidate) {
        return Err((
            StatusCode::UNAUTHORIZED,
            "Invalid or missing X-Atlantis-Vault-Token".to_string(),
        ));
    }

    let (action, params) = match payload.get("directive") {
        Some(serde_json::Value::String(s)) => (s.as_str(), serde_json::Value::Null),
        Some(serde_json::Value::Object(obj)) => {
            let action = obj.get("action").and_then(|v| v.as_str()).unwrap_or("");
            let params = obj
                .get("params")
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            (action, params)
        }
        _ => {
            return Ok(Json(serde_json::json!({
                "status": "REJECTED",
                "reason": "missing directive"
            })));
        }
    };

    if !home_node::reconnect_home_network::is_reconnect_action(action) {
        return Ok(Json(serde_json::json!({
            "status": "UNKNOWN_DIRECTIVE",
            "directive": action,
            "hint": "this local surface only accepts reconnect_home_network; use kuroshio-actuator :8900 for other directives"
        })));
    }

    // ReconnectRequest defaults dry_run=true; live apply requires explicit false.
    let req: home_node::reconnect_home_network::ReconnectRequest =
        serde_json::from_value(params).unwrap_or_default();

    let profiles = state.key_vault.list_wifi_profiles();
    let creds = home_node::reconnect_home_network::creds_from_vault_profiles(&profiles);
    let nmcli: Box<dyn home_node::reconnect_home_network::NmcliBackend> = if req.dry_run {
        Box::new(home_node::reconnect_home_network::DryRunNmcli::default())
    } else {
        Box::new(home_node::reconnect_home_network::LiveNmcli)
    };
    let mesh = if req.dry_run {
        home_node::reconnect_home_network::DefaultMeshBackend::default()
    } else {
        home_node::reconnect_home_network::DefaultMeshBackend::inspect_host()
    };
    let report =
        home_node::reconnect_home_network::run_reconnect(&creds, &req, nmcli.as_ref(), &mesh);
    Ok(Json(serde_json::json!({
        "status": report.status,
        "directive": home_node::reconnect_home_network::ACTION_NAME,
        "report": report,
    })))
}

async fn post_vault_sync_peer(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<home_node::network_vault::SyncPeerRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let candidate = extract_vault_token(&headers).unwrap_or_default();
    if !state.key_vault.verify_cluster_token(&candidate) {
        return Err((
            StatusCode::UNAUTHORIZED,
            "Invalid or missing X-Atlantis-Vault-Token".to_string(),
        ));
    }
    if !home_node::network_vault::is_lan_or_loopback_url(&req.peer_url) {
        return Err((
            StatusCode::BAD_REQUEST,
            "peer_url must target loopback or RFC1918 LAN subnet".to_string(),
        ));
    }
    let node_id = state.home_node.read().await.consensus.node_id.clone();
    let bundle = state.key_vault.export_cluster_bundle(&node_id);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let keys_pushed = home_node::vault_autosync::http_push_vault_bundle(
        &client,
        &req.peer_url,
        state.key_vault.cluster_token(),
        &bundle,
    )
    .await
    .map_err(|e| (StatusCode::BAD_GATEWAY, e))?;
    Ok(Json(serde_json::json!({
        "status": "ok",
        "peer_url": req.peer_url,
        "keys_pushed": keys_pushed
    })))
}

// SBIR / NIST 800-171 / CMMC Level 2 Compliance Audit Agent Handlers
async fn get_sbir_audit(
    State(state): State<Arc<AppState>>,
) -> Json<home_node::sbir_audit_agent::SbirComplianceAuditReport> {
    if let Some(cached) =
        home_node::sbir_audit_agent::load_cached_audit_report(state.key_vault.data_dir())
    {
        return Json(cached);
    }
    let node = state.home_node.read().await;
    let snapshot = home_node::sbir_audit_agent::build_audit_snapshot(&node, &state.key_vault);
    Json(home_node::sbir_audit_agent::build_deterministic_report(
        &snapshot,
    ))
}

async fn post_run_sbir_audit(
    State(state): State<Arc<AppState>>,
    req_opt: Option<Json<home_node::sbir_audit_agent::RunSbirAuditRequest>>,
) -> Json<home_node::sbir_audit_agent::SbirComplianceAuditReport> {
    let req = req_opt.map(|j| j.0).unwrap_or_default();
    let snapshot = {
        let node = state.home_node.read().await;
        home_node::sbir_audit_agent::build_audit_snapshot(&node, &state.key_vault)
    };
    let report = home_node::sbir_audit_agent::run_sbir_audit(
        snapshot,
        &state.key_vault,
        req.model,
        req.offline_only.unwrap_or(false),
    )
    .await;
    Json(report)
}

#[derive(Debug, Deserialize)]
struct MapsRefreshQuery {
    refresh: Option<String>,
    uri: Option<String>,
}

fn is_refresh_requested(flag: Option<&str>) -> bool {
    matches!(flag, Some("1") | Some("true") | Some("yes"))
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

fn gateway_error_response(err: home_node::maps_gateway::GatewayError) -> axum::response::Response {
    let (code, body) = err.status_and_json();
    (code, Json(body)).into_response()
}

fn cached_payload_response(
    payload: home_node::maps_gateway::CachedPayload,
    req_headers: &HeaderMap,
) -> axum::response::Response {
    if let Some(inm) = header_str(req_headers, "if-none-match") {
        if inm.trim() == payload.meta.etag || inm.trim().trim_matches('"') == payload.meta.sha256 {
            return (
                StatusCode::NOT_MODIFIED,
                [
                    (header::ETAG, payload.meta.etag),
                    (
                        header::HeaderName::from_static("x-kuroshio-cache"),
                        payload.cache_header.to_string(),
                    ),
                ],
            )
                .into_response();
        }
    }
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, payload.meta.content_type),
            (header::ETAG, payload.meta.etag),
            (
                header::HeaderName::from_static("x-kuroshio-cache"),
                payload.cache_header.to_string(),
            ),
            (
                header::HeaderName::from_static("x-kuroshio-revision"),
                payload.meta.revision.to_string(),
            ),
        ],
        payload.bytes,
    )
        .into_response()
}

async fn get_maps_3dtiles_root(
    State(state): State<Arc<AppState>>,
    Query(q): Query<MapsRefreshQuery>,
    headers: HeaderMap,
) -> axum::response::Response {
    let refresh = is_refresh_requested(q.refresh.as_deref());
    match state.maps_gateway.fetch_3dtiles_root(refresh).await {
        Ok(p) => cached_payload_response(p, &headers),
        Err(e) => gateway_error_response(e),
    }
}

async fn get_maps_3dtiles_tile(
    State(state): State<Arc<AppState>>,
    Query(q): Query<MapsRefreshQuery>,
    headers: HeaderMap,
) -> axum::response::Response {
    let Some(uri) = q.uri.as_deref() else {
        return gateway_error_response(home_node::maps_gateway::GatewayError::BadRequest(
            "Missing ?uri=... query parameter".into(),
        ));
    };
    let refresh = is_refresh_requested(q.refresh.as_deref());
    match state.maps_gateway.fetch_3dtiles_tile(uri, refresh).await {
        Ok(p) => cached_payload_response(p, &headers),
        Err(e) => gateway_error_response(e),
    }
}

async fn get_maps_dem_tile(
    State(state): State<Arc<AppState>>,
    Path(tile_file): Path<String>,
    Query(q): Query<MapsRefreshQuery>,
    headers: HeaderMap,
) -> axum::response::Response {
    let refresh = is_refresh_requested(q.refresh.as_deref());
    match state.maps_gateway.fetch_dem_tile(&tile_file, refresh).await {
        Ok(p) => cached_payload_response(p, &headers),
        Err(e) => gateway_error_response(e),
    }
}

async fn post_maps_elevation(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<home_node::maps_gateway::ElevationBatchRequest>,
) -> axum::response::Response {
    match state.maps_gateway.fetch_elevation_batch(&req).await {
        Ok(p) => cached_payload_response(p, &headers),
        Err(e) => gateway_error_response(e),
    }
}

async fn get_maps_2dtile(
    State(state): State<Arc<AppState>>,
    Path((map_type, z, x, y)): Path<(String, u8, u32, u32)>,
    Query(q): Query<MapsRefreshQuery>,
    headers: HeaderMap,
) -> axum::response::Response {
    let refresh = is_refresh_requested(q.refresh.as_deref());
    match state
        .maps_gateway
        .fetch_2dtile(&map_type, z, x, y, refresh)
        .await
    {
        Ok(p) => cached_payload_response(p, &headers),
        Err(e) => gateway_error_response(e),
    }
}

async fn post_maps_places_nearby(
    State(state): State<Arc<AppState>>,
    Query(q): Query<MapsRefreshQuery>,
    headers: HeaderMap,
    Json(payload): Json<serde_json::Value>,
) -> axum::response::Response {
    let mask = header_str(&headers, "x-goog-fieldmask");
    let refresh = is_refresh_requested(q.refresh.as_deref());
    match state
        .maps_gateway
        .fetch_places_nearby(&payload, mask, refresh)
        .await
    {
        Ok(p) => cached_payload_response(p, &headers),
        Err(e) => gateway_error_response(e),
    }
}

async fn post_maps_places_text(
    State(state): State<Arc<AppState>>,
    Query(q): Query<MapsRefreshQuery>,
    headers: HeaderMap,
    Json(payload): Json<serde_json::Value>,
) -> axum::response::Response {
    let mask = header_str(&headers, "x-goog-fieldmask");
    let refresh = is_refresh_requested(q.refresh.as_deref());
    match state
        .maps_gateway
        .fetch_places_text(&payload, mask, refresh)
        .await
    {
        Ok(p) => cached_payload_response(p, &headers),
        Err(e) => gateway_error_response(e),
    }
}

async fn post_maps_routes_compute(
    State(state): State<Arc<AppState>>,
    Query(q): Query<MapsRefreshQuery>,
    headers: HeaderMap,
    Json(payload): Json<serde_json::Value>,
) -> axum::response::Response {
    let mask = header_str(&headers, "x-goog-fieldmask");
    let refresh = is_refresh_requested(q.refresh.as_deref());
    match state
        .maps_gateway
        .fetch_routes_compute(&payload, mask, refresh)
        .await
    {
        Ok(p) => cached_payload_response(p, &headers),
        Err(e) => gateway_error_response(e),
    }
}

async fn get_maps_cache_stats(
    State(state): State<Arc<AppState>>,
) -> Json<home_node::maps_gateway::MapsCacheStats> {
    Json(state.maps_gateway.stats())
}

async fn get_render_artifact(
    State(state): State<Arc<AppState>>,
    Path(artifact_key): Path<String>,
    Query(q): Query<MapsRefreshQuery>,
    headers: HeaderMap,
) -> axum::response::Response {
    let refresh = is_refresh_requested(q.refresh.as_deref());
    match state
        .maps_gateway
        .get_render_artifact(&artifact_key, refresh)
        .await
    {
        Ok(p) => cached_payload_response(p, &headers),
        Err(e) => gateway_error_response(e),
    }
}

async fn head_render_artifact(
    State(state): State<Arc<AppState>>,
    Path(artifact_key): Path<String>,
) -> axum::response::Response {
    match state.maps_gateway.head_render_artifact(&artifact_key).await {
        Ok(meta) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, meta.content_type),
                (header::ETAG, meta.etag),
                (
                    header::HeaderName::from_static("x-kuroshio-revision"),
                    meta.revision.to_string(),
                ),
            ],
        )
            .into_response(),
        Err(e) => gateway_error_response(e),
    }
}

async fn put_render_artifact(
    State(state): State<Arc<AppState>>,
    Path(artifact_key): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> axum::response::Response {
    let ct = header_str(&headers, "content-type").unwrap_or("application/octet-stream");
    match state
        .maps_gateway
        .put_render_artifact(&artifact_key, &body, ct)
        .await
    {
        Ok(receipt) => (StatusCode::OK, Json(receipt)).into_response(),
        Err(e) => gateway_error_response(e),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LoraTelemetryStatusEntry {
    pub sender_did: String,
    pub packet_nonce: u64,
    pub timestamp_epoch_sec: u64,
    pub transport_rail: home_node::car_sentry::LoraTransportRail,
    pub gateway_id: Option<String>,
    pub rssi_dbm: Option<i32>,
    pub snr_db: Option<f32>,
    pub public_location: atlantis_protocol::PublicLocationDisclosure,
    pub ecef_coords: Option<(f64, f64, f64)>,
    pub vehicle_id: String,
    pub battery_voltage: f32,
    pub ignition_on: bool,
    pub speed_kmh: f32,
    pub trigger: Option<home_node::car_sentry::VehicleAlarmTrigger>,
    pub vaulted_private_location: Option<atlantis_protocol::PrivateLocationTelemetry>,
}

fn derive_lora_mesh_aead_key(key_vault: &home_node::network_vault::NetworkKeyVault) -> [u8; 32] {
    use sha2::Digest;

    let seed = key_vault
        .get_key("LORA_MESH_AEAD_KEY")
        .or_else(|| {
            std::env::var("ATLANTIS_LORA_MESH_KEY")
                .ok()
                .filter(|v| !v.trim().is_empty())
        })
        .or_else(|| {
            std::env::var("ATLANTIS_VAULT_MASTER_KEY")
                .ok()
                .filter(|v| !v.trim().is_empty())
        })
        .unwrap_or_else(|| "kuroshio-local-enclave".to_string());

    let mut hasher = sha2::Sha256::new();
    hasher.update(b"ATLANTIS_LORA_MESH_AEAD_KEY_V1:");
    hasher.update(seed.trim().as_bytes());
    hasher.finalize().into()
}

async fn post_lora_sovereign_uplink(
    State(state): State<Arc<AppState>>,
    Json(envelope): Json<home_node::car_sentry::EncryptedLoraMeshEnvelope>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let mut gate = state.lora_gate.write().await;
    let rec = gate
        .ingest_envelope(envelope, None, None, None)
        .map_err(|e| (StatusCode::UNAUTHORIZED, e.to_string()))?;

    Ok(Json(serde_json::json!({
        "status": "verified",
        "rail": "sovereign_zero_trust_relay",
        "sender_did": rec.sender_did,
        "packet_nonce": rec.packet_nonce,
        "transport_rail": rec.transport_rail,
        "public_location": rec.public_location,
        "trigger": rec.trigger,
    })))
}

async fn post_lora_meshtastic_ingest(
    State(state): State<Arc<AppState>>,
    Json(svc): Json<home_node::car_sentry::MeshtasticMqttServiceEnvelope>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let mut gate = state.lora_gate.write().await;
    let rec = gate
        .ingest_envelope(
            svc.envelope,
            Some(svc.gateway_id.clone()),
            svc.rssi_dbm,
            svc.snr_db,
        )
        .map_err(|e| (StatusCode::UNAUTHORIZED, e.to_string()))?;

    Ok(Json(serde_json::json!({
        "status": "verified",
        "rail": "public_meshtastic_mqtt",
        "channel_id": svc.channel_id,
        "gateway_id": svc.gateway_id,
        "rssi_dbm": rec.rssi_dbm,
        "snr_db": rec.snr_db,
        "sender_did": rec.sender_did,
        "packet_nonce": rec.packet_nonce,
        "public_location": rec.public_location,
        "trigger": rec.trigger,
    })))
}

async fn get_lora_mesh_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Json<serde_json::Value> {
    let cluster_token = headers
        .get("x-atlantis-cluster-token")
        .and_then(|h| h.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| extract_vault_token(&headers));

    let is_authenticated = cluster_token
        .as_deref()
        .map(|tok| state.key_vault.verify_cluster_token(tok))
        .unwrap_or(false);

    let gate = state.lora_gate.read().await;
    let entries: Vec<LoraTelemetryStatusEntry> = gate
        .records
        .iter()
        .map(|rec| LoraTelemetryStatusEntry {
            sender_did: rec.sender_did.clone(),
            packet_nonce: rec.packet_nonce,
            timestamp_epoch_sec: rec.timestamp_epoch_sec,
            transport_rail: rec.transport_rail,
            gateway_id: rec.gateway_id.clone(),
            rssi_dbm: rec.rssi_dbm,
            snr_db: rec.snr_db,
            public_location: rec.public_location.clone(),
            ecef_coords: if is_authenticated {
                Some(rec.ecef_coords)
            } else {
                None
            },
            vehicle_id: rec.vehicle_id.clone(),
            battery_voltage: rec.battery_voltage,
            ignition_on: rec.ignition_on,
            speed_kmh: rec.speed_kmh,
            trigger: rec.trigger,
            vaulted_private_location: if is_authenticated {
                Some(rec.vaulted_private_location.clone())
            } else {
                None
            },
        })
        .collect();

    Json(serde_json::json!({
        "cipher": "ChaCha20-Poly1305 + Ed25519",
        "anti_replay": "per-DID monotonic packet_nonce",
        "location_privacy": "LocationDisclosurePolicy Vaulted",
        "authenticated": is_authenticated,
        "verified_packets_count": gate.records.len(),
        "rejected_packets_count": gate.rejected_count,
        "tracked_dids_count": gate.highest_nonce_by_did.len(),
        "records": entries,
    }))
}

fn resolve_atlantis_data_dir() -> String {
    std::env::var("ATLANTIS_DATA_DIR").unwrap_or_else(|_| {
        if std::path::Path::new("/app/data").exists() {
            "/app/data".to_string()
        } else {
            "./data".to_string()
        }
    })
}

fn run_founding_guild_cli(args: &[String]) -> Result<i32, String> {
    if args.first().map(String::as_str) != Some("issue") {
        return Err(
            "Usage: home_node founding-guild issue --campaign <uuid> --club <uuid> --recipient-did <did> --evidence <uuid>"
                .to_string(),
        );
    }
    let mut campaign_str: Option<String> = None;
    let mut club_str: Option<String> = None;
    let mut recipient_did: Option<String> = None;
    let mut evidence_str: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        let key = args[i].as_str();
        let val = args
            .get(i + 1)
            .ok_or_else(|| format!("Missing value for {key}"))?
            .clone();
        match key {
            "--campaign" => campaign_str = Some(val),
            "--club" => club_str = Some(val),
            "--recipient-did" => recipient_did = Some(val),
            "--evidence" => evidence_str = Some(val),
            other => return Err(format!("Unknown flag: {other}")),
        }
        i += 2;
    }

    let campaign_id = Uuid::parse_str(
        campaign_str
            .as_deref()
            .ok_or_else(|| "Missing --campaign <uuid>".to_string())?,
    )
    .map_err(|e| format!("Invalid --campaign UUID: {e}"))?;
    let club_id = Uuid::parse_str(
        club_str
            .as_deref()
            .ok_or_else(|| "Missing --club <uuid>".to_string())?,
    )
    .map_err(|e| format!("Invalid --club UUID: {e}"))?;
    let recipient_did = recipient_did.ok_or_else(|| "Missing --recipient-did <did>".to_string())?;
    let evidence_id = Uuid::parse_str(
        evidence_str
            .as_deref()
            .ok_or_else(|| "Missing --evidence <uuid>".to_string())?,
    )
    .map_err(|e| format!("Invalid --evidence UUID: {e}"))?;

    let node_id =
        std::env::var("ATLANTIS_NODE_ID").unwrap_or_else(|_| "zero-rpi-node-01".to_string());
    let data_dir = resolve_atlantis_data_dir();
    let vault = home_node::network_vault::NetworkKeyVault::new(&data_dir, &node_id);
    let issuer = home_node::founding_guild::load_or_init_campaign_identity(&vault, campaign_id)?;
    let db_path = std::path::PathBuf::from(&data_dir).join("founding-guild.sqlite");
    let mut store =
        home_node::founding_guild::FoundingGuildStore::open(db_path).map_err(|e| e.to_string())?;
    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let pass = store
        .issue_pass(
            &issuer,
            campaign_id,
            club_id,
            &recipient_did,
            evidence_id,
            now_s,
        )
        .map_err(|e| e.to_string())?;
    let out = serde_json::to_string_pretty(&pass).map_err(|e| e.to_string())?;
    println!("{out}");
    Ok(0)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli_args: Vec<String> = std::env::args().collect();
    if cli_args.get(1).map(String::as_str) == Some("founding-guild") {
        match run_founding_guild_cli(&cli_args[2..]) {
            Ok(code) => std::process::exit(code),
            Err(err) => {
                eprintln!("{err}");
                std::process::exit(2);
            }
        }
    }

    let subscriber = FmtSubscriber::builder()
        .with_max_level(Level::INFO)
        .finish();
    tracing::subscriber::set_global_default(subscriber).expect("setting default subscriber failed");

    let node_id =
        std::env::var("ATLANTIS_NODE_ID").unwrap_or_else(|_| "zero-rpi-node-01".to_string());
    let dividend_rate: f64 = std::env::var("ATLANTIS_DIVIDEND_RATE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0.02);

    let peers_env = std::env::var("ATLANTIS_PEERS").unwrap_or_default();

    info!("Starting Atlantis Club Home Node daemon (Unified V2)...");
    info!("Node ID: {}", node_id);
    info!("Treasury Dividend Rate: {:.2}%", dividend_rate * 100.0);

    let mut home_node = ClubHomeNode::new(&node_id, dividend_rate);
    for peer in peers_env
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        home_node.consensus.add_peer(peer);
        info!("Registered consensus peer: {}", peer);
    }

    // Resolve persistent state data directory (configurable via ATLANTIS_DATA_DIR, defaulting to local ./data or /app/data)
    let data_dir = std::env::var("ATLANTIS_DATA_DIR").unwrap_or_else(|_| {
        if std::path::Path::new("/app/data").exists() {
            "/app/data".to_string()
        } else {
            "./data".to_string()
        }
    });
    let _ = std::fs::create_dir_all(&data_dir);

    // Try restoring persistent SQLite ledger if database exists
    let sqlite_db_path = format!("{}/atlantis_ledger.db", data_dir);
    if std::path::Path::new(&sqlite_db_path).exists() {
        match tide_ledger::TideLedgerEngine::load_from_sqlite(&sqlite_db_path) {
            Ok(restored_ledger) => {
                info!(
                    "Restored {} account balances from SQLite ledger",
                    restored_ledger.balances.len()
                );
                home_node.ledger = restored_ledger;
            }
            Err(e) => {
                error!(
                    "Failed to restore SQLite ledger: {}. Initializing fresh ledger.",
                    e
                );
            }
        }
    }

    // Try loading persistent DTN queue from disk if spool exists
    let spool_file_path = format!("{}/dtn_spool.json", data_dir);
    let spool_file = std::path::Path::new(&spool_file_path);
    if let Ok(restored) = home_node.dtn_store.load_from_disk(spool_file) {
        if restored > 0 {
            info!("Restored {} DTN bundles from disk spool", restored);
        }
    }

    info!(
        "Treasury account seeded: {}",
        home_node.club_treasury_account
    );
    info!(
        "OpenRaft consensus initialized. Current role: {:?}",
        home_node.consensus.role
    );
    info!("Local AI Gate status: ready");
    info!(
        "DTN store active: WAN status = {}",
        home_node.dtn_store.is_wan_online
    );

    // Check if running in headless mode or if TUI should launch
    let is_headless = std::env::var("ATLANTIS_HEADLESS")
        .map(|v| v == "1" || v == "true")
        .unwrap_or(false)
        || std::env::args().any(|arg| arg == "--headless" || arg == "--daemon");

    // Broadcast channel for WebSocket telemetry stream
    let (telemetry_tx, _) = broadcast::channel(128);

    // Initialize shared state for TUI
    let shared_tui_state = tui::create_shared_tui_state();

    let initial_sys = sysinfo::System::new_all();
    let initial_components = sysinfo::Components::new_with_refreshed_list();

    let key_vault = Arc::new(home_node::network_vault::NetworkKeyVault::new(
        &data_dir,
        &home_node.consensus.node_id,
    ));
    let maps_gateway = Arc::new(home_node::maps_gateway::MapsRenderGateway::new(
        &data_dir,
        Arc::clone(&key_vault),
    ));
    let lora_aead_key = derive_lora_mesh_aead_key(&key_vault);
    let lora_gate = RwLock::new(home_node::car_sentry::LoraMeshSecurityGate::new(
        lora_aead_key,
    ));

    let founding_guild_campaign_id = home_node::founding_guild::default_campaign_id();
    let campaign_issuer = home_node::founding_guild::load_or_init_campaign_identity(
        &key_vault,
        founding_guild_campaign_id,
    )
    .expect("initialize Founding Guild campaign signing identity in vault");
    let mut founding_guild_approved_issuers = vec![campaign_issuer.did().to_string()];
    if let Ok(extra) = std::env::var("ATLANTIS_FOUNDING_GUILD_ISSUERS") {
        for did in extra.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if !founding_guild_approved_issuers
                .iter()
                .any(|existing| existing == did)
            {
                founding_guild_approved_issuers.push(did.to_string());
            }
        }
    }

    let state = Arc::new(AppState {
        sessions: std::sync::Mutex::new({
            let path = std::env::var_os("ATLANTIS_SESSION_DB")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| format!("{}/auth-sessions.sqlite", data_dir).into());
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent).expect("create private session data directory");
            }
            home_node::sessions::SessionStore::open(path).expect("open durable session store")
        }),
        founding_guild: std::sync::Mutex::new({
            let path = std::path::PathBuf::from(format!("{}/founding-guild.sqlite", data_dir));
            home_node::founding_guild::FoundingGuildStore::open(path)
                .expect("open durable Founding Guild store")
        }),
        founding_guild_campaign_id,
        founding_guild_approved_issuers,
        home_node: RwLock::new(home_node),
        service_gate: RwLock::new(home_node::ServiceApprovalGate::new()),
        key_vault,
        maps_gateway,
        lora_gate,
        telemetry_tx: telemetry_tx.clone(),
        sysinfo_state: std::sync::Mutex::new(initial_sys),
        components_state: std::sync::Mutex::new(initial_components),
    });

    // Background hardware telemetry loop (1Hz)
    let state_for_telemetry = Arc::clone(&state);
    let telemetry_tx_for_loop = telemetry_tx.clone();
    let shared_tui_state_for_telemetry = Arc::clone(&shared_tui_state);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(1000));
        loop {
            interval.tick().await;
            let node = state_for_telemetry.home_node.read().await;
            let payload = {
                let mut sys = state_for_telemetry.sysinfo_state.lock().unwrap();
                let mut comps = state_for_telemetry.components_state.lock().unwrap();
                read_system_telemetry(
                    &node.club_node_id,
                    node.consensus.current_term,
                    node.consensus.committed_log_index,
                    &mut sys,
                    &mut comps,
                )
            };
            let msg = RailWebSocketMessage {
                r#type: "Telemetry".to_string(),
                payload: payload.clone(),
            };
            let _ = telemetry_tx_for_loop.send(msg);

            // Update shared TUI state with American metrics
            if let Ok(mut tui_lock) = shared_tui_state_for_telemetry.lock() {
                tui_lock.telemetry = payload;
                tui_lock.peer_count = node.consensus.peers.len();
                tui_lock.dtn_queue_len = node.dtn_store.buffered_count();
                tui_lock.dividend_rate = node.dividend_rate;
                tui_lock.active_store_nodes = node.subscription_ledger.subscriptions.len();
                tui_lock.annual_stake_locked_usd = node
                    .ledger
                    .escrows
                    .values()
                    .filter(|v| v.status == tide_ledger::EscrowStatus::AuthorizedLocked)
                    .map(|v| v.locked_amount)
                    .sum();
                tui_lock.monthly_pool_drip_usd = node.subscription_ledger.subscriptions.len()
                    as f64
                    * node.subscription_ledger.engine.monthly_subscription_fee_usd;
            }
        }
    });

    // Background heartbeat / Raft audit loop (30s)
    let state_for_heartbeat = Arc::clone(&state);
    let shared_tui_state_for_heartbeat = Arc::clone(&shared_tui_state);
    let sqlite_db_path_for_heartbeat = sqlite_db_path.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        loop {
            interval.tick().await;
            let node = state_for_heartbeat.home_node.read().await;
            let heartbeat_msg = format!(
                "Heartbeat: Node {} healthy | Raft Term: {} | Committed Index: {} | Peers: {} | DTN Queue: {}",
                node.club_node_id,
                node.consensus.current_term,
                node.consensus.committed_log_index,
                node.consensus.peers.len(),
                node.dtn_store.buffered_count()
            );
            info!("{}", heartbeat_msg);

            // Audit verification and update TUI logs
            let audit_balanced = node.ledger.verify_audit_invariants().is_ok();
            if let Ok(mut tui_lock) = shared_tui_state_for_heartbeat.lock() {
                tui_lock.audit_balanced = audit_balanced;
                tui_lock.log_messages.push(heartbeat_msg);
                if tui_lock.log_messages.len() > 100 {
                    tui_lock.log_messages.remove(0);
                }
            }

            // Periodic auto-sync to SQLite disk
            if let Err(e) = node.ledger.persist_to_sqlite(&sqlite_db_path_for_heartbeat) {
                error!(
                    "Failed to persist ledger to SQLite ({}): {}",
                    sqlite_db_path_for_heartbeat, e
                );
            }
        }
    });

    // OFF-166: background encrypted vault delta push to LAN/mesh peers.
    let listen_port: u16 = std::env::var("ATLANTIS_HTTP_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8081);
    let local_base_url = format!("http://127.0.0.1:{listen_port}");
    home_node::vault_autosync::spawn_vault_autosync_loop(
        Arc::clone(&state.key_vault),
        node_id.clone(),
        local_base_url,
    );

    // Create a broadcast channel for graceful shutdown
    let (shutdown_tx, _) = tokio::sync::broadcast::channel::<()>(1);

    // Setup REST API Router on Port 8081
    let api_router = Router::new()
        .route("/health", get(|| async { axum::Json(serde_json::json!({ "status": "ok", "service": "home_node", "node_id": "atlantis-primary" })) }))
        .route("/api/health", get(|| async { axum::Json(serde_json::json!({ "status": "ok", "service": "home_node", "node_id": "atlantis-primary" })) }))
        .route("/api/audit", get(get_audit_report))
        .route("/api/audit/report", get(get_audit_report))
        .route("/api/marketplace/tasks", get(get_marketplace_tasks).post(post_create_task))
        .route("/api/founding-guild/redeem", post(post_redeem_founding_guild))
        .route("/api/club/officers", get(get_club_officers))
        .route(
            "/api/club/graduate",
            axum::routing::post(post_graduate_initiate),
        )
        .route(
            "/api/club/officers/assign",
            axum::routing::post(post_assign_role),
        )
        .route("/api/club/profile", get(get_club_profile))
        .route(
            "/api/club/profile/bootstrap",
            axum::routing::post(post_bootstrap_club_profile),
        )
        .route(
            "/api/club/officers/social",
            axum::routing::post(post_add_social_officer),
        )
        .route("/api/club/members", get(get_club_members))
        .route(
            "/api/club/members/grant",
            axum::routing::post(post_grant_membership),
        )
        .route(
            "/api/club/invites",
            axum::routing::post(post_issue_member_invite),
        )
        .route(
            "/api/club/invites/redeem",
            axum::routing::post(post_redeem_member_invite),
        )
        .route(
            "/api/club/membership-pass",
            axum::routing::post(post_issue_membership_pass),
        )
        // Charter plugin routes for daemons in Nautilus office
        .route("/api/charter/strategies", get(get_charter_strategies))
        .route("/api/charter/strategy/toggle", axum::routing::post(post_toggle_charter_strategy))
        .route("/api/charter/office/totem", axum::routing::post(post_charter_office_totem))
        // Lemuria Studio Virtual Workshop Room inside HeavenlyBound Fortress Node
        .route("/api/v1/fortress/studio/state", get(get_fortress_studio_state))
        .route("/api/v1/fortress/studio/projection", axum::routing::post(post_fortress_studio_projection))
        // Store Node $12 Annual Stake and $1 Monthly Network Pool Drip
        .route("/api/store/provision-stake", axum::routing::post(post_provision_store_stake))
        .route("/api/store/monthly-drip", axum::routing::post(post_monthly_stake_drip))
        // Daemon service fingerprinting & launch authorization
        .route("/api/service/schema", get(get_service_schema))
        .route("/api/service/approve", axum::routing::post(post_approve_daemon))
        .route("/api/service/verify", axum::routing::post(post_verify_daemon_launch))
        // 3-way baseline app store merge
        .route("/api/store/app/merge", axum::routing::post(post_3way_app_merge))
        // Consumer OIDC (Google & Apple ID) sign-in, durable session management, and Solana wallet linking
        .route("/api/auth/me", get(get_auth_me))
        .route("/api/auth/logout", axum::routing::post(post_auth_logout))
        .route("/api/auth/oidc", axum::routing::post(post_auth_oidc_login))
        .route("/api/auth/align", axum::routing::post(post_auth_align_accounts))
        .route("/api/auth/wallet-challenge", axum::routing::post(post_auth_issue_challenge))
        .route("/api/auth/link-wallet", axum::routing::post(post_auth_link_wallet))
        .route("/api/auth/jwks-sync", axum::routing::post(post_auth_sync_jwks))
        // Cluster Network Key Vault (ChaCha20-Poly1305 encrypted + token-gated export/sync)
        .route("/api/vault/keys", get(get_vault_keys).post(post_set_vault_key))
        .route("/api/vault/keys/:key_name", delete(delete_vault_key))
        .route("/api/vault/wifi-profiles", get(get_vault_wifi_profiles))
        .route("/api/vault/export", get(get_vault_export))
        .route("/api/vault/import", post(post_vault_import))
        .route("/api/vault/sync-peer", post(post_vault_sync_peer))
        // OFF-168: reconnect home Wi-Fi + mesh (loopback + vault token; default dry-run)
        .route(
            "/api/network/reconnect-home",
            post(post_reconnect_home_network),
        )
        .route(
            "/api/actuator/reconnect-home-network",
            post(post_local_actuator_reconnect),
        )
        // Automated Gemini SBIR / NIST SP 800-171 / CMMC L2 Compliance Audit Agent
        .route("/api/audit/sbir", get(get_sbir_audit))
        .route("/api/audit/sbir/run", post(post_run_sbir_audit))
        // Dual-Mode High-Security LoRa / Meshtastic MQTT Ingress & Status
        .route("/api/lora/uplink", post(post_lora_sovereign_uplink))
        .route("/api/lora/meshtastic", post(post_lora_meshtastic_ingest))
        .route("/api/lora/status", get(get_lora_mesh_status))
        // Vault-backed Google Maps 4-API Gateway & 3-Tier Lazy Cloudflare R2 Render Cache
        .route("/api/maps/3dtiles/root.json", get(get_maps_3dtiles_root))
        .route("/api/maps/3dtiles/tile", get(get_maps_3dtiles_tile))
        .route("/api/maps/dem/:tile_file", get(get_maps_dem_tile))
        .route("/api/maps/elevation", post(post_maps_elevation))
        .route("/api/maps/2dtiles/:map_type/:z/:x/:y", get(get_maps_2dtile))
        .route("/api/maps/places/nearby", post(post_maps_places_nearby))
        .route("/api/maps/places/text", post(post_maps_places_text))
        .route("/api/maps/routes/compute", post(post_maps_routes_compute))
        .route("/api/maps/cache/stats", get(get_maps_cache_stats))
        .route(
            "/api/renders/*artifact_key",
            get(get_render_artifact)
                .head(head_render_artifact)
                .put(put_render_artifact)
                .layer(DefaultBodyLimit::max(
                    home_node::maps_gateway::MAX_RENDER_ARTIFACT_BYTES,
                )),
        )
        .layer(CorsLayer::permissive())
        .with_state(Arc::clone(&state));

    let api_listener = tokio::net::TcpListener::bind("0.0.0.0:8081").await?;
    info!("Atlantis Double-Entry Ledger & Marketplace API listening on 0.0.0.0:8081");

    let mut shutdown_rx_api = shutdown_tx.subscribe();
    let api_handle = tokio::spawn(async move {
        let server = axum::serve(
            api_listener,
            api_router.into_make_service_with_connect_info::<SocketAddr>(),
        );
        if let Err(e) = server
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx_api.recv().await;
            })
            .await
        {
            error!("API Server Error on port 8081: {}", e);
        }
    });

    // Setup Consensus / Execution Rail WebSocket Router on Port 9001
    let rail_router = Router::new()
        .route("/", get(ws_execution_rail_handler))
        .route("/ws", get(ws_execution_rail_handler))
        .layer(CorsLayer::permissive())
        .with_state(Arc::clone(&state));

    let rail_listener = tokio::net::TcpListener::bind("0.0.0.0:9001").await?;
    info!("Atlantis OpenRaft Consensus & Execution Rail WS listening on 0.0.0.0:9001");

    let mut shutdown_rx_rail = shutdown_tx.subscribe();
    let rail_handle = tokio::spawn(async move {
        let server = axum::serve(rail_listener, rail_router);
        if let Err(e) = server
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx_rail.recv().await;
            })
            .await
        {
            error!("Execution Rail WS Server Error on port 9001: {}", e);
        }
    });

    // Launch interactive TUI if not in headless/daemon mode
    let shutdown_tx_for_tui = shutdown_tx.clone();
    let shared_tui_state_for_run = Arc::clone(&shared_tui_state);
    if !is_headless {
        std::thread::spawn(move || {
            // Small warm up pause for server sockets to bind
            std::thread::sleep(Duration::from_millis(150));
            if let Err(e) = tui::run_tui(shared_tui_state_for_run) {
                error!("TUI session terminated with error: {}", e);
            }
            let _ = shutdown_tx_for_tui.send(());
        });
    }

    // Wait for termination signal or TUI quit
    let mut shutdown_rx_main = shutdown_tx.subscribe();
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            info!("Received SIGINT/SIGTERM, sending shutdown signal to servers...");
            let _ = shutdown_tx.send(());
        }
        _ = shutdown_rx_main.recv() => {
            info!("Shutdown event received, terminating node services...");
        }
    }

    // Spool DTN queue to disk on shutdown
    {
        let node = state.home_node.read().await;
        if let Err(e) = node.dtn_store.persist_to_disk(spool_file) {
            tracing::warn!("Could not write DTN spool file on shutdown: {}", e);
        } else {
            info!("Spool state preserved to disk successfully.");
        }
    }

    let _ = tokio::join!(api_handle, rail_handle);
    info!("Atlantis Home Node shut down cleanly.");

    Ok(())
}
