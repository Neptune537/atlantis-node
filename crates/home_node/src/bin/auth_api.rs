//! Isolated public auth API: no ledger, marketplace or daemon-control routes.
use axum::{extract::{State, Query, Path, DefaultBodyLimit}, http::{StatusCode, HeaderMap, HeaderValue, Method}, Json, Router, routing::{get, post, delete}};
use serde::{Serialize, Deserialize};
use std::sync::{Arc, Mutex};
use subtle::ConstantTimeEq;
use tokio::sync::RwLock;
use tower_http::cors::CorsLayer;
struct AppState {
    verifier: RwLock<home_node::GoogleJwksVerifier>,
    sessions: Mutex<home_node::sessions::SessionStore>,
    browser_owner_did: Option<String>,
    browser_signaling_url: Option<String>,
    watchtower_presence_token: Option<String>,
    venture_owner_did: Option<String>,
}
// Enough for provider JWTs and a 500-character UTF-8 chat message. Bound
// extraction before allocation/JSON parsing, including chunked request bodies.
const AUTH_JSON_LIMIT: usize = 16 * 1024;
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
pub struct IssueNodeClaimChallengeRequest {
    pub principal_did: String,
    pub node_id: String,
    pub node_pubkey_hex: String,
    pub ttl_s: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitNodeClaimRequest {
    pub challenge: home_node::NodeClaimChallenge,
    pub signature_hex: String,
    pub label: Option<String>,
    pub office_id: Option<String>,
    pub role: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ApproveNodeContactRequest { pub pairing_code: String }
#[derive(Debug, Deserialize)]
pub struct ApproveNodeUpdateRequest {
    pub manifest: atlantis_protocol::NodeReleaseManifest,
    pub binary_url: String,
}

async fn post_node_contact(
    State(state): State<Arc<AppState>>,
    Json(proof): Json<home_node::sessions::NodeContactProof>,
) -> Result<Json<home_node::sessions::PendingNodeContact>, (StatusCode, String)> {
    let now = current_time()?;
    state.sessions.lock().map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable".into()))?
        .request_node_contact(&proof, now).map(Json)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))
}

async fn post_node_contact_approve(
    State(state): State<Arc<AppState>>, headers: HeaderMap,
    Json(req): Json<ApproveNodeContactRequest>,
) -> Result<Json<home_node::sessions::AccountNodeRecord>, (StatusCode, String)> {
    let principal = authenticate_session(&state, &headers)?;
    let now = current_time()?;
    state.sessions.lock().map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable".into()))?
        .approve_node_contact(&principal, &req.pairing_code, now).map(Json)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))
}

async fn get_node_contact_status(State(state): State<Arc<AppState>>, Path(id): Path<String>)
    -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let now = current_time()?;
    let approved = state.sessions.lock()
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable".into()))?
        .node_contact_approved(&id, now)
        .map_err(|_| (StatusCode::NOT_FOUND, "Unknown or expired contact".into()))?;
    Ok(Json(serde_json::json!({"approved": approved})))
}

async fn post_node_update_approve(State(state): State<Arc<AppState>>, headers: HeaderMap,
    Path(node_id): Path<String>, Json(req): Json<ApproveNodeUpdateRequest>)
    -> Result<Json<home_node::sessions::ApprovedNodeUpdate>, (StatusCode, String)> {
    let principal = authenticate_session(&state, &headers)?;
    let now = current_time()?;
    let issuer = std::env::var("ATLANTIS_RELEASE_ISSUER_DID")
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Release issuer is not configured".into()))?;
    state.sessions.lock().map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable".into()))?
        .approve_node_update(&principal, &node_id, &req.manifest, &req.binary_url, &issuer, now)
        .map(Json).map_err(|e| (StatusCode::BAD_REQUEST, e))
}

async fn post_node_update_poll(State(state): State<Arc<AppState>>,
    Json(proof): Json<home_node::sessions::NodeContactProof>)
    -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let now = current_time()?;
    let update = state.sessions.lock().map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable".into()))?
        .poll_node_update(&proof, now).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    Ok(Json(serde_json::json!({"update": update})))
}

async fn post_node_ownership_status(State(state): State<Arc<AppState>>,
    Json(proof): Json<home_node::sessions::NodeContactProof>)
    -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let now = current_time()?;
    let owner = state.sessions.lock().map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable".into()))?
        .node_ownership_status(&proof, now).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    Ok(Json(serde_json::json!({"claimed": owner.is_some(), "owner_did": owner})))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncJwksRequest {
    pub jwks_json: String,
}

#[derive(Debug, Deserialize)]
struct OpenOfficePrivateRequest { agent: String, message: String }
#[derive(Debug, Deserialize)]
struct OfficePrivateMessageRequest { text: String }

fn office_owner(state: &AppState, headers: &HeaderMap) -> Result<String, (StatusCode, String)> {
    let principal = authenticate_session(state, headers)?;
    if state.venture_owner_did.as_deref() != Some(&principal) {
        return Err((StatusCode::FORBIDDEN, "Private Office sessions require the configured owner".into()));
    }
    Ok(principal)
}

async fn list_office_private(State(state): State<Arc<AppState>>, headers: HeaderMap)
    -> Result<Json<Vec<home_node::sessions::OfficePrivateSession>>, (StatusCode, String)> {
    let owner = office_owner(&state, &headers)?;
    state.sessions.lock().map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable".into()))?
        .list_office_private_sessions(&owner).map(Json).map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))
}

/// Shared account snapshot for native Android and web Office clients.
async fn get_ecosystem(State(state): State<Arc<AppState>>, headers: HeaderMap)
    -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let principal = authenticate_session(&state, &headers)?;
    let store = state.sessions.lock()
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable".into()))?;
    let nodes = store.list_account_nodes(&principal)
        .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?;
    let private_sessions = if state.venture_owner_did.as_deref() == Some(&principal) {
        store.list_office_private_sessions(&principal)
            .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?
    } else { Vec::new() };
    Ok(Json(serde_json::json!({
        "principal_did": principal,
        "nodes": nodes,
        "private_sessions": private_sessions,
        "office_representatives": ["levi", "sebastian", "scuttle", "ursula", "triton"],
        "private_session_available": state.venture_owner_did.as_deref() == Some(&principal),
        "node_claim_required_for_tools": true
    })))
}

async fn open_office_private(State(state): State<Arc<AppState>>, headers: HeaderMap,
    Json(req): Json<OpenOfficePrivateRequest>)
    -> Result<Json<home_node::sessions::OfficePrivateSession>, (StatusCode, String)> {
    let owner = office_owner(&state, &headers)?;
    let now = current_time()?;
    state.sessions.lock().map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable".into()))?
        .open_office_private_session(&owner, &req.agent, &req.message, now)
        .map(Json).map_err(|e| (StatusCode::BAD_REQUEST, e))
}

async fn list_office_private_messages(State(state): State<Arc<AppState>>, headers: HeaderMap,
    Path(id): Path<String>)
    -> Result<Json<Vec<home_node::sessions::OfficePrivateMessage>>, (StatusCode, String)> {
    let owner = office_owner(&state, &headers)?;
    state.sessions.lock().map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable".into()))?
        .list_office_private_messages(&owner, &id).map(Json)
        .map_err(|_| (StatusCode::NOT_FOUND, "Session unavailable".into()))
}

async fn post_office_private_message(State(state): State<Arc<AppState>>, headers: HeaderMap,
    Path(id): Path<String>, Json(req): Json<OfficePrivateMessageRequest>)
    -> Result<Json<home_node::sessions::OfficePrivateMessage>, (StatusCode, String)> {
    let owner = office_owner(&state, &headers)?;
    let now = current_time()?;
    state.sessions.lock().map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable".into()))?
        .post_office_private_message(&owner, &id, &req.text, now).map(Json)
        .map_err(|_| (StatusCode::BAD_REQUEST, "Invalid or unavailable session".into()))
}

fn bearer(headers: &HeaderMap) -> Result<&str, (StatusCode, String)> {
    headers.get(axum::http::header::AUTHORIZATION).and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or((StatusCode::UNAUTHORIZED, "Bearer session required".into()))
}
fn authenticate_session(state: &AppState, headers: &HeaderMap) -> Result<String, (StatusCode, String)> {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Clock unavailable".into()))?.as_secs();
    state.sessions.lock().map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable".into()))?
        .authenticate(bearer(headers)?, now)
        .map_err(|_| (StatusCode::UNAUTHORIZED, "Invalid or expired session".into()))
}
fn current_time() -> Result<u64, (StatusCode, String)> {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Clock unavailable".into()))
}
#[derive(Deserialize)]
struct SceneQuery { scene: String, #[serde(default)] after: i64 }
#[derive(Deserialize)]
struct PresenceRequest { scene: String }
#[derive(Deserialize)]
struct ClubMessageRequest { scene: String, text: String }
async fn get_club_presence(State(state): State<Arc<AppState>>, headers: HeaderMap, Query(query): Query<SceneQuery>)
    -> Result<Json<Vec<home_node::sessions::ClubPresence>>, (StatusCode, String)> {
    authenticate_session(&state, &headers)?;
    state.sessions.lock().map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Club store unavailable".into()))?
        .club_presence(&query.scene, current_time()?).map(Json).map_err(|error| (StatusCode::BAD_REQUEST, error))
}

async fn get_watchtower_presence(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let token = bearer(&headers)?;
    if !state.watchtower_presence_token.as_deref()
        .is_some_and(|expected| bool::from(expected.as_bytes().ct_eq(token.as_bytes())))
    {
        return Err((StatusCode::UNAUTHORIZED, "Watchtower credential required".into()));
    }
    let count = state.sessions.lock().map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Club store unavailable".into()))?
        .club_presence("Atlantis:surface", current_time()?).map_err(|error| (StatusCode::SERVICE_UNAVAILABLE, error))?
        .len();
    Ok(Json(serde_json::json!({ "active_game_sessions": count, "sample_limit": 100 })))
}
async fn post_club_presence(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(request): Json<PresenceRequest>)
    -> Result<StatusCode, (StatusCode, String)> {
    let principal = authenticate_session(&state, &headers)?;
    state.sessions.lock().map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Club store unavailable".into()))?
        .set_club_presence(&principal, &request.scene, current_time()?)
        .map_err(|error| (StatusCode::BAD_REQUEST, error))?;
    Ok(StatusCode::NO_CONTENT)
}
async fn post_club_leave(State(state): State<Arc<AppState>>, headers: HeaderMap)
    -> Result<StatusCode, (StatusCode, String)> {
    let principal = authenticate_session(&state, &headers)?;
    state.sessions.lock().map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Club store unavailable".into()))?
        .clear_club_presence(&principal).map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Club store unavailable".into()))?;
    Ok(StatusCode::NO_CONTENT)
}
async fn get_club_messages(State(state): State<Arc<AppState>>, headers: HeaderMap, Query(query): Query<SceneQuery>)
    -> Result<Json<Vec<home_node::sessions::ClubMessage>>, (StatusCode, String)> {
    authenticate_session(&state, &headers)?;
    state.sessions.lock().map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Club store unavailable".into()))?
        .club_messages(&query.scene, query.after).map(Json).map_err(|error| (StatusCode::BAD_REQUEST, error))
}
async fn post_club_message(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(request): Json<ClubMessageRequest>)
    -> Result<Json<home_node::sessions::ClubMessage>, (StatusCode, String)> {
    let principal = authenticate_session(&state, &headers)?;
    state.sessions.lock().map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Club store unavailable".into()))?
        .post_club_message(&principal, &request.scene, &request.text, current_time()?)
        .map(Json).map_err(|error| (StatusCode::BAD_REQUEST, error))
}
#[derive(Deserialize)]
struct LogoutRequest { #[serde(default)] all_sessions: bool }
async fn post_auth_logout(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(req): Json<LogoutRequest>)
    -> Result<StatusCode, (StatusCode, String)> {
    let principal = authenticate_session(&state, &headers)?;
    let mut store = state.sessions.lock().map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable".into()))?;
    if req.all_sessions { store.revoke_all(&principal) } else { store.revoke(bearer(&headers)?) }
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Session revocation failed".into()))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn get_auth_me(State(state): State<Arc<AppState>>, headers: HeaderMap)
    -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let principal = authenticate_session(&state, &headers)?;
    let wallet = state.sessions.lock().map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Identity store unavailable".into()))?
        .wallet(&principal).map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Wallet lookup failed".into()))?;
    Ok(Json(serde_json::json!({"principal_did":principal,"linked_solana_wallet":wallet})))
}

async fn get_venture_spatial(State(state): State<Arc<AppState>>, headers: HeaderMap)
    -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let principal = authenticate_session(&state, &headers)?;
    let Some(owner) = state.venture_owner_did.as_deref() else {
        return Err((StatusCode::SERVICE_UNAVAILABLE, "Venture owner is not configured".into()));
    };
    if principal != owner { return Err((StatusCode::FORBIDDEN, "Venture owner only".into())); }
    let token = bearer(&headers)?;
    let client = reqwest::Client::builder().timeout(std::time::Duration::from_secs(5))
        .build().map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Venture transport unavailable".into()))?;
    let mut response = client.get("https://office.tr7n7t7.com/api/office/venture/spatial")
        .bearer_auth(token).send().await
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Venture office unavailable".into()))?;
    if !response.status().is_success() {
        return Err((StatusCode::SERVICE_UNAVAILABLE, "Venture office declined projection".into()));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| (StatusCode::BAD_GATEWAY, "Venture response incomplete".into()))? {
        if body.len().saturating_add(chunk.len()) > 262_144 {
            return Err((StatusCode::BAD_GATEWAY, "Venture response too large".into()));
        }
        body.extend_from_slice(&chunk);
    }
    let value = serde_json::from_slice(&body).map_err(|_| (StatusCode::BAD_GATEWAY, "Invalid venture projection".into()))?;
    Ok(Json(value))
}

async fn get_account_estate(State(state): State<Arc<AppState>>, headers: HeaderMap)
    -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let principal = authenticate_session(&state, &headers)?;
    let is_owner = std::env::var("ATLANTIS_FORTRESS_OWNER_DID").ok()
        .is_some_and(|owner| owner.trim() == principal);
    let sessions = state.sessions.lock()
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Identity store unavailable".into()))?;
    let planet = sessions.personal_planet(&principal)
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Planet lookup failed".into()))?;
    Ok(Json(serde_json::json!({
        "fortress": is_owner.then(|| serde_json::json!({"id":"kuroshio_hq","name":"Kuroshio Fortress"})),
        "planet": planet.map(|(id, name)| serde_json::json!({"id":id,"name":name}))
    })))
}

#[derive(Deserialize)]
struct PersonalPlanetRequest {
    name: String,
}

async fn post_personal_planet(
    State(state): State<Arc<AppState>>, headers: HeaderMap,
    Json(request): Json<PersonalPlanetRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let principal = authenticate_session(&state, &headers)?;
    let name = request.name.trim();
    if name.is_empty() || name.chars().count() > 48 || name.chars().any(char::is_control) {
        return Err((StatusCode::BAD_REQUEST, "Planet name must contain 1–48 printable characters".into()));
    }
    state.sessions.lock()
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Identity store unavailable".into()))?
        .set_personal_planet(&principal, name)
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Planet save failed".into()))?;
    Ok(StatusCode::NO_CONTENT)
}

fn normalize_signaling_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !home_node::sessions::valid_https_or_wss_url(trimmed) {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn resolved_node_browser_config_with(
    state: &AppState,
    env_owner: Option<&str>,
    env_signaling: Option<&str>,
) -> (Option<String>, Option<String>) {
    let owner = state.browser_owner_did.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            env_owner
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        });
    let signaling = state.browser_signaling_url.as_deref()
        .and_then(normalize_signaling_url)
        .or_else(|| env_signaling.and_then(normalize_signaling_url));
    (owner, signaling)
}

fn resolved_node_browser_config(state: &AppState) -> (Option<String>, Option<String>) {
    resolved_node_browser_config_with(
        state,
        std::env::var("ATLANTIS_NODE_BROWSER_OWNER_DID").ok().as_deref(),
        std::env::var("ATLANTIS_NODE_BROWSER_SIGNALING_URL").ok().as_deref(),
    )
}

fn node_browser_error(err: home_node::sessions::NodeBrowserError) -> (StatusCode, String) {
    match err {
        home_node::sessions::NodeBrowserError::Forbidden(msg) => (StatusCode::FORBIDDEN, msg),
        home_node::sessions::NodeBrowserError::Invalid(msg) => (StatusCode::BAD_REQUEST, msg),
        home_node::sessions::NodeBrowserError::Unavailable(msg) => (StatusCode::SERVICE_UNAVAILABLE, msg),
        home_node::sessions::NodeBrowserError::NotFound(msg) => (StatusCode::NOT_FOUND, msg),
    }
}

fn default_office_id() -> String { "kuroshio_hq".into() }
fn default_node_id() -> String { "seed_pi_58".into() }
fn default_screen_id() -> String { "display-0".into() }

#[derive(Deserialize)]
struct NodeBrowserSessionRequest {
    #[serde(default = "default_office_id")]
    office_id: String,
    #[serde(default = "default_node_id")]
    node_id: String,
    #[serde(default = "default_screen_id")]
    screen_id: String,
}

#[derive(Deserialize)]
struct CombatIntentRequest {
    element: String,
    skill: String,
    target: String,
    pos_x: f64,
    pos_z: f64,
}

#[derive(Deserialize)]
struct DungeonClearRequest {
    floor: u32,
    sigil: String,
}

#[derive(Deserialize)]
struct ImportDestinationsRequest {
    destinations: Vec<home_node::sessions::UpsertSavedDestinationInput>,
}

async fn get_auth_destinations(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let principal = authenticate_session(&state, &headers)?;
    let saved = state
        .sessions
        .lock()
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable".into()))?
        .list_saved_destinations(&principal)
        .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?;
    Ok(Json(serde_json::json!({
        "sites": home_node::sessions::canonical_world_destinations(),
        "saved": saved,
    })))
}

async fn post_auth_destination(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<home_node::sessions::UpsertSavedDestinationInput>,
) -> Result<Json<home_node::sessions::SavedDestinationRecord>, (StatusCode, String)> {
    let principal = authenticate_session(&state, &headers)?;
    let now = current_time()?;
    state
        .sessions
        .lock()
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable".into()))?
        .upsert_saved_destination(&principal, &req, now)
        .map(Json)
        .map_err(node_browser_error)
}

async fn post_auth_destinations_import(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<ImportDestinationsRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let principal = authenticate_session(&state, &headers)?;
    let now = current_time()?;
    let imported = state
        .sessions
        .lock()
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable".into()))?
        .import_saved_destinations(&principal, &req.destinations, now)
        .map_err(node_browser_error)?;
    let saved = state
        .sessions
        .lock()
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable".into()))?
        .list_saved_destinations(&principal)
        .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?;
    Ok(Json(serde_json::json!({
        "imported_count": imported.len(),
        "saved": saved,
    })))
}

async fn delete_auth_destination(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(destination_id): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    let principal = authenticate_session(&state, &headers)?;
    state
        .sessions
        .lock()
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable".into()))?
        .delete_saved_destination(&principal, &destination_id)
        .map_err(node_browser_error)?;
    Ok(StatusCode::NO_CONTENT)
}

// Capability probe plus owner-bound browser session lifecycle when deployed.
async fn get_node_browser_capability(State(state): State<Arc<AppState>>, headers: HeaderMap)
    -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let principal = authenticate_session(&state, &headers)?;
    let (owner, signaling_url) = resolved_node_browser_config(&state);
    let nodes = state.sessions.lock().map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable".into()))?
        .list_account_nodes(&principal)
        .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?;
    let bound_node_count = nodes.len();
    let bound_screen_count: usize = nodes.iter().map(|n| n.screens.len()).sum();
    let node_signaling_url = nodes
        .iter()
        .filter_map(|n| n.stream_signaling_url.as_deref())
        .find_map(normalize_signaling_url);
    let authorized = owner.as_deref() == Some(principal.as_str()) || bound_node_count > 0;
    // Match create_node_screen_session precedence (bound node stream first, server env fallback)
    // and never disclose server signaling configuration to unauthorized callers.
    let effective_signaling_url = if authorized {
        node_signaling_url.or(signaling_url)
    } else {
        None
    };
    let available = authorized && effective_signaling_url.is_some();
    Ok(Json(serde_json::json!({
        "authorized": authorized,
        "available": available,
        "bound_node_count": bound_node_count,
        "bound_screen_count": bound_screen_count,
        "signaling_url": effective_signaling_url,
        "reason": if available { "Node browser worker ready for authenticated owner" }
                  else if authorized { "Browser worker and private stream are not deployed" }
                  else { "No Home Node browser is bound to this account" }
    })))
}

async fn get_account_nodes(State(state): State<Arc<AppState>>, headers: HeaderMap)
    -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let principal = authenticate_session(&state, &headers)?;
    let nodes = state.sessions.lock().map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable".into()))?
        .list_account_nodes(&principal)
        .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?;
    let total_screens: usize = nodes.iter().map(|n| n.screens.len()).sum();
    Ok(Json(serde_json::json!({
        "principal_did": principal,
        "nodes": nodes,
        "total_screens": total_screens,
    })))
}

/// Issue a short-lived receipt only for a cryptographically claimed node of this account.
async fn get_node_tool_receipt(
    State(state): State<Arc<AppState>>, headers: HeaderMap, Path(node_id): Path<String>,
) -> Result<Json<atlantis_protocol::NodeToolReceipt>, (StatusCode, String)> {
    let principal = authenticate_session(&state, &headers)?;
    let now = current_time()?;
    let pubkey = state.sessions.lock()
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable".into()))?
        .claimed_node_pubkey(&principal, &node_id)
        .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?
        .ok_or((StatusCode::FORBIDDEN, "Node has not completed a device-key claim for this account".into()))?;
    let seed_hex = std::env::var("ATLANTIS_TOOL_RECEIPT_SIGNING_SEED_HEX")
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Tool receipt signer unavailable".into()))?;
    let seed_vec = atlantis_protocol::hex_to_bytes(&seed_hex)
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Invalid receipt signer configuration".into()))?;
    let seed: [u8; 32] = seed_vec.try_into()
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Invalid receipt signer configuration".into()))?;
    let issuer = atlantis_protocol::PearlEnclaveIdentity::from_seed(seed);
    let catalog = std::env::var("ATLANTIS_NODE_TOOL_CATALOG_JSON")
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Tool catalog unavailable".into()))?;
    let artifacts: Vec<atlantis_protocol::ToolArtifact> = serde_json::from_str(&catalog)
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Invalid tool catalog configuration".into()))?;
    let receipt = atlantis_protocol::NodeToolReceipt::issue(&issuer, principal, node_id,
        pubkey, now, now + 3600, artifacts)
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Tool catalog validation failed".into()))?;
    Ok(Json(receipt))
}

async fn post_account_node(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<home_node::sessions::RegisterAccountNodeInput>,
) -> Result<Json<home_node::sessions::AccountNodeRecord>, (StatusCode, String)> {
    let principal = authenticate_session(&state, &headers)?;
    let now = current_time()?;
    state.sessions.lock().map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable".into()))?
        .upsert_account_node(&principal, &req, now)
        .map(Json)
        .map_err(node_browser_error)
}

async fn delete_account_node(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(node_id): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    let principal = authenticate_session(&state, &headers)?;
    state.sessions.lock().map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable".into()))?
        .delete_account_node(&principal, &node_id)
        .map_err(node_browser_error)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn get_node_browser_sessions(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<home_node::sessions::NodeBrowserSession>>, (StatusCode, String)> {
    let principal = authenticate_session(&state, &headers)?;
    let now = current_time()?;
    state.sessions.lock().map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable".into()))?
        .list_node_browser_sessions(&principal, now)
        .map(Json)
        .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))
}

async fn post_node_browser_session(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<NodeBrowserSessionRequest>,
) -> Result<Json<home_node::sessions::NodeBrowserSession>, (StatusCode, String)> {
    let principal = authenticate_session(&state, &headers)?;
    let (owner, signaling_url) = resolved_node_browser_config(&state);
    let now = current_time()?;
    state.sessions.lock().map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable".into()))?
        .create_node_screen_session(
            &principal,
            owner.as_deref(),
            signaling_url.as_deref(),
            &req.office_id,
            &req.node_id,
            &req.screen_id,
            now,
        )
        .map(Json)
        .map_err(node_browser_error)
}

async fn delete_node_browser_session(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(session_id): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    let principal = authenticate_session(&state, &headers)?;
    state.sessions.lock().map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable".into()))?
        .delete_node_browser_session(&principal, &session_id)
        .map_err(node_browser_error)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn post_combat_intent(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<CombatIntentRequest>,
) -> Result<Json<home_node::sessions::CombatProgression>, (StatusCode, String)> {
    let principal = authenticate_session(&state, &headers)?;
    let now = current_time()?;
    state.sessions.lock().map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable".into()))?
        .record_combat_intent(&principal, &req.element, &req.skill, &req.target, req.pos_x, req.pos_z, now)
        .map(Json)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))
}

async fn post_dungeon_clear(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<DungeonClearRequest>,
) -> Result<Json<home_node::sessions::CombatProgression>, (StatusCode, String)> {
    let principal = authenticate_session(&state, &headers)?;
    let now = current_time()?;
    state.sessions.lock().map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable".into()))?
        .record_dungeon_clear(&principal, req.floor, &req.sigil, now)
        .map(Json)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))
}

async fn post_auth_oidc_login(
    State(state): State<Arc<AppState>>,
    Json(req): Json<OidcLoginRequest>,
) -> Result<Json<home_node::VerifiedAtlantisSession>, (StatusCode, String)> {
    let mut node = state.verifier.write().await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs());
    node.ensure_google_keys().await
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Identity provider keys unavailable".into()))?;
    let mut session = node.verify_and_bind_jwt_at(&req.id_token, now)
        .map_err(|e| (StatusCode::UNAUTHORIZED, e))?;
    let now = now.ok_or((StatusCode::SERVICE_UNAVAILABLE, "Clock unavailable".into()))?;
    let (token, expires) = state.sessions.lock().map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Session store unavailable".into()))?
        .issue(&session.did, now, session.expires_at_s)
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Session persistence failed".into()))?;
    session.linked_solana_wallet = state.sessions.lock().map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Identity store unavailable".into()))?
        .wallet(&session.did).map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Wallet lookup failed".into()))?;
    session.session_token = token;
    session.expires_at_s = expires;
    Ok(Json(session))
}

async fn post_auth_align_accounts(
    State(state): State<Arc<AppState>>,
    Json(req): Json<AlignAccountsRequest>,
) -> Result<Json<home_node::VerifiedAtlantisSession>, (StatusCode, String)> {
    let _ = (state, req);
    Err((StatusCode::FORBIDDEN, "Account alignment requires durable migration support".into()))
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
        return Err((StatusCode::FORBIDDEN, "Account does not own wallet challenge".into()));
    }
    state.sessions.lock().map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Identity store unavailable".into()))?
        .issue_wallet_challenge(&principal, &req.wallet_pubkey_hex, now, req.ttl_s.unwrap_or(300))
        .map(Json).map_err(|e| (StatusCode::BAD_REQUEST, e))
}

async fn post_auth_sync_jwks(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SyncJwksRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let _ = (state, req);
    Err((StatusCode::FORBIDDEN, "Client-supplied signing keys are forbidden".into()))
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
        return Err((StatusCode::FORBIDDEN, "Account does not own wallet challenge".into()));
    }
    state.sessions.lock().map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Identity store unavailable".into()))?
        .link_wallet(&principal, &req.challenge, &req.signature_hex, now)
        .map(|wallet| Json(serde_json::json!({"status":"LINKED", "principal_did":principal,"linked_solana_wallet":wallet})))
        .map_err(|e| (StatusCode::BAD_REQUEST, e))
}

async fn post_node_claim_challenge(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<IssueNodeClaimChallengeRequest>,
) -> Result<Json<home_node::NodeClaimChallenge>, (StatusCode, String)> {
    let principal = authenticate_session(&state, &headers)?;
    let now = current_time()?;
    if principal != req.principal_did {
        return Err((StatusCode::FORBIDDEN, "Account does not own node claim challenge".into()));
    }
    state.sessions.lock().map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Identity store unavailable".into()))?
        .issue_node_claim_challenge(&principal, &req.node_id, &req.node_pubkey_hex, now, req.ttl_s.unwrap_or(300))
        .map(Json)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))
}

async fn post_node_claim_commit(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<CommitNodeClaimRequest>,
) -> Result<Json<home_node::sessions::AccountNodeRecord>, (StatusCode, String)> {
    let principal = authenticate_session(&state, &headers)?;
    let now = current_time()?;
    if principal != req.challenge.principal_did {
        return Err((StatusCode::FORBIDDEN, "Account does not own node claim challenge".into()));
    }
    state.sessions.lock().map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Identity store unavailable".into()))?
        .commit_node_claim(
            &principal,
            &req.challenge,
            &req.signature_hex,
            req.label.as_deref(),
            req.office_id.as_deref(),
            req.role.as_deref(),
            now,
        )
        .map(Json)
        .map_err(node_browser_error)
}


#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client_id = std::env::var("GOOGLE_OAUTH_CLIENT_ID")?;
    if !client_id.ends_with(".apps.googleusercontent.com") { return Err("A registered Google client ID is required".into()); }
    let path = std::env::var("ATLANTIS_SESSION_DB")?;
    let sessions = home_node::sessions::SessionStore::open(path)?;
    let mut verifier = home_node::GoogleJwksVerifier::new(client_id);
    if let Err(err) = verifier.ensure_google_keys().await {
        eprintln!("Warning: initial Google JWKS fetch deferred (offline/DDIL mode): {err}");
    }
    let browser_owner_did = std::env::var("ATLANTIS_NODE_BROWSER_OWNER_DID").ok()
        .map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let browser_signaling_url = std::env::var("ATLANTIS_NODE_BROWSER_SIGNALING_URL").ok()
        .and_then(|s| normalize_signaling_url(&s));
    let state = Arc::new(AppState {
        verifier: RwLock::new(verifier),
        sessions: Mutex::new(sessions),
        browser_owner_did,
        browser_signaling_url,
        watchtower_presence_token: std::env::var_os("CREDENTIALS_DIRECTORY")
            .and_then(|directory| std::fs::read_to_string(std::path::PathBuf::from(directory).join("SCUTTLE_PRESENCE_TOKEN")).ok())
            .map(|contents| contents.trim().to_owned())
            .filter(|token| token.len() == 64 && token.bytes().all(|byte| byte.is_ascii_hexdigit())),
        venture_owner_did: std::env::var("KUROSHIO_OFFICE_OWNER_DID").ok()
            .filter(|did| did.starts_with("did:atlantis:") && did.len() >= 20),
    });
    let origins: Vec<HeaderValue> = std::env::var("ATLANTIS_AUTH_ORIGINS")?
        .split(',').map(|v| v.trim().parse()).collect::<Result<_,_>>()?;
    if origins.is_empty() || origins.iter().any(|v| v == "*") { return Err("Explicit browser origins required".into()); }
    let router = auth_router(state, origins);
    let bind = std::env::var("ATLANTIS_AUTH_BIND").unwrap_or_else(|_| "127.0.0.1:8087".into());
    let listener = tokio::net::TcpListener::bind(bind).await?;
    axum::serve(listener,router).await?;
    Ok(())
}

fn auth_router(state: Arc<AppState>, origins: Vec<HeaderValue>) -> Router {
    let trusted_origins = origins.clone();
    Router::new()
        .route("/api/auth/oidc", post(post_auth_oidc_login))
        .route("/api/auth/me", get(get_auth_me))
        .route("/api/auth/venture/spatial", get(get_venture_spatial))
        .route("/api/auth/estate", get(get_account_estate))
        .route("/api/auth/estate/planet", post(post_personal_planet))
        .route("/api/auth/nodes", get(get_account_nodes).post(post_account_node))
        .route("/api/auth/ecosystem", get(get_ecosystem))
        .route("/api/auth/office/private-sessions", get(list_office_private).post(open_office_private))
        .route("/api/auth/office/private-sessions/:id/messages", get(list_office_private_messages).post(post_office_private_message))
        .route("/api/auth/nodes/:node_id/tool-receipt", get(get_node_tool_receipt))
        .route("/api/auth/nodes/:node_id", delete(delete_account_node))
        .route("/api/auth/node/claim-challenge", post(post_node_claim_challenge))
        .route("/api/auth/node/claim-commit", post(post_node_claim_commit))
        .route("/api/node/contact", post(post_node_contact))
        .route("/api/node/contact/:id/status", get(get_node_contact_status))
        .route("/api/auth/node/contact-approve", post(post_node_contact_approve))
        .route("/api/auth/nodes/:node_id/update", post(post_node_update_approve))
        .route("/api/node/update/poll", post(post_node_update_poll))
        .route("/api/node/ownership/status", post(post_node_ownership_status))
        .route("/api/auth/destinations", get(get_auth_destinations).post(post_auth_destination))
        .route("/api/auth/destinations/import", post(post_auth_destinations_import))
        .route("/api/auth/destinations/:destination_id", delete(delete_auth_destination))
        .route("/api/auth/node-browser/capability", get(get_node_browser_capability))
        .route("/api/auth/node-browser/sessions", get(get_node_browser_sessions).post(post_node_browser_session))
        .route("/api/node-browser/sessions", get(get_node_browser_sessions).post(post_node_browser_session))
        .route("/api/auth/node-browser/sessions/:id", delete(delete_node_browser_session))
        .route("/api/node-browser/sessions/:id", delete(delete_node_browser_session))
        .route("/api/auth/combat/intent", post(post_combat_intent))
        .route("/api/auth/dungeon/clear", post(post_dungeon_clear))
        .route("/api/auth/logout", post(post_auth_logout))
        .route("/api/auth/wallet-challenge", post(post_auth_issue_challenge))
        .route("/api/auth/link-wallet", post(post_auth_link_wallet))
        .route("/api/auth/align", post(post_auth_align_accounts))
        .route("/api/auth/jwks-sync", post(post_auth_sync_jwks))
        .route("/api/auth/club/presence", get(get_club_presence).post(post_club_presence))
        .route("/api/watchtower/presence-count", get(get_watchtower_presence))
        .route("/api/auth/club/leave", post(post_club_leave))
        .route("/api/auth/club/messages", get(get_club_messages).post(post_club_message))
        .layer(DefaultBodyLimit::max(AUTH_JSON_LIMIT))
        .layer(axum::middleware::from_fn(move |request: axum::extract::Request, next: axum::middleware::Next| {
            let trusted = trusted_origins.clone();
            async move {
                if request.headers().get(axum::http::header::ORIGIN).is_some_and(|v| !trusted.contains(v)) {
                    return axum::response::IntoResponse::into_response(StatusCode::FORBIDDEN);
                }
                let mut response = next.run(request).await;
                response.headers_mut().insert(axum::http::header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                response
            }
        }))
        .layer(CorsLayer::new().allow_origin(origins)
            .allow_methods([Method::GET, Method::POST, Method::DELETE, Method::OPTIONS])
            .allow_headers([axum::http::header::CONTENT_TYPE,axum::http::header::AUTHORIZATION]))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::{Body, to_bytes}, http::Request};
    use tower::ServiceExt;

    fn fixture() -> (Router, Arc<AppState>, String, String) {
        let mut sessions = home_node::sessions::SessionStore::open(":memory:").unwrap();
        let now = current_time().unwrap();
        let (alice, _) = sessions.issue("did:atlantis:alice", now, now + 3600).unwrap();
        let (bob, _) = sessions.issue("did:atlantis:bob", now, now + 3600).unwrap();
        let state = Arc::new(AppState {
            verifier: RwLock::new(home_node::GoogleJwksVerifier::new("fixture.apps.googleusercontent.com")),
            sessions: Mutex::new(sessions),
            browser_owner_did: None,
            browser_signaling_url: None,
            watchtower_presence_token: None,
            venture_owner_did: None,
        });
        (auth_router(state.clone(), vec![HeaderValue::from_static("https://play.example")]), state, alice, bob)
    }

    fn post(path: &str, token: &str, body: String) -> Request<Body> {
        Request::builder().method("POST").uri(path)
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(Body::from(body)).unwrap()
    }

    #[tokio::test]
    async fn venture_spatial_requires_owner_session() {
        let (router, _, alice, _) = fixture();
        let path = "/api/auth/venture/spatial";
        let get = |token: Option<&str>| {
            let mut request = Request::builder().uri(path);
            if let Some(token) = token { request = request.header("authorization", format!("Bearer {token}")); }
            request.body(Body::empty()).unwrap()
        };
        assert_eq!(router.clone().oneshot(get(None)).await.unwrap().status(), StatusCode::UNAUTHORIZED);
        assert_eq!(router.oneshot(get(Some(&alice))).await.unwrap().status(), StatusCode::SERVICE_UNAVAILABLE);
        let (old_router, mut state, _, bob) = fixture();
        drop(old_router);
        Arc::get_mut(&mut state).unwrap().venture_owner_did = Some("did:atlantis:alice".into());
        let router = auth_router(state, vec![HeaderValue::from_static("https://play.example")]);
        assert_eq!(router.oneshot(get(Some(&bob))).await.unwrap().status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn watchtower_can_only_read_aggregate_presence() {
        let (old_router, mut state, alice, _) = fixture();
        drop(old_router);
        let credential = "a".repeat(64);
        Arc::get_mut(&mut state).unwrap().watchtower_presence_token = Some(credential.clone());
        state.sessions.lock().unwrap()
            .set_club_presence("did:atlantis:alice", "Atlantis:surface", current_time().unwrap()).unwrap();
        let router = auth_router(state, vec![]);
        let get = |path: &str, token: &str| Request::builder().uri(path)
            .header("authorization", format!("Bearer {token}")).body(Body::empty()).unwrap();
        let path = "/api/watchtower/presence-count";
        assert_eq!(router.clone().oneshot(get(path, &alice)).await.unwrap().status(), StatusCode::UNAUTHORIZED);
        let count = router.clone().oneshot(get(path, &credential)).await.unwrap();
        assert_eq!(count.status(), StatusCode::OK);
        let body = to_bytes(count.into_body(), 1024).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value, serde_json::json!({"active_game_sessions":1,"sample_limit":100}));
        assert_eq!(router.oneshot(get("/api/auth/me", &credential)).await.unwrap().status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn personal_planet_is_bound_to_the_authenticated_account() {
        let (router, state, alice, bob) = fixture();
        let create = |token, name: &str| post("/api/auth/estate/planet", token,
            serde_json::json!({"name": name}).to_string());
        assert_eq!(router.clone().oneshot(create("", "Pelagos")).await.unwrap().status(), StatusCode::UNAUTHORIZED);
        assert_eq!(router.clone().oneshot(create(&alice, " ")).await.unwrap().status(), StatusCode::BAD_REQUEST);
        assert_eq!(router.clone().oneshot(create(&alice, "Pelagos")).await.unwrap().status(), StatusCode::NO_CONTENT);
        let original_id = state.sessions.lock().unwrap()
            .personal_planet("did:atlantis:alice").unwrap().unwrap().0;
        assert_eq!(router.clone().oneshot(create(&alice, "Pelagos Prime")).await.unwrap().status(), StatusCode::NO_CONTENT);

        for (token, expected) in [(&alice, serde_json::json!({"id":original_id,"name":"Pelagos Prime"})), (&bob, serde_json::Value::Null)] {
            let request = Request::builder().uri("/api/auth/estate")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty()).unwrap();
            let response = router.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
            let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(payload["planet"], expected);
        }
    }

    #[tokio::test]
    async fn actual_router_bounds_json_with_and_without_content_length() {
        let (router, _, alice, _) = fixture();
        for declared in [false, true] {
            let body = serde_json::json!({"scene":"Atlantis:surface","text":"x".repeat(AUTH_JSON_LIMIT)}).to_string();
            let len = body.len();
            let mut request = post("/api/auth/club/messages", &alice, body);
            if declared { request.headers_mut().insert("content-length", HeaderValue::from_str(&len.to_string()).unwrap()); }
            let response = router.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        }
        let response = router.oneshot(post("/api/auth/club/presence", &alice,
            r#"{"scene":"Atlantis:surface"}"#.into())).await.unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn router_uses_bearer_owner_and_rejects_wrong_scene_and_untrusted_origin() {
        let (router, state, alice, bob) = fixture();
        let response = router.clone().oneshot(post("/api/auth/wallet-challenge", &bob,
            serde_json::json!({"principal_did":"did:atlantis:alice","wallet_pubkey_hex":"11".repeat(32)}).to_string())).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let response = router.clone().oneshot(post("/api/auth/club/presence", &alice,
            r#"{"scene":"Atlantis:surface","principal_did":"did:atlantis:bob"}"#.into())).await.unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let peers = state.sessions.lock().unwrap().club_presence("Atlantis:surface", current_time().unwrap()).unwrap();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].principal_did, "did:atlantis:alice");
        let response = router.clone().oneshot(post("/api/auth/club/messages", &alice,
            r#"{"scene":"Atlantis:dungeon:1","text":"wrong room"}"#.into())).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let mut request = post("/api/auth/club/presence", &bob, r#"{"scene":"Atlantis:surface"}"#.into());
        request.headers_mut().insert("origin", HeaderValue::from_static("https://untrusted.example"));
        assert_eq!(router.clone().oneshot(request).await.unwrap().status(), StatusCode::FORBIDDEN);
        let response = router.oneshot(post("/api/auth/club/messages", &alice,
            r#"{"scene":"Atlantis:surface","text":"hello","principal_did":"did:atlantis:bob"}"#.into())).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), AUTH_JSON_LIMIT).await.unwrap();
        let message: home_node::sessions::ClubMessage = serde_json::from_slice(&body).unwrap();
        assert_eq!(message.principal_did, "did:atlantis:alice");
    }

    #[tokio::test]
    async fn node_browser_sessions_and_combat_routes_enforce_ownership() {
        let mut sessions = home_node::sessions::SessionStore::open(":memory:").unwrap();
        let now = current_time().unwrap();
        let (alice, _) = sessions.issue("did:atlantis:alice", now, now + 3600).unwrap();
        let (_bob, _) = sessions.issue("did:atlantis:bob", now, now + 3600).unwrap();

        let state_unconfigured = Arc::new(AppState {
            verifier: RwLock::new(home_node::GoogleJwksVerifier::new("fixture.apps.googleusercontent.com")),
            sessions: Mutex::new(sessions),
            browser_owner_did: Some("did:atlantis:alice".into()),
            browser_signaling_url: None,
            watchtower_presence_token: None,
            venture_owner_did: None,
        });
        let router_unconfigured = auth_router(state_unconfigured, vec![HeaderValue::from_static("https://play.example")]);
        let res_unconfigured = router_unconfigured.oneshot(post(
            "/api/auth/node-browser/sessions",
            &alice,
            r#"{"office_id":"kuroshio_hq","node_id":"seed_pi_58"}"#.into(),
        )).await.unwrap();
        assert_eq!(res_unconfigured.status(), StatusCode::SERVICE_UNAVAILABLE);

        let mut sessions2 = home_node::sessions::SessionStore::open(":memory:").unwrap();
        let (alice2, _) = sessions2.issue("did:atlantis:alice", now, now + 3600).unwrap();
        let (bob2, _) = sessions2.issue("did:atlantis:bob", now, now + 3600).unwrap();
        let state = Arc::new(AppState {
            verifier: RwLock::new(home_node::GoogleJwksVerifier::new("fixture.apps.googleusercontent.com")),
            sessions: Mutex::new(sessions2),
            browser_owner_did: Some("did:atlantis:alice".into()),
            browser_signaling_url: Some("wss://node.example/rtc".into()),
            watchtower_presence_token: None,
            venture_owner_did: None,
        });
        let router = auth_router(state, vec![HeaderValue::from_static("https://play.example")]);

        let cap_req = Request::builder()
            .method("GET")
            .uri("/api/auth/node-browser/capability")
            .header("authorization", format!("Bearer {alice2}"))
            .body(Body::empty())
            .unwrap();
        let cap_res = router.clone().oneshot(cap_req).await.unwrap();
        assert_eq!(cap_res.status(), StatusCode::OK);
        let cap_json: serde_json::Value = serde_json::from_slice(
            &to_bytes(cap_res.into_body(), AUTH_JSON_LIMIT).await.unwrap()
        ).unwrap();
        assert_eq!(cap_json["authorized"], serde_json::Value::Bool(true));
        assert_eq!(cap_json["available"], serde_json::Value::Bool(true));
        assert_eq!(cap_json["signaling_url"], serde_json::json!("wss://node.example/rtc"));

        let bob_create = router.clone().oneshot(post(
            "/api/node-browser/sessions",
            &bob2,
            r#"{"office_id":"kuroshio_hq","node_id":"seed_pi_58"}"#.into(),
        )).await.unwrap();
        assert_eq!(bob_create.status(), StatusCode::FORBIDDEN);

        let alice_create = router.clone().oneshot(post(
            "/api/auth/node-browser/sessions",
            &alice2,
            r#"{"office_id":"kuroshio_hq","node_id":"seed_pi_58"}"#.into(),
        )).await.unwrap();
        assert_eq!(alice_create.status(), StatusCode::OK);
        let created: home_node::sessions::NodeBrowserSession = serde_json::from_slice(
            &to_bytes(alice_create.into_body(), AUTH_JSON_LIMIT).await.unwrap()
        ).unwrap();

        let bob_del = Request::builder()
            .method("DELETE")
            .uri(format!("/api/node-browser/sessions/{}", created.session_id))
            .header("authorization", format!("Bearer {bob2}"))
            .body(Body::empty())
            .unwrap();
        assert_eq!(router.clone().oneshot(bob_del).await.unwrap().status(), StatusCode::FORBIDDEN);

        let alice_del = Request::builder()
            .method("DELETE")
            .uri(format!("/api/auth/node-browser/sessions/{}", created.session_id))
            .header("authorization", format!("Bearer {alice2}"))
            .body(Body::empty())
            .unwrap();
        assert_eq!(router.clone().oneshot(alice_del).await.unwrap().status(), StatusCode::NO_CONTENT);

        let premature_clear = router.clone().oneshot(post(
            "/api/auth/dungeon/clear",
            &alice2,
            r#"{"floor":1,"sigil":"SIGIL_ATLANTIS_WATER_FIRE_V1"}"#.into(),
        )).await.unwrap();
        assert_eq!(premature_clear.status(), StatusCode::BAD_REQUEST);

        assert_eq!(
            router.clone().oneshot(post(
                "/api/auth/combat/intent",
                &alice2,
                r#"{"element":"water","skill":"strike","target":"water_seal","pos_x":12.0,"pos_z":-4.0}"#.into(),
            )).await.unwrap().status(),
            StatusCode::OK
        );
        assert_eq!(
            router.clone().oneshot(post(
                "/api/auth/combat/intent",
                &alice2,
                r#"{"element":"fire","skill":"strike","target":"fire_seal","pos_x":-12.0,"pos_z":-4.0}"#.into(),
            )).await.unwrap().status(),
            StatusCode::OK
        );
        let clear_res = router.oneshot(post(
            "/api/auth/dungeon/clear",
            &alice2,
            r#"{"floor":1,"sigil":"SIGIL_ATLANTIS_WATER_FIRE_V1"}"#.into(),
        )).await.unwrap();
        assert_eq!(clear_res.status(), StatusCode::OK);
        let prog: home_node::sessions::CombatProgression = serde_json::from_slice(
            &to_bytes(clear_res.into_body(), AUTH_JSON_LIMIT).await.unwrap()
        ).unwrap();
        assert!(prog.water_seal && prog.fire_seal && prog.guardian_cleared);
        assert_eq!(prog.sigil.as_deref(), Some("SIGIL_ATLANTIS_WATER_FIRE_V1"));
    }

    #[tokio::test]
    async fn account_nodes_multi_screen_routes_enforce_owner_and_lan_policy() {
        let (router, _state, alice, bob) = fixture();

        let bad_lan_res = router.clone().oneshot(post(
            "/api/auth/nodes",
            &alice,
            serde_json::json!({
                "node_id": "seed_pi_58",
                "label": "Seed Pi",
                "office_id": "kuroshio_hq",
                "role": "Consensus Leader",
                "stream_signaling_url": "http://10.0.0.58:8081/rtc",
                "status": "ONLINE",
                "cpu_usage_pct": 14.0,
                "ram_usage_pct": 38.0
            }).to_string(),
        )).await.unwrap();
        assert_eq!(bad_lan_res.status(), StatusCode::BAD_REQUEST);

        let reg_ws = router.clone().oneshot(post(
            "/api/auth/nodes",
            &alice,
            serde_json::json!({
                "node_id": "workstation_main",
                "label": "Workstation Main",
                "office_id": "kuroshio_hq",
                "role": "Primary Compute",
                "stream_signaling_url": "wss://stream.tr7n7t7.example/rtc",
                "status": "ONLINE",
                "cpu_usage_pct": 31.2,
                "ram_usage_pct": 58.4,
                "ecef_anchor": [-499844.0, -5519000.0, 3133000.0],
                "screens": [
                    {
                        "screen_id": "DP-1",
                        "display_label": "Primary Monitor",
                        "width_px": 2560,
                        "height_px": 1440,
                        "refresh_hz": 120,
                        "is_primary": true,
                        "stream_available": true
                    },
                    {
                        "screen_id": "HDMI-1",
                        "display_label": "Side Console",
                        "width_px": 1920,
                        "height_px": 1080,
                        "refresh_hz": 60,
                        "is_primary": false,
                        "stream_available": true
                    }
                ]
            }).to_string(),
        )).await.unwrap();
        assert_eq!(reg_ws.status(), StatusCode::OK);

        let reg_pi = router.clone().oneshot(post(
            "/api/auth/nodes",
            &alice,
            serde_json::json!({
                "node_id": "seed_pi_58",
                "label": "Seed Pi",
                "office_id": "kuroshio_hq",
                "role": "Consensus Leader",
                "stream_signaling_url": null,
                "status": "ONLINE",
                "cpu_usage_pct": 11.0,
                "ram_usage_pct": 34.0,
                "screens": [
                    {
                        "screen_id": "HDMI-0",
                        "display_label": "Pi HDMI",
                        "width_px": 1920,
                        "height_px": 1080,
                        "refresh_hz": 60,
                        "is_primary": true,
                        "stream_available": false
                    }
                ]
            }).to_string(),
        )).await.unwrap();
        assert_eq!(reg_pi.status(), StatusCode::OK);

        let alice_list = router.clone().oneshot(
            Request::builder().method("GET").uri("/api/auth/nodes")
                .header("authorization", format!("Bearer {alice}"))
                .body(Body::empty()).unwrap()
        ).await.unwrap();
        assert_eq!(alice_list.status(), StatusCode::OK);
        let alice_json: serde_json::Value = serde_json::from_slice(
            &to_bytes(alice_list.into_body(), AUTH_JSON_LIMIT).await.unwrap()
        ).unwrap();
        assert_eq!(alice_json["nodes"].as_array().unwrap().len(), 2);
        assert_eq!(alice_json["total_screens"], 3);

        let bob_list = router.clone().oneshot(
            Request::builder().method("GET").uri("/api/auth/nodes")
                .header("authorization", format!("Bearer {bob}"))
                .body(Body::empty()).unwrap()
        ).await.unwrap();
        let bob_json: serde_json::Value = serde_json::from_slice(
            &to_bytes(bob_list.into_body(), AUTH_JSON_LIMIT).await.unwrap()
        ).unwrap();
        assert_eq!(bob_json["nodes"].as_array().unwrap().len(), 0);
        assert_eq!(bob_json["total_screens"], 0);

        let s1 = router.clone().oneshot(post(
            "/api/auth/node-browser/sessions",
            &alice,
            r#"{"office_id":"kuroshio_hq","node_id":"workstation_main","screen_id":"DP-1"}"#.into(),
        )).await.unwrap();
        assert_eq!(s1.status(), StatusCode::OK);
        let s2 = router.clone().oneshot(post(
            "/api/auth/node-browser/sessions",
            &alice,
            r#"{"office_id":"kuroshio_hq","node_id":"workstation_main","screen_id":"HDMI-1"}"#.into(),
        )).await.unwrap();
        assert_eq!(s2.status(), StatusCode::OK);

        let bob_hijack = router.clone().oneshot(post(
            "/api/auth/node-browser/sessions",
            &bob,
            r#"{"office_id":"kuroshio_hq","node_id":"workstation_main","screen_id":"DP-1"}"#.into(),
        )).await.unwrap();
        assert_eq!(bob_hijack.status(), StatusCode::FORBIDDEN);

        let bob_del = router.clone().oneshot(
            Request::builder().method("DELETE").uri("/api/auth/nodes/workstation_main")
                .header("authorization", format!("Bearer {bob}"))
                .body(Body::empty()).unwrap()
        ).await.unwrap();
        assert_eq!(bob_del.status(), StatusCode::FORBIDDEN);

        let alice_del = router.oneshot(
            Request::builder().method("DELETE").uri("/api/auth/nodes/workstation_main")
                .header("authorization", format!("Bearer {alice}"))
                .body(Body::empty()).unwrap()
        ).await.unwrap();
        assert_eq!(alice_del.status(), StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn saved_destinations_and_site_registry_enforce_owner_scope_and_wgs84() {
        let (router, _state, alice, bob) = fixture();

        let unauth = router
            .clone()
            .oneshot(Request::builder().method("GET").uri("/api/auth/destinations").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // Invalid coordinates rejected -> 400 Bad Request
        let bad_coords = router
            .clone()
            .oneshot(post(
                "/api/auth/destinations",
                &alice,
                serde_json::json!({
                    "destination_id": "invalid_site",
                    "label": "Off Planet",
                    "latitude_deg": 95.0,
                    "longitude_deg": 0.0
                })
                .to_string(),
            ))
            .await
            .unwrap();
        assert_eq!(bad_coords.status(), StatusCode::BAD_REQUEST);

        // Upsert Alice destination -> check WGS84 ECEF conversion
        let save_alice = router
            .clone()
            .oneshot(post(
                "/api/auth/destinations",
                &alice,
                serde_json::json!({
                    "destination_id": "equator_buoy",
                    "label": "Equator Reference",
                    "category": "custom",
                    "latitude_deg": 0.0,
                    "longitude_deg": 0.0,
                    "altitude_m": 0.0,
                    "verification": "surveyed",
                    "notes": "Prime meridian equator datum"
                })
                .to_string(),
            ))
            .await
            .unwrap();
        assert_eq!(save_alice.status(), StatusCode::OK);
        let save_json: serde_json::Value = serde_json::from_slice(
            &to_bytes(save_alice.into_body(), AUTH_JSON_LIMIT).await.unwrap(),
        )
        .unwrap();
        assert!((save_json["ecef_anchor"][0].as_f64().unwrap() - 6_378_137.0).abs() < 1e-3);

        // Batch import migration for Alice
        let import_resp = router
            .clone()
            .oneshot(post(
                "/api/auth/destinations/import",
                &alice,
                serde_json::json!({
                    "destinations": [
                        {
                            "destination_id": "legacy_castle",
                            "label": "Imported Castle Beacon",
                            "category": "castle",
                            "latitude_deg": 51.1789,
                            "longitude_deg": -1.8262,
                            "altitude_m": 105.0,
                            "verification": "fictional"
                        }
                    ]
                })
                .to_string(),
            ))
            .await
            .unwrap();
        assert_eq!(import_resp.status(), StatusCode::OK);
        let import_json: serde_json::Value = serde_json::from_slice(
            &to_bytes(import_resp.into_body(), AUTH_JSON_LIMIT).await.unwrap(),
        )
        .unwrap();
        assert_eq!(import_json["imported_count"], 1);

        // Alice sees canonical sites (surveyed + fictional) + her 2 saved items
        let alice_get = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/auth/destinations")
                    .header("authorization", format!("Bearer {alice}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(alice_get.status(), StatusCode::OK);
        let alice_doc: serde_json::Value = serde_json::from_slice(
            &to_bytes(alice_get.into_body(), AUTH_JSON_LIMIT).await.unwrap(),
        )
        .unwrap();
        let sites = alice_doc["sites"].as_array().unwrap();
        assert!(sites.iter().any(|s| s["site_id"] == "houston_recovery_hospital" && s["verification"] == "surveyed"));
        assert!(sites.iter().any(|s| s["site_id"] == "atlantis_dungeon_floor_1" && s["verification"] == "fictional"));
        assert_eq!(alice_doc["saved"].as_array().unwrap().len(), 2);

        // Bob cannot see or delete Alice's saved destination
        let bob_get = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/auth/destinations")
                    .header("authorization", format!("Bearer {bob}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let bob_doc: serde_json::Value = serde_json::from_slice(
            &to_bytes(bob_get.into_body(), AUTH_JSON_LIMIT).await.unwrap(),
        )
        .unwrap();
        assert_eq!(bob_doc["saved"].as_array().unwrap().len(), 0);

        let bob_del = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/auth/destinations/equator_buoy")
                    .header("authorization", format!("Bearer {bob}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bob_del.status(), StatusCode::NOT_FOUND);

        let alice_del = router
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/auth/destinations/equator_buoy")
                    .header("authorization", format!("Bearer {alice}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(alice_del.status(), StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn node_claim_challenge_and_commit_http_routes_enforce_owner_signature_and_ownership() {
        use ed25519_dalek::Signer;
        let (router, _state, alice, bob) = fixture();

        let node_key = atlantis_protocol::PearlEnclaveIdentity::from_label("http-edge-node");
        let node_pubkey = node_key.did().strip_prefix("did:atlantis:").unwrap().to_string();

        // Bob cannot request a challenge pretending to be Alice
        let bad_req = post(
            "/api/auth/node/claim-challenge",
            &bob,
            serde_json::json!({
                "principal_did": "did:atlantis:alice",
                "node_id": "test_pi_01",
                "node_pubkey_hex": node_pubkey,
            })
            .to_string(),
        );
        let resp = router.clone().oneshot(bad_req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Alice requests valid challenge
        let challenge_req = post(
            "/api/auth/node/claim-challenge",
            &alice,
            serde_json::json!({
                "principal_did": "did:atlantis:alice",
                "node_id": "test_pi_01",
                "node_pubkey_hex": node_pubkey,
            })
            .to_string(),
        );
        let resp = router.clone().oneshot(challenge_req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), AUTH_JSON_LIMIT).await.unwrap();
        let challenge: home_node::NodeClaimChallenge = serde_json::from_slice(&body).unwrap();
        assert_eq!(challenge.node_id, "test_pi_01");
        assert_eq!(challenge.principal_did, "did:atlantis:alice");

        // Node signs challenge message
        let signature = atlantis_protocol::bytes_to_hex(
            &node_key
                .signing_key()
                .sign(challenge.signing_message().as_bytes())
                .to_bytes(),
        );

        // Bob cannot commit Alice's challenge
        let bob_commit = post(
            "/api/auth/node/claim-commit",
            &bob,
            serde_json::json!({
                "challenge": challenge,
                "signature_hex": signature,
                "label": "Test Node",
            })
            .to_string(),
        );
        let resp = router.clone().oneshot(bob_commit).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Alice commits valid challenge
        let alice_commit = post(
            "/api/auth/node/claim-commit",
            &alice,
            serde_json::json!({
                "challenge": challenge,
                "signature_hex": signature,
                "label": "Test Node Alice",
                "office_id": "kuroshio_hq",
                "role": "Edge Gateway",
            })
            .to_string(),
        );
        let resp = router.clone().oneshot(alice_commit).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), AUTH_JSON_LIMIT).await.unwrap();
        let node_record: home_node::sessions::AccountNodeRecord = serde_json::from_slice(&body).unwrap();
        assert_eq!(node_record.node_id, "test_pi_01");
        assert_eq!(node_record.principal_did, "did:atlantis:alice");
        assert_eq!(node_record.status, "CLAIMED");

        // Alice now sees the node in /api/auth/nodes
        let list_resp = router
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/auth/nodes")
                    .header("authorization", format!("Bearer {alice}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list_resp.status(), StatusCode::OK);
        let body = to_bytes(list_resp.into_body(), AUTH_JSON_LIMIT).await.unwrap();
        let list_doc: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let nodes = list_doc["nodes"].as_array().unwrap();
        assert!(nodes.iter().any(|n| n["node_id"] == "test_pi_01"));
    }

    #[tokio::test]
    async fn node_browser_capability_resolves_signaling_url_and_hides_from_non_owners() {
        let mut sessions = home_node::sessions::SessionStore::open(":memory:").unwrap();
        let now = current_time().unwrap();
        let (alice, _) = sessions.issue("did:atlantis:alice", now, now + 3600).unwrap();
        let (bob, _) = sessions.issue("did:atlantis:bob", now, now + 3600).unwrap();

        // 1. Validate resolved_node_browser_config_with fallback and LAN/http rejection
        let mut state_mut = AppState {
            verifier: RwLock::new(home_node::GoogleJwksVerifier::new("fixture.apps.googleusercontent.com")),
            sessions: Mutex::new(sessions),
            browser_owner_did: None,
            browser_signaling_url: None,
            watchtower_presence_token: None,
            venture_owner_did: None,
        };
        let (o1, s1) = resolved_node_browser_config_with(
            &state_mut,
            Some("  did:atlantis:alice  "),
            Some("  wss://env.tr7n7t7.example/rtc  "),
        );
        assert_eq!(o1.as_deref(), Some("did:atlantis:alice"));
        assert_eq!(s1.as_deref(), Some("wss://env.tr7n7t7.example/rtc"));

        // Reject LAN / non-HTTPS-WSS signaling URLs consistently with SessionStore
        let (_, s_lan) = resolved_node_browser_config_with(
            &state_mut,
            Some("did:atlantis:alice"),
            Some("https://10.0.0.60:8089/rtc"),
        );
        assert!(s_lan.is_none());
        let (_, s_http) = resolved_node_browser_config_with(
            &state_mut,
            Some("did:atlantis:alice"),
            Some("http://stream.tr7n7t7.example/rtc"),
        );
        assert!(s_http.is_none());

        state_mut.browser_signaling_url = Some("https://10.0.0.60:8089/rtc".into());
        let (_, s_fallback) = resolved_node_browser_config_with(
            &state_mut,
            Some("did:atlantis:alice"),
            Some("https://fallback.tr7n7t7.example/rtc"),
        );
        assert_eq!(s_fallback.as_deref(), Some("https://fallback.tr7n7t7.example/rtc"));

        // 2. Non-owner never receives server signaling_url
        state_mut.browser_owner_did = Some("did:atlantis:alice".into());
        state_mut.browser_signaling_url = Some("wss://fallback.tr7n7t7.example/rtc".into());
        let state = Arc::new(state_mut);
        let router = auth_router(state, vec![HeaderValue::from_static("https://play.example")]);

        let cap_get = |tok: &str| Request::builder()
            .method("GET")
            .uri("/api/auth/node-browser/capability")
            .header("authorization", format!("Bearer {tok}"))
            .body(Body::empty())
            .unwrap();

        let alice_cap = router.clone().oneshot(cap_get(&alice)).await.unwrap();
        assert_eq!(alice_cap.status(), StatusCode::OK);
        let alice_json: serde_json::Value = serde_json::from_slice(
            &to_bytes(alice_cap.into_body(), AUTH_JSON_LIMIT).await.unwrap(),
        ).unwrap();
        assert_eq!(alice_json["authorized"], true);
        assert_eq!(alice_json["available"], true);
        assert_eq!(alice_json["signaling_url"], "wss://fallback.tr7n7t7.example/rtc");

        let bob_cap = router.clone().oneshot(cap_get(&bob)).await.unwrap();
        assert_eq!(bob_cap.status(), StatusCode::OK);
        let bob_json: serde_json::Value = serde_json::from_slice(
            &to_bytes(bob_cap.into_body(), AUTH_JSON_LIMIT).await.unwrap(),
        ).unwrap();
        assert_eq!(bob_json["authorized"], false);
        assert_eq!(bob_json["available"], false);
        assert!(bob_json["signaling_url"].is_null());

        // 3. Bound node without stream_signaling_url falls back to server signaling_url,
        //    while bound node WITH stream_signaling_url takes precedence.
        let reg_no_stream = router.clone().oneshot(post(
            "/api/auth/nodes",
            &bob,
            serde_json::json!({
                "node_id": "screen_pi_60",
                "label": "Screen Pi",
                "office_id": "kuroshio_hq",
                "role": "Display Console",
                "stream_signaling_url": null,
                "status": "ONLINE",
                "cpu_usage_pct": 12.0,
                "ram_usage_pct": 30.0
            }).to_string(),
        )).await.unwrap();
        assert_eq!(reg_no_stream.status(), StatusCode::OK);

        let bob_cap2 = router.clone().oneshot(cap_get(&bob)).await.unwrap();
        let bob_json2: serde_json::Value = serde_json::from_slice(
            &to_bytes(bob_cap2.into_body(), AUTH_JSON_LIMIT).await.unwrap(),
        ).unwrap();
        assert_eq!(bob_json2["authorized"], true);
        assert_eq!(bob_json2["available"], true);
        assert_eq!(bob_json2["bound_node_count"], 1);
        assert_eq!(bob_json2["bound_screen_count"], 1);
        assert_eq!(bob_json2["signaling_url"], "wss://fallback.tr7n7t7.example/rtc");

        let reg_with_stream = router.clone().oneshot(post(
            "/api/auth/nodes",
            &bob,
            serde_json::json!({
                "node_id": "screen_pi_60",
                "label": "Screen Pi",
                "office_id": "kuroshio_hq",
                "role": "Display Console",
                "stream_signaling_url": "wss://pi60-stream.tr7n7t7.example/rtc",
                "status": "ONLINE",
                "cpu_usage_pct": 12.0,
                "ram_usage_pct": 30.0
            }).to_string(),
        )).await.unwrap();
        assert_eq!(reg_with_stream.status(), StatusCode::OK);

        let bob_cap3 = router.clone().oneshot(cap_get(&bob)).await.unwrap();
        let bob_json3: serde_json::Value = serde_json::from_slice(
            &to_bytes(bob_cap3.into_body(), AUTH_JSON_LIMIT).await.unwrap(),
        ).unwrap();
        assert_eq!(bob_json3["authorized"], true);
        assert_eq!(bob_json3["available"], true);
        assert_eq!(bob_json3["signaling_url"], "wss://pi60-stream.tr7n7t7.example/rtc");

        // 4. Server without ATLANTIS_NODE_BROWSER_SIGNALING_URL still exposes bound node stream_signaling_url
        let mut sessions_no_srv = home_node::sessions::SessionStore::open(":memory:").unwrap();
        let (carol, _) = sessions_no_srv.issue("did:atlantis:carol", now, now + 3600).unwrap();
        let state_no_srv = Arc::new(AppState {
            verifier: RwLock::new(home_node::GoogleJwksVerifier::new("fixture.apps.googleusercontent.com")),
            sessions: Mutex::new(sessions_no_srv),
            browser_owner_did: None,
            browser_signaling_url: None,
            watchtower_presence_token: None,
            venture_owner_did: None,
        });
        let router_no_srv = auth_router(state_no_srv, vec![HeaderValue::from_static("https://play.example")]);
        assert_eq!(
            router_no_srv.clone().oneshot(post(
                "/api/auth/nodes",
                &carol,
                serde_json::json!({
                    "node_id": "carol_pi_60",
                    "label": "Carol Pi",
                    "office_id": "kuroshio_hq",
                    "role": "Remote Compute",
                    "stream_signaling_url": "https://carol-rtc.tr7n7t7.example/rtc",
                    "status": "ONLINE",
                    "cpu_usage_pct": 8.0,
                    "ram_usage_pct": 25.0
                }).to_string(),
            )).await.unwrap().status(),
            StatusCode::OK
        );
        let carol_cap = router_no_srv.oneshot(cap_get(&carol)).await.unwrap();
        let carol_json: serde_json::Value = serde_json::from_slice(
            &to_bytes(carol_cap.into_body(), AUTH_JSON_LIMIT).await.unwrap(),
        ).unwrap();
        assert_eq!(carol_json["authorized"], true);
        assert_eq!(carol_json["available"], true);
        assert_eq!(carol_json["signaling_url"], "https://carol-rtc.tr7n7t7.example/rtc");
    }
}
