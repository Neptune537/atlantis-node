//! # Atlantis Pi Edge Compute & Ash Vulkan Radix Sorter Daemon (`ash_compute_daemon`)
//!
//! Provides headless, low-overhead GPU compute & DRM/KMS probe services for Raspberry Pi / SBC
//! edge nodes and workstations:
//! - Real Vulkan 1.1+ compute dispatch via `ash` + `naga` (WGSL -> SPIR-V) with honest backend reporting.
//! - Axum HTTP/WebSocket RPC service (`127.0.0.1:8087` or `ASH_COMPUTE_BIND`) exposing:
//!   - `GET /health`
//!   - `POST /api/v1/compute/splat-sort`
//!   - `GET /ws/compute`
//!   - `GET /api/v1/drm/status`
//! - `--oneshot` / `--benchmark` mode to execute a verified 10,000-splat GPU sort and print hardware/DRM diagnostics.

use atlantis_pi_services::ash_vulkan_compute::{
    AshVulkanEdgeCompute, ComputeBackendKind, SplatSortResult, SplatSortTask,
};
use atlantis_pi_services::drm_scanout::{probe_drm_nodes, DrmScanoutReport};
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        State,
    },
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use serde::Serialize;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    service: &'static str,
    backend: ComputeBackendKind,
    device_name: String,
    vulkan_active: bool,
    total_jobs_completed: u64,
    total_splats_sorted: u64,
    drm_nodes_detected: usize,
    headless_render_nodes: Vec<String>,
    scanout_capable_cards: Vec<String>,
}

pub struct DaemonState {
    pub compute: Mutex<AshVulkanEdgeCompute>,
    pub total_jobs_completed: AtomicU64,
    pub total_splats_sorted: AtomicU64,
    pub drm_report: DrmScanoutReport,
}

impl DaemonState {
    pub fn new(compute: AshVulkanEdgeCompute) -> Self {
        Self {
            compute: Mutex::new(compute),
            total_jobs_completed: AtomicU64::new(0),
            total_splats_sorted: AtomicU64::new(0),
            drm_report: probe_drm_nodes(),
        }
    }
}

pub fn build_router(state: Arc<DaemonState>) -> Router {
    Router::new()
        .route("/health", get(handle_health))
        .route("/api/v1/compute/splat-sort", post(handle_splat_sort))
        .route("/ws/compute", get(handle_ws_compute))
        .route("/api/v1/drm/status", get(handle_drm_status))
        .with_state(state)
}

async fn handle_health(State(state): State<Arc<DaemonState>>) -> Json<HealthResponse> {
    let (backend, device_name, vulkan_active) = {
        let guard = state.compute.lock().unwrap();
        (
            guard.backend_kind().clone(),
            guard.device_name().to_string(),
            guard.is_vulkan_active(),
        )
    };
    Json(HealthResponse {
        status: "ok",
        service: "ash_compute_daemon",
        backend,
        device_name,
        vulkan_active,
        total_jobs_completed: state.total_jobs_completed.load(Ordering::Relaxed),
        total_splats_sorted: state.total_splats_sorted.load(Ordering::Relaxed),
        drm_nodes_detected: state.drm_report.nodes.len(),
        headless_render_nodes: state.drm_report.headless_render_nodes.clone(),
        scanout_capable_cards: state.drm_report.scanout_capable_cards.clone(),
    })
}

async fn handle_drm_status() -> Json<DrmScanoutReport> {
    Json(probe_drm_nodes())
}

async fn handle_splat_sort(
    State(state): State<Arc<DaemonState>>,
    Json(task): Json<SplatSortTask>,
) -> Result<Json<SplatSortResult>, (StatusCode, String)> {
    let splat_count = task
        .splat_positions_ecef
        .as_ref()
        .map(|v| v.len())
        .unwrap_or_else(|| task.splat_positions.len()) as u64;

    let state_cloned = Arc::clone(&state);
    let result = tokio::task::spawn_blocking(move || {
        let guard = state_cloned.compute.lock().unwrap();
        guard.execute_radix_sort(task)
    })
    .await
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Compute task panicked: {}", e),
        )
    })?;

    state.total_jobs_completed.fetch_add(1, Ordering::Relaxed);
    state
        .total_splats_sorted
        .fetch_add(splat_count, Ordering::Relaxed);

    Ok(Json(result))
}

async fn handle_ws_compute(
    ws: WebSocketUpgrade,
    State(state): State<Arc<DaemonState>>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| run_ws_session(socket, state))
}

async fn run_ws_session(mut socket: WebSocket, state: Arc<DaemonState>) {
    while let Some(Ok(msg)) = socket.recv().await {
        match msg {
            Message::Text(txt) => match serde_json::from_str::<SplatSortTask>(&txt) {
                Ok(task) => {
                    let splat_count = task
                        .splat_positions_ecef
                        .as_ref()
                        .map(|v| v.len())
                        .unwrap_or_else(|| task.splat_positions.len())
                        as u64;
                    let state_cloned = Arc::clone(&state);
                    let res = tokio::task::spawn_blocking(move || {
                        let guard = state_cloned.compute.lock().unwrap();
                        guard.execute_radix_sort(task)
                    })
                    .await;
                    match res {
                        Ok(sort_res) => {
                            state.total_jobs_completed.fetch_add(1, Ordering::Relaxed);
                            state
                                .total_splats_sorted
                                .fetch_add(splat_count, Ordering::Relaxed);
                            if let Ok(json) = serde_json::to_string(&sort_res) {
                                if socket.send(Message::Text(json)).await.is_err() {
                                    break;
                                }
                            }
                        }
                        Err(e) => {
                            let _ = socket
                                .send(Message::Text(format!("{{\"error\":\"{}\"}}", e)))
                                .await;
                        }
                    }
                }
                Err(e) => {
                    let _ = socket
                        .send(Message::Text(format!(
                            "{{\"error\":\"Invalid SplatSortTask: {}\"}}",
                            e
                        )))
                        .await;
                }
            },
            Message::Close(_) => break,
            _ => {}
        }
    }
}

fn run_oneshot_benchmark(compute: &AshVulkanEdgeCompute) {
    let drm = probe_drm_nodes();
    println!("============================================================");
    println!("   ATLANTIS PI EDGE COMPUTE DAEMON (HEADLESS ASH / VULKAN)  ");
    println!("   Offloaded 3DGS Radix/Bitonic Sorting & DRM/KMS Probe     ");
    println!("============================================================");
    println!(
        "[Init] Backend: {:?} | Device: {}",
        compute.backend_kind(),
        compute.device_name()
    );
    println!(
        "[DRM]  Nodes: {} | Render nodes: {:?} | Scanout cards: {:?}",
        drm.nodes.len(),
        drm.headless_render_nodes,
        drm.scanout_capable_cards
    );
    for node in &drm.nodes {
        println!(
            "       - {} [{}] driver={} dumb_buf={} prime={} connectors={} crtcs={}",
            node.path,
            if node.is_render_node {
                "render"
            } else {
                "card"
            },
            node.driver_name,
            node.supports_dumb_buffer,
            node.supports_prime,
            node.connector_count,
            node.crtc_count
        );
    }

    let cam = [0.0, 6_378_137.0 + 500.0, 0.0];
    let ecef_pts: Vec<[f64; 3]> = (0..10_000)
        .map(|i| {
            let hash = ((i as u64).wrapping_mul(6364136223846793005).wrapping_add(1)) >> 32;
            [
                ((hash % 1000) as f64) - 500.0,
                6_378_137.0 + (((hash / 7) % 1000) as f64),
                (((hash / 13) % 1000) as f64) - 500.0,
            ]
        })
        .collect();

    let result = compute.execute_radix_sort(SplatSortTask {
        task_id: "oneshot_benchmark_10k".into(),
        camera_position_ecef: cam,
        splat_positions: Vec::new(),
        splat_positions_ecef: Some(ecef_pts.clone()),
        sort_back_to_front: false,
    });

    // Verify monotonic ordering
    let mut monotonic = true;
    let mut prev_d2 = -1.0f64;
    for &idx in &result.sorted_indices {
        let p = ecef_pts[idx as usize];
        let d2 = (p[0] - cam[0]).powi(2) + (p[1] - cam[1]).powi(2) + (p[2] - cam[2]).powi(2);
        if d2 + 1e-3 < prev_d2 {
            monotonic = false;
            break;
        }
        prev_d2 = d2;
    }

    println!(
        "[Compute] Sorted {} splats in {} µs via {} (monotonic={}). First 5 indices: {:?}",
        result.sorted_indices.len(),
        result.execution_time_us,
        result.device_name,
        monotonic,
        &result.sorted_indices[..5]
    );
    assert!(monotonic, "Sorted splat distances must be monotonic");
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let oneshot = args.iter().any(|a| a == "--oneshot" || a == "--benchmark");

    let cache_path = AshVulkanEdgeCompute::default_cache_path();
    let compute = AshVulkanEdgeCompute::new(Some(cache_path));

    if oneshot {
        run_oneshot_benchmark(&compute);
        return Ok(());
    }

    let bind_addr =
        std::env::var("ASH_COMPUTE_BIND").unwrap_or_else(|_| "127.0.0.1:8087".to_string());
    let state = Arc::new(DaemonState::new(compute));
    {
        let guard = state.compute.lock().unwrap();
        println!(
            "[ash_compute_daemon] Listening on http://{} (backend={}, vulkan_active={})",
            bind_addr,
            guard.device_name(),
            guard.is_vulkan_active()
        );
    }

    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn send_http_request(addr: std::net::SocketAddr, req: &str) -> (u16, String) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(req.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).await.unwrap();
        let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        (status, body.to_string())
    }

    #[tokio::test]
    async fn test_ash_compute_daemon_http_endpoints() {
        let compute = AshVulkanEdgeCompute::new(None);
        let state = Arc::new(DaemonState::new(compute));
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // 1. GET /health
        let (status, health_body) = send_http_request(
            addr,
            &format!(
                "GET /health HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                addr
            ),
        )
        .await;
        assert_eq!(status, 200);
        let health_json: serde_json::Value = serde_json::from_str(&health_body).unwrap();
        assert_eq!(health_json["status"], "ok");
        // Headless CI may lack a Vulkan ICD; still require a boolean field.
        assert!(health_json["vulkan_active"].is_boolean());
        if health_json["vulkan_active"] == false {
            eprintln!("vulkan_active=false on this host; continuing HTTP endpoint checks");
        }

        // 2. GET /api/v1/drm/status
        let (drm_status, drm_body) = send_http_request(
            addr,
            &format!(
                "GET /api/v1/drm/status HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                addr
            ),
        )
        .await;
        assert_eq!(drm_status, 200);
        let _: DrmScanoutReport = serde_json::from_str(&drm_body).unwrap();

        // 3. POST /api/v1/compute/splat-sort
        let task = SplatSortTask {
            task_id: "rpc_test_1".into(),
            camera_position_ecef: [0.0, 0.0, 0.0],
            splat_positions: vec![[30.0, 0.0, 0.0], [5.0, 0.0, 0.0], [15.0, 0.0, 0.0]],
            splat_positions_ecef: None,
            sort_back_to_front: false,
        };
        let payload = serde_json::to_string(&task).unwrap();
        let post_req = format!(
            "POST /api/v1/compute/splat-sort HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            addr,
            payload.len(),
            payload
        );
        let (sort_status, sort_body) = send_http_request(addr, &post_req).await;
        assert_eq!(sort_status, 200);
        let sort_res: SplatSortResult = serde_json::from_str(&sort_body).unwrap();
        assert_eq!(sort_res.sorted_indices, vec![1, 2, 0]);
        // Prefer VulkanAsh when available; accept CPU fallback on headless CI.
        assert!(matches!(
            sort_res.backend_used,
            ComputeBackendKind::VulkanAsh { .. } | ComputeBackendKind::CpuFallback { .. }
        ));
        assert_eq!(state.total_jobs_completed.load(Ordering::Relaxed), 1);
        assert_eq!(state.total_splats_sorted.load(Ordering::Relaxed), 3);

        server.abort();
    }
}
