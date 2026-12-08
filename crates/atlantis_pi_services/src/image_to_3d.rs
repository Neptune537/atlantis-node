//! # Atlantis On-Device Image-to-3D Compute Pipeline (`atlantis_pi_services::image_to_3d`)
//!
//! Executes single-image-to-3D `.glb` reconstruction as an Atlantis compute job inside
//! `ash_compute_daemon` (`:8087`), with:
//! - Hardware discovery via `drm_scanout` (pinning Intel DG1 `GPU.1` when discrete renderD129 is present)
//! - Pure-Rust `ort` (`load-dynamic`) runtime supporting OpenVINO EP (DG1 FP16 / GPU.0 / CPU),
//!   oneDNN CPU, and standard CPU fallback, plus deterministic `Mock` inference for weightless tests
//! - Pure-Rust Triplane sampling + Marching Tetrahedra/Cubes surface extraction + `.glb` encoding
//! - Direct publish to `home_node::maps_gateway` (`/api/renders/mesh3d/<sha256>.glb`)
//! - Escalation hook via `kuroshio_mesh::OlympusSeedEndpoint` for heavy/remote Olympus GPU jobs

use crate::drm_scanout::{probe_drm_nodes, DrmScanoutReport};
use atlantis_protocol::{
    AsynchronousComputeJob, AsynchronousExecutionReceipt, ComputeJobType, ImageTo3dQuality,
    PearlEnclaveIdentity,
};
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use image::imageops::FilterType;
use kuroshio_mesh::OlympusSeedEndpoint;
use ndarray::Array4;
use ort::{ep, session::Session, value::TensorRef};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Instant;
use thiserror::Error;
use tokio::sync::Semaphore;
use uuid::Uuid;

pub const DEFAULT_MODEL_DIR: &str = "/home/zero/data/model-vault/triposr-onnx";
pub const DEFAULT_OPENVINO_CACHE_DIR: &str = "/tmp/atlantis_openvino_cache";
pub const DEFAULT_GATEWAY_URL: &str = "http://127.0.0.1:8081";
pub const DEFAULT_MIN_AVAILABLE_RAM_MB: u64 = 1536;
pub const MAX_GLB_BYTES: usize = 32 * 1024 * 1024;
pub const TRIPOSR_ENCODER_ONNX: &str = "triposr_image_to_triplane.onnx";
pub const TRIPOSR_QUERY_ONNX: &str = "triposr_triplane_query.onnx";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageTo3dRouteMode {
    /// Strictly execute on local Atlantis hardware; fail closed if unfeasible or missing runtime/weights.
    #[serde(rename = "atlantis-3d-local")]
    Atlantis3dLocal,
    /// Execute locally on DG1/CPU when healthy and within budget; otherwise escalate to Olympus.
    #[serde(rename = "atlantis-3d-auto")]
    Atlantis3dAuto,
}

impl Default for ImageTo3dRouteMode {
    fn default() -> Self {
        Self::Atlantis3dLocal
    }
}

impl ImageTo3dRouteMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Atlantis3dLocal => "atlantis-3d-local",
            Self::Atlantis3dAuto => "atlantis-3d-auto",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "atlantis-3d-local" | "local" => Some(Self::Atlantis3dLocal),
            "atlantis-3d-auto" | "auto" => Some(Self::Atlantis3dAuto),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InferenceBackend {
    OpenVinoDg1,
    OpenVinoIgpu,
    OpenVinoCpu,
    OneDnnCpu,
    OrtCpu,
    MockTriposr,
    OlympusRemote,
}

impl InferenceBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenVinoDg1 => "openvino:GPU.1(dg1)",
            Self::OpenVinoIgpu => "openvino:GPU.0(igpu)",
            Self::OpenVinoCpu => "openvino:CPU",
            Self::OneDnnCpu => "ort:onednn",
            Self::OrtCpu => "ort:cpu",
            Self::MockTriposr => "mock:triposr",
            Self::OlympusRemote => "olympus:remote",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageTo3dConfig {
    pub model_dir: PathBuf,
    pub ort_dylib_path: Option<PathBuf>,
    pub openvino_cache_dir: PathBuf,
    pub gateway_base_url: String,
    pub olympus_offload_url: String,
    pub preferred_ov_device: Option<String>,
    pub min_available_ram_mb: u64,
    pub default_grid_resolution: usize,
    pub query_chunk_size: usize,
}

impl ImageTo3dConfig {
    pub fn from_env() -> Self {
        let model_dir = std::env::var("ATLANTIS_3D_MODEL_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from(DEFAULT_MODEL_DIR));

        let ort_dylib_path = std::env::var("ORT_DYLIB_PATH")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .or_else(discover_ort_dylib);

        let openvino_cache_dir = std::env::var("ATLANTIS_OPENVINO_CACHE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from(DEFAULT_OPENVINO_CACHE_DIR));

        let gateway_base_url = std::env::var("ATLANTIS_GATEWAY_URL")
            .unwrap_or_else(|_| DEFAULT_GATEWAY_URL.to_string())
            .trim_end_matches('/')
            .to_string();

        let olympus_offload_url = std::env::var("OLYMPUS_OFFLOAD_URL")
            .unwrap_or_else(|_| OlympusSeedEndpoint::default().http_ingress_url);

        let preferred_ov_device = std::env::var("ATLANTIS_3D_OV_DEVICE")
            .ok()
            .filter(|s| !s.trim().is_empty());

        let min_available_ram_mb = std::env::var("ATLANTIS_3D_MIN_RAM_MB")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(DEFAULT_MIN_AVAILABLE_RAM_MB);

        let default_grid_resolution = std::env::var("ATLANTIS_3D_GRID_RES")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .map(|r| r.clamp(16, 128))
            .unwrap_or(64);

        Self {
            model_dir,
            ort_dylib_path,
            openvino_cache_dir,
            gateway_base_url,
            olympus_offload_url,
            preferred_ov_device,
            min_available_ram_mb,
            default_grid_resolution,
            query_chunk_size: 32_768,
        }
    }

    pub fn encoder_path(&self) -> PathBuf {
        self.model_dir.join(TRIPOSR_ENCODER_ONNX)
    }

    pub fn query_path(&self) -> PathBuf {
        self.model_dir.join(TRIPOSR_QUERY_ONNX)
    }

    pub fn has_onnx_weights(&self) -> bool {
        self.encoder_path().is_file() && self.query_path().is_file()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareProbeSummary {
    pub dg1_detected: bool,
    pub intel_render_nodes: Vec<String>,
    pub selected_ov_device: String,
    pub ort_dylib_found: Option<String>,
    pub onnx_weights_present: bool,
    pub available_ram_mb: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageTo3dRequest {
    pub job: AsynchronousComputeJob,
    /// Optional inline base64-encoded PNG/JPEG/WebP image. If omitted, `job.payload_uri` is inspected (`data:...` or `file://...`).
    #[serde(default)]
    pub image_base64: Option<String>,
    /// Route mode: `"atlantis-3d-local"` (default) or `"atlantis-3d-auto"` (escalates to Olympus).
    #[serde(default)]
    pub route: Option<String>,
    /// Upload resulting `.glb` to `home_node` `/api/renders/mesh3d/<sha256>.glb`.
    #[serde(default = "default_true")]
    pub publish_to_gateway: bool,
    /// Force deterministic weightless TripoSR mock inference (used in CI/smoke tests without >1 GB weights).
    #[serde(default)]
    pub mock_inference: bool,
    /// Optional grid resolution override (16..=128).
    #[serde(default)]
    pub grid_resolution: Option<usize>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayPublishReceipt {
    pub artifact_key: String,
    pub sha256: String,
    pub etag: String,
    pub bytes: usize,
    pub revision: u64,
    pub l1_saved: bool,
    pub r2_synced: bool,
    pub public_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageTo3dResponse {
    pub job_id: Uuid,
    pub route_used: String,
    pub backend: InferenceBackend,
    pub vertex_count: usize,
    pub triangle_count: usize,
    pub glb_sha256: String,
    pub glb_bytes_len: usize,
    pub artifact_key: String,
    pub published_url: Option<String>,
    pub gateway_receipt: Option<GatewayPublishReceipt>,
    pub olympus_escalated: bool,
    pub olympus_envelope: Option<serde_json::Value>,
    pub execution_receipt: AsynchronousExecutionReceipt,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub glb_base64: Option<String>,
}

#[derive(Debug, Error)]
pub enum ImageTo3dError {
    #[error("Invalid compute job: {0}")]
    InvalidJob(String),
    #[error("Insufficient local resources or quality requires Olympus: {0}")]
    LocalUnfeasible(String),
    #[error("Missing user-space TripoSR ONNX runtime or weights: {0}")]
    MissingArtifacts(String),
    #[error("Image decode/preprocess error: {0}")]
    ImageDecode(String),
    #[error("ONNX Runtime error: {0}")]
    OrtRuntime(String),
    #[error("Mesh extraction or GLB encoding error: {0}")]
    MeshExport(String),
    #[error("Mesh3D gateway publish failed: {0}")]
    GatewayPublish(String),
    #[error("Olympus remote escalation failed: {0}")]
    OlympusDispatch(String),
}

impl ImageTo3dError {
    pub fn http_status(&self) -> axum::http::StatusCode {
        use axum::http::StatusCode;
        match self {
            Self::InvalidJob(_) | Self::ImageDecode(_) => StatusCode::BAD_REQUEST,
            Self::LocalUnfeasible(_) => StatusCode::UNPROCESSABLE_ENTITY,
            Self::MissingArtifacts(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::OrtRuntime(_) | Self::MeshExport(_) => StatusCode::INTERNAL_SERVER_ERROR,
            Self::GatewayPublish(_) | Self::OlympusDispatch(_) => StatusCode::BAD_GATEWAY,
        }
    }
}

pub fn discover_ort_dylib() -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(home) = std::env::var("HOME") {
        candidates.push(PathBuf::from(&home).join(".local/lib/libonnxruntime.so"));
        candidates
            .push(PathBuf::from(&home).join(".local/share/onnxruntime/lib/libonnxruntime.so"));
    }
    candidates.push(PathBuf::from("/usr/local/lib/libonnxruntime.so"));
    candidates.push(PathBuf::from("/usr/lib/libonnxruntime.so"));
    candidates.push(PathBuf::from("/usr/lib/x86_64-linux-gnu/libonnxruntime.so"));
    candidates.into_iter().find(|p| p.is_file())
}

/// Vanilla Microsoft ORT builds abort when OpenVINO EP is registered with an empty
/// `OrtEpDevice` list. Only opt in when OpenVINO libs are present or explicitly forced.
pub fn openvino_ep_available() -> bool {
    if std::env::var_os("ATLANTIS_3D_ENABLE_OPENVINO").is_some_and(|v| v == "1" || v == "true") {
        return true;
    }
    if std::env::var_os("ATLANTIS_3D_DISABLE_OPENVINO").is_some_and(|v| v == "1" || v == "true") {
        return false;
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(home) = std::env::var("HOME") {
        candidates.push(PathBuf::from(&home).join(".local/lib/libopenvino.so"));
        candidates
            .push(PathBuf::from(&home).join(".local/lib/libonnxruntime_providers_openvino.so"));
        candidates.push(
            PathBuf::from(&home)
                .join(".local/share/onnxruntime/current/lib/libonnxruntime_providers_openvino.so"),
        );
    }
    candidates.push(PathBuf::from("/usr/local/lib/libopenvino.so"));
    candidates.push(PathBuf::from("/usr/lib/libopenvino.so"));
    candidates.push(PathBuf::from("/usr/lib/x86_64-linux-gnu/libopenvino.so"));
    candidates.into_iter().any(|p| p.is_file())
}

pub fn read_available_ram_mb() -> u64 {
    let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo") else {
        return 4096;
    };
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemAvailable:") {
            let kb = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            return kb / 1024;
        }
    }
    4096
}

pub fn inspect_hardware(config: &ImageTo3dConfig, drm: &DrmScanoutReport) -> HardwareProbeSummary {
    let intel_render_nodes: Vec<String> = drm
        .nodes
        .iter()
        .filter(|n| n.is_render_node && n.driver_name == "i915")
        .map(|n| n.path.clone())
        .collect();
    // On TigerLake + DG1 workstations (`zero`), `renderD128` (`GPU.0`) is iGPU and `renderD129` (`GPU.1`) is discrete DG1.
    let dg1_detected = intel_render_nodes.len() >= 2
        || intel_render_nodes.iter().any(|p| p.ends_with("renderD129"));

    let selected_ov_device = config.preferred_ov_device.clone().unwrap_or_else(|| {
        if dg1_detected {
            "GPU.1".to_string()
        } else if !intel_render_nodes.is_empty() {
            "GPU.0".to_string()
        } else {
            "CPU".to_string()
        }
    });

    HardwareProbeSummary {
        dg1_detected,
        intel_render_nodes,
        selected_ov_device,
        ort_dylib_found: config
            .ort_dylib_path
            .as_ref()
            .filter(|p| p.is_file())
            .map(|p| p.display().to_string()),
        onnx_weights_present: config.has_onnx_weights(),
        available_ram_mb: read_available_ram_mb(),
    }
}

pub struct ImageTo3dService {
    pub config: ImageTo3dConfig,
    pub worker_identity: PearlEnclaveIdentity,
    pub http: reqwest::Client,
    local_concurrency_gate: Arc<Semaphore>,
    ort_env: OnceLock<Result<ort::environment::Environment, String>>,
    sessions: std::sync::Mutex<Option<LoadedTripoSrSessions>>,
}

struct LoadedTripoSrSessions {
    encoder: Session,
    query: Session,
    backend: InferenceBackend,
}

impl ImageTo3dService {
    pub fn new(config: ImageTo3dConfig) -> Self {
        let worker_identity = PearlEnclaveIdentity::from_secure_env(
            "ATLANTIS_COMPUTE_DID_SEED",
            "atlantis:ash_compute_daemon:image_to_3d",
        );
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(120))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            config,
            worker_identity,
            http,
            local_concurrency_gate: Arc::new(Semaphore::new(1)),
            ort_env: OnceLock::new(),
            sessions: std::sync::Mutex::new(None),
        }
    }

    pub fn probe_summary(&self) -> HardwareProbeSummary {
        let drm = probe_drm_nodes();
        inspect_hardware(&self.config, &drm)
    }

    pub async fn execute(
        &self,
        req: ImageTo3dRequest,
    ) -> Result<ImageTo3dResponse, ImageTo3dError> {
        let started = Instant::now();
        let route = match req.route.as_deref() {
            Some(raw) => ImageTo3dRouteMode::parse(raw).ok_or_else(|| {
                ImageTo3dError::InvalidJob(format!(
                    "Unsupported route '{}'; expected 'atlantis-3d-local' or 'atlantis-3d-auto'",
                    raw
                ))
            })?,
            None => ImageTo3dRouteMode::Atlantis3dLocal,
        };

        let (quality, max_faces, _generate_collider, _anchor_ecef_mm) = match &req.job.job_type {
            ComputeJobType::ImageTo3dMesh {
                quality,
                max_faces,
                generate_collider,
                anchor_ecef_mm,
            } => (
                *quality,
                (*max_faces).max(128),
                *generate_collider,
                *anchor_ecef_mm,
            ),
            other => {
                return Err(ImageTo3dError::InvalidJob(format!(
                    "Expected ComputeJobType::ImageTo3dMesh, got {:?}",
                    other
                )));
            }
        };

        let image_bytes = self.load_input_image_bytes(&req).await?;
        let probe = self.probe_summary();

        if route == ImageTo3dRouteMode::Atlantis3dLocal && quality == ImageTo3dQuality::Hero {
            return Err(ImageTo3dError::LocalUnfeasible(
                "ImageTo3dQuality::Hero exceeds 4 GB DG1 VRAM budget; route via 'atlantis-3d-auto' for Olympus escalation".into(),
            ));
        }

        if route == ImageTo3dRouteMode::Atlantis3dAuto && !req.mock_inference {
            let needs_olympus = quality == ImageTo3dQuality::Hero
                || probe.available_ram_mb < self.config.min_available_ram_mb
                || !probe.onnx_weights_present
                || probe.ort_dylib_found.is_none();

            if needs_olympus {
                return self
                    .escalate_to_olympus(&req, &image_bytes, route, started)
                    .await;
            }
        }

        if !req.mock_inference && probe.available_ram_mb < self.config.min_available_ram_mb {
            return Err(ImageTo3dError::LocalUnfeasible(format!(
                "MemAvailable {} MB < required {} MB",
                probe.available_ram_mb, self.config.min_available_ram_mb
            )));
        }

        let grid_res = req
            .grid_resolution
            .unwrap_or_else(|| match quality {
                ImageTo3dQuality::Draft => self.config.default_grid_resolution.min(64),
                ImageTo3dQuality::Standard => self.config.default_grid_resolution.max(64).min(96),
                ImageTo3dQuality::Hero => 96,
            })
            .clamp(16, 128);

        let _permit = self
            .local_concurrency_gate
            .acquire()
            .await
            .map_err(|_| ImageTo3dError::LocalUnfeasible("Compute semaphore closed".into()))?;

        let (mesh, backend) = if req.mock_inference {
            let input_rgb = preprocess_image_512(&image_bytes)?;
            let mesh = run_mock_triposr(&input_rgb, grid_res, max_faces as usize)?;
            (mesh, InferenceBackend::MockTriposr)
        } else {
            let input_rgb = preprocess_image_512(&image_bytes)?;
            self.run_ort_triposr(&input_rgb, grid_res, max_faces as usize, &probe)?
        };

        let glb_bytes = encode_mesh_to_glb(&mesh)?;
        if glb_bytes.len() > MAX_GLB_BYTES {
            return Err(ImageTo3dError::MeshExport(format!(
                "Generated GLB ({} bytes) exceeds 32 MiB gateway limit",
                glb_bytes.len()
            )));
        }

        let sha256_bytes: [u8; 32] = Sha256::digest(&glb_bytes).into();
        let glb_sha256 = atlantis_protocol::bytes_to_hex(&sha256_bytes);
        let artifact_key = format!("mesh3d/{}.glb", glb_sha256);

        let gateway_receipt = if req.publish_to_gateway {
            Some(self.publish_to_gateway(&artifact_key, &glb_bytes).await?)
        } else {
            None
        };

        let output_data_uri = gateway_receipt
            .as_ref()
            .map(|r| r.public_url.clone())
            .unwrap_or_else(|| format!("atlantis://renders/{}", artifact_key));

        let elapsed_ms = started.elapsed().as_millis().max(1) as u64;
        let receipt = sign_execution_receipt(
            &self.worker_identity,
            req.job.job_id,
            output_data_uri.clone(),
            sha256_bytes,
            elapsed_ms,
        );

        Ok(ImageTo3dResponse {
            job_id: req.job.job_id,
            route_used: route.as_str().to_string(),
            backend,
            vertex_count: mesh.positions.len(),
            triangle_count: mesh.indices.len() / 3,
            glb_sha256,
            glb_bytes_len: glb_bytes.len(),
            artifact_key,
            published_url: gateway_receipt.as_ref().map(|r| r.public_url.clone()),
            gateway_receipt,
            olympus_escalated: false,
            olympus_envelope: None,
            execution_receipt: receipt,
            glb_base64: if req.publish_to_gateway {
                None
            } else {
                Some(BASE64_STANDARD.encode(&glb_bytes))
            },
        })
    }

    async fn load_input_image_bytes(
        &self,
        req: &ImageTo3dRequest,
    ) -> Result<Vec<u8>, ImageTo3dError> {
        if let Some(b64) = &req.image_base64 {
            let trimmed = b64.trim();
            let raw_b64 = trimmed
                .split_once(";base64,")
                .map(|(_, data)| data)
                .unwrap_or(trimmed);
            return BASE64_STANDARD
                .decode(raw_b64)
                .map_err(|e| ImageTo3dError::ImageDecode(format!("Invalid image_base64: {}", e)));
        }

        let uri = req.job.payload_uri.trim();
        if let Some(rest) = uri.strip_prefix("data:") {
            let (_, data) = rest.split_once(";base64,").ok_or_else(|| {
                ImageTo3dError::ImageDecode("data URI must be base64-encoded".into())
            })?;
            return BASE64_STANDARD.decode(data).map_err(|e| {
                ImageTo3dError::ImageDecode(format!("Invalid data URI base64: {}", e))
            });
        }
        if let Some(path) = uri.strip_prefix("file://") {
            return std::fs::read(path).map_err(|e| {
                ImageTo3dError::ImageDecode(format!("Failed reading '{}': {}", path, e))
            });
        }
        if uri.starts_with("http://") || uri.starts_with("https://") {
            let resp =
                self.http.get(uri).send().await.map_err(|e| {
                    ImageTo3dError::ImageDecode(format!("Image fetch failed: {}", e))
                })?;
            if !resp.status().is_success() {
                return Err(ImageTo3dError::ImageDecode(format!(
                    "Image fetch returned HTTP {}",
                    resp.status()
                )));
            }
            return resp.bytes().await.map(|b| b.to_vec()).map_err(|e| {
                ImageTo3dError::ImageDecode(format!("Image body read failed: {}", e))
            });
        }

        Err(ImageTo3dError::ImageDecode(
            "Provide either `image_base64` or a `data:`, `file://`, or `http(s)://` `job.payload_uri`"
                .into(),
        ))
    }

    fn ensure_ort_env(
        &self,
        probe: &HardwareProbeSummary,
    ) -> Result<&ort::environment::Environment, ImageTo3dError> {
        let res = self.ort_env.get_or_init(|| {
            let dylib = self.config.ort_dylib_path.as_ref().ok_or_else(|| {
                "libonnxruntime.so not found (set ORT_DYLIB_PATH or install to ~/.local/lib/libonnxruntime.so)".to_string()
            })?;
            if !dylib.is_file() {
                return Err(format!("ORT_DYLIB_PATH '{}' does not exist", dylib.display()));
            }
            let _ = std::fs::create_dir_all(&self.config.openvino_cache_dir);

            // Vanilla Microsoft ORT 1.22 aborts if OpenVINO/OneDNN plugin EPs are registered with
            // an empty OrtEpDevice list. Default CPU works; optional EPs only when host libs exist.
            let builder = ort::init_from(dylib)
                .map_err(|e| format!("Failed loading '{}': {}", dylib.display(), e))?
                .with_name("atlantis_triposr");

            let builder = if openvino_ep_available() {
                let cache_dir_str = self.config.openvino_cache_dir.display().to_string();
                let ov_ep = ep::OpenVINO::default()
                    .with_device_type(&probe.selected_ov_device)
                    .with_cache_dir(&cache_dir_str)
                    .with_precision("FP16")
                    .with_opencl_throttling(true)
                    .build();
                let onednn_ep = ep::OneDNN::default().with_arena_allocator(true).build();
                builder.with_execution_providers([ov_ep, onednn_ep])
            } else {
                let _ = probe;
                builder
            };

            builder
                .commit_or_build_compat()
                .map_err(|e| format!("Failed creating ONNX Runtime environment: {}", e))
        });

        match res {
            Ok(env) => Ok(env),
            Err(msg) => {
                if self.config.ort_dylib_path.is_none() {
                    Err(ImageTo3dError::MissingArtifacts(msg.clone()))
                } else {
                    Err(ImageTo3dError::OrtRuntime(msg.clone()))
                }
            }
        }
    }

    fn run_ort_triposr(
        &self,
        input_nchw: &Array4<f32>,
        grid_res: usize,
        max_faces: usize,
        probe: &HardwareProbeSummary,
    ) -> Result<(ExtractedMesh, InferenceBackend), ImageTo3dError> {
        if !self.config.has_onnx_weights() {
            return Err(ImageTo3dError::MissingArtifacts(format!(
                "Expected '{}' and '{}' in '{}'",
                TRIPOSR_ENCODER_ONNX,
                TRIPOSR_QUERY_ONNX,
                self.config.model_dir.display()
            )));
        }

        let env = self.ensure_ort_env(probe)?;
        let mut guard = self.sessions.lock().unwrap();
        if guard.is_none() {
            let cache_dir_str = self.config.openvino_cache_dir.display().to_string();
            let (encoder, backend) = build_session_with_fallback(
                env,
                &self.config.encoder_path(),
                &probe.selected_ov_device,
                &cache_dir_str,
                probe.dg1_detected,
            )?;
            let (query, _) = build_session_with_fallback(
                env,
                &self.config.query_path(),
                &probe.selected_ov_device,
                &cache_dir_str,
                probe.dg1_detected,
            )?;
            *guard = Some(LoadedTripoSrSessions {
                encoder,
                query,
                backend,
            });
        }

        let loaded = guard.as_mut().expect("session initialized");
        let input_ref = TensorRef::from_array_view(input_nchw)
            .map_err(|e| ImageTo3dError::OrtRuntime(e.to_string()))?;
        let enc_outputs = loaded
            .encoder
            .run(ort::inputs![input_ref])
            .map_err(|e| ImageTo3dError::OrtRuntime(format!("Encoder inference failed: {}", e)))?;

        let triplane = enc_outputs[0]
            .try_extract_array::<f32>()
            .map_err(|e| ImageTo3dError::OrtRuntime(format!("Triplane extract failed: {}", e)))?;
        let triplane_owned = triplane.to_owned();
        drop(enc_outputs);

        let total_pts = grid_res * grid_res * grid_res;
        let mut densities = Vec::with_capacity(total_pts);
        let mut colors = Vec::with_capacity(total_pts);

        let all_coords = build_grid_coordinates(grid_res);
        let chunk_pts = self.config.query_chunk_size.max(1024);

        for start in (0..total_pts).step_by(chunk_pts) {
            let end = (start + chunk_pts).min(total_pts);
            let n = end - start;
            let mut chunk = ndarray::Array3::<f32>::zeros((1, n, 3));
            for (i, c) in all_coords[start..end].iter().enumerate() {
                chunk[[0, i, 0]] = c[0];
                chunk[[0, i, 1]] = c[1];
                chunk[[0, i, 2]] = c[2];
            }
            // Recreate TensorRefs each chunk — TensorRef::clone aborts on some ORT builds.
            let triplane_ref = TensorRef::from_array_view(&triplane_owned)
                .map_err(|e| ImageTo3dError::OrtRuntime(e.to_string()))?;
            let coord_ref = TensorRef::from_array_view(&chunk)
                .map_err(|e| ImageTo3dError::OrtRuntime(e.to_string()))?;
            let q_out = loaded
                .query
                .run(ort::inputs![triplane_ref, coord_ref])
                .map_err(|e| {
                    ImageTo3dError::OrtRuntime(format!("Query inference failed: {}", e))
                })?;

            let density_view = q_out[0]
                .try_extract_array::<f32>()
                .map_err(|e| ImageTo3dError::OrtRuntime(e.to_string()))?;
            let rgb_view = q_out[1]
                .try_extract_array::<f32>()
                .map_err(|e| ImageTo3dError::OrtRuntime(e.to_string()))?;

            let d_slice = density_view.as_slice().ok_or_else(|| {
                ImageTo3dError::OrtRuntime("Non-contiguous density output".into())
            })?;
            let rgb_slice = rgb_view
                .as_slice()
                .ok_or_else(|| ImageTo3dError::OrtRuntime("Non-contiguous RGB output".into()))?;

            for i in 0..n {
                densities.push(d_slice[i]);
                let base = i * 3;
                colors.push([
                    rgb_slice[base].clamp(0.0, 1.0),
                    rgb_slice[base + 1].clamp(0.0, 1.0),
                    rgb_slice[base + 2].clamp(0.0, 1.0),
                ]);
            }
        }

        // TripoSR config.yaml defaults `mc_threshold` to 25.0 on activated density.
        let iso_level = std::env::var("ATLANTIS_3D_ISO_LEVEL")
            .ok()
            .and_then(|s| s.parse::<f32>().ok())
            .unwrap_or(25.0);
        let mesh = match extract_isosurface_tetrahedra(
            &densities, &colors, grid_res, iso_level, max_faces,
        ) {
            Ok(m) => m,
            Err(ImageTo3dError::MeshExport(_)) => {
                // Adaptive fallback when fixed threshold yields an empty shell.
                let mut vals = densities.clone();
                vals.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
                let mid = vals.get(vals.len() / 2).copied().unwrap_or(iso_level);
                let dmin = vals.first().copied().unwrap_or(0.0);
                let dmax = vals.last().copied().unwrap_or(0.0);
                let candidates = [iso_level, 10.0, 5.0, 1.0, mid, (dmin + dmax) * 0.5];
                let mut last_err = None;
                let mut recovered = None;
                for thr in candidates {
                    match extract_isosurface_tetrahedra(
                        &densities, &colors, grid_res, thr, max_faces,
                    ) {
                        Ok(m) => {
                            recovered = Some(m);
                            break;
                        }
                        Err(e) => last_err = Some(e),
                    }
                }
                recovered.ok_or_else(|| {
                    last_err.unwrap_or_else(|| {
                        ImageTo3dError::MeshExport(format!(
                            "Marching extraction produced zero triangles (density min={dmin} max={dmax} median={mid})"
                        ))
                    })
                })?
            }
            Err(e) => return Err(e),
        };
        Ok((mesh, loaded.backend))
    }

    pub async fn publish_to_gateway(
        &self,
        artifact_key: &str,
        glb_bytes: &[u8],
    ) -> Result<GatewayPublishReceipt, ImageTo3dError> {
        let url = format!(
            "{}/api/renders/{}",
            self.config.gateway_base_url, artifact_key
        );
        let resp = self
            .http
            .put(&url)
            .header("Content-Type", "model/gltf-binary")
            .body(glb_bytes.to_vec())
            .send()
            .await
            .map_err(|e| ImageTo3dError::GatewayPublish(format!("PUT '{}' failed: {}", url, e)))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(ImageTo3dError::GatewayPublish(format!(
                "Gateway returned HTTP {}: {}",
                status, text
            )));
        }

        resp.json::<GatewayPublishReceipt>().await.map_err(|e| {
            ImageTo3dError::GatewayPublish(format!("Invalid gateway receipt JSON: {}", e))
        })
    }

    async fn escalate_to_olympus(
        &self,
        req: &ImageTo3dRequest,
        image_bytes: &[u8],
        route: ImageTo3dRouteMode,
        started: Instant,
    ) -> Result<ImageTo3dResponse, ImageTo3dError> {
        let endpoint = OlympusSeedEndpoint::new(&self.config.olympus_offload_url);
        let base_envelope = endpoint.create_offload_envelope(
            &req.job.client_did,
            "image_to_3d_mesh",
            image_bytes.to_vec(),
        );

        let dispatch_payload = serde_json::json!({
            "olympus_envelope": base_envelope,
            "job": req.job,
            "image_base64": BASE64_STANDARD.encode(image_bytes),
            "target_gateway_renders_base": format!("{}/api/renders/mesh3d", self.config.gateway_base_url),
        });

        let resp = self
            .http
            .post(&endpoint.http_ingress_url)
            .json(&dispatch_payload)
            .send()
            .await
            .map_err(|e| {
                ImageTo3dError::OlympusDispatch(format!(
                    "Olympus offload POST '{}' failed: {}",
                    endpoint.http_ingress_url, e
                ))
            })?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(ImageTo3dError::OlympusDispatch(format!(
                "Olympus endpoint '{}' returned HTTP {}: {}",
                endpoint.http_ingress_url, status, body
            )));
        }

        let remote: OlympusOffloadReply = resp.json().await.map_err(|e| {
            ImageTo3dError::OlympusDispatch(format!("Invalid Olympus response JSON: {}", e))
        })?;

        let glb_bytes = BASE64_STANDARD
            .decode(remote.glb_base64.trim())
            .map_err(|e| {
                ImageTo3dError::OlympusDispatch(format!("Invalid Olympus glb_base64: {}", e))
            })?;
        if glb_bytes.len() < 12 || &glb_bytes[0..4] != b"glTF" {
            return Err(ImageTo3dError::OlympusDispatch(
                "Olympus returned non-GLB payload".into(),
            ));
        }

        let sha256_bytes: [u8; 32] = Sha256::digest(&glb_bytes).into();
        let glb_sha256 = atlantis_protocol::bytes_to_hex(&sha256_bytes);
        let artifact_key = format!("mesh3d/{}.glb", glb_sha256);

        let gateway_receipt = if req.publish_to_gateway {
            Some(self.publish_to_gateway(&artifact_key, &glb_bytes).await?)
        } else {
            None
        };

        let output_data_uri = gateway_receipt
            .as_ref()
            .map(|r| r.public_url.clone())
            .or(remote.output_data_uri)
            .unwrap_or_else(|| format!("atlantis://renders/{}", artifact_key));

        let elapsed_ms = started.elapsed().as_millis().max(1) as u64;
        let execution_receipt = match remote.execution_receipt {
            Some(r) if r.verify_signature() => r,
            _ => sign_execution_receipt(
                &self.worker_identity,
                req.job.job_id,
                output_data_uri,
                sha256_bytes,
                elapsed_ms,
            ),
        };

        Ok(ImageTo3dResponse {
            job_id: req.job.job_id,
            route_used: route.as_str().to_string(),
            backend: InferenceBackend::OlympusRemote,
            vertex_count: remote.vertex_count.unwrap_or(0),
            triangle_count: remote.triangle_count.unwrap_or(0),
            glb_sha256,
            glb_bytes_len: glb_bytes.len(),
            artifact_key,
            published_url: gateway_receipt.as_ref().map(|r| r.public_url.clone()),
            gateway_receipt,
            olympus_escalated: true,
            olympus_envelope: Some(base_envelope),
            execution_receipt,
            glb_base64: if req.publish_to_gateway {
                None
            } else {
                Some(BASE64_STANDARD.encode(&glb_bytes))
            },
        })
    }
}

#[derive(Debug, Deserialize)]
struct OlympusOffloadReply {
    pub glb_base64: String,
    #[serde(default)]
    pub vertex_count: Option<usize>,
    #[serde(default)]
    pub triangle_count: Option<usize>,
    #[serde(default)]
    pub output_data_uri: Option<String>,
    #[serde(default)]
    pub execution_receipt: Option<AsynchronousExecutionReceipt>,
}

trait EnvironmentBuilderCompat {
    fn commit_or_build_compat(self) -> ort::Result<ort::environment::Environment>;
}

impl EnvironmentBuilderCompat for ort::environment::EnvironmentBuilder {
    fn commit_or_build_compat(self) -> ort::Result<ort::environment::Environment> {
        self.build()
    }
}

fn build_session_with_fallback(
    env: &ort::environment::Environment,
    model_path: &Path,
    ov_device: &str,
    cache_dir: &str,
    dg1_detected: bool,
) -> Result<(Session, InferenceBackend), ImageTo3dError> {
    // Do not enable ort `api-22` EP auto-selection against vanilla Microsoft ORT: empty
    // OrtEpDevice lists abort (MaxEfficiency) or error (PreferCPU). Classic session create
    // falls through to the built-in CPU EP. OpenVINO/OneDNN only when host libs exist.
    if openvino_ep_available() {
        let ov_backend = if ov_device == "GPU.1" || (ov_device == "GPU" && dg1_detected) {
            InferenceBackend::OpenVinoDg1
        } else if ov_device.starts_with("GPU") {
            InferenceBackend::OpenVinoIgpu
        } else {
            InferenceBackend::OpenVinoCpu
        };

        let ov_ep = ep::OpenVINO::default()
            .with_device_type(ov_device)
            .with_cache_dir(cache_dir)
            .with_precision("FP16")
            .with_opencl_throttling(true)
            .build();
        if let Ok(builder) = Session::builder(env) {
            if let Ok(mut builder) = builder.with_execution_providers([ov_ep]) {
                if let Ok(sess) = builder.commit_from_file(model_path) {
                    return Ok((sess, ov_backend));
                }
            }
        }

        let onednn_ep = ep::OneDNN::default().with_arena_allocator(true).build();
        if let Ok(builder) = Session::builder(env) {
            if let Ok(mut builder) = builder.with_execution_providers([onednn_ep]) {
                if let Ok(sess) = builder.commit_from_file(model_path) {
                    return Ok((sess, InferenceBackend::OneDnnCpu));
                }
            }
        }
    }

    let sess = Session::builder(env)
        .map_err(|e| ImageTo3dError::OrtRuntime(e.to_string()))?
        .with_execution_providers([ep::CPU::default().with_arena_allocator(true).build()])
        .map_err(|e| ImageTo3dError::OrtRuntime(e.to_string()))?
        .commit_from_file(model_path)
        .map_err(|e| {
            ImageTo3dError::OrtRuntime(format!(
                "Failed loading ONNX model '{}': {}",
                model_path.display(),
                e
            ))
        })?;
    Ok((sess, InferenceBackend::OrtCpu))
}

pub fn sign_execution_receipt(
    identity: &PearlEnclaveIdentity,
    job_id: Uuid,
    output_data_uri: String,
    output_merkle_root: [u8; 32],
    execution_duration_ms: u64,
) -> AsynchronousExecutionReceipt {
    let digest = AsynchronousExecutionReceipt::compute_digest(
        &job_id,
        identity.did(),
        &output_data_uri,
        &output_merkle_root,
        execution_duration_ms,
    );
    let sig = identity.sign_raw_digest(&digest);
    AsynchronousExecutionReceipt {
        job_id,
        worker_did: identity.did().to_string(),
        output_data_uri,
        output_merkle_root,
        execution_duration_ms,
        signature: sig.to_vec(),
    }
}

pub fn preprocess_image_512(image_bytes: &[u8]) -> Result<Array4<f32>, ImageTo3dError> {
    let img = image::load_from_memory(image_bytes)
        .map_err(|e| ImageTo3dError::ImageDecode(format!("Unsupported image bytes: {}", e)))?;
    let resized = img.resize_exact(512, 512, FilterType::Triangle).to_rgba8();
    let mut tensor = Array4::<f32>::zeros((1, 3, 512, 512));
    for (x, y, px) in resized.enumerate_pixels() {
        let a = px[3] as f32 / 255.0;
        // Composite onto neutral mid-gray background [0.5, 0.5, 0.5] like TripoSR preprocessor
        for c in 0..3 {
            let fg = px[c] as f32 / 255.0;
            tensor[[0, c, y as usize, x as usize]] = fg * a + 0.5 * (1.0 - a);
        }
    }
    Ok(tensor)
}

fn build_grid_coordinates(grid_res: usize) -> Vec<[f32; 3]> {
    let mut coords = Vec::with_capacity(grid_res * grid_res * grid_res);
    let denom = (grid_res.saturating_sub(1)).max(1) as f32;
    for z in 0..grid_res {
        let fz = -0.9 + 1.8 * (z as f32 / denom);
        for y in 0..grid_res {
            let fy = -0.9 + 1.8 * (y as f32 / denom);
            for x in 0..grid_res {
                let fx = -0.9 + 1.8 * (x as f32 / denom);
                coords.push([fx, fy, fz]);
            }
        }
    }
    coords
}

#[derive(Debug, Clone)]
pub struct ExtractedMesh {
    pub positions: Vec<[f32; 3]>,
    pub normals: Vec<[f32; 3]>,
    pub colors: Vec<[f32; 3]>,
    pub uvs: Vec<[f32; 2]>,
    pub indices: Vec<u32>,
}

/// Deterministic weightless TripoSR mock evaluator: turns input image RGB/luminance statistics
/// into a smooth implicit super-ellipsoid SDF field and vertex colors, then extracts a real
/// watertight `.glb` mesh via Marching Tetrahedra.
pub fn run_mock_triposr(
    input_nchw: &Array4<f32>,
    grid_res: usize,
    max_faces: usize,
) -> Result<ExtractedMesh, ImageTo3dError> {
    let mut sum_rgb = [0.0f64; 3];
    let mut count = 0.0f64;
    for y in (0..512).step_by(8) {
        for x in (0..512).step_by(8) {
            sum_rgb[0] += input_nchw[[0, 0, y, x]] as f64;
            sum_rgb[1] += input_nchw[[0, 1, y, x]] as f64;
            sum_rgb[2] += input_nchw[[0, 2, y, x]] as f64;
            count += 1.0;
        }
    }
    let avg = [
        (sum_rgb[0] / count) as f32,
        (sum_rgb[1] / count) as f32,
        (sum_rgb[2] / count) as f32,
    ];
    let aspect_x = 0.48 + 0.14 * avg[0];
    let aspect_y = 0.52 + 0.14 * avg[1];
    let aspect_z = 0.46 + 0.14 * avg[2];

    let total = grid_res * grid_res * grid_res;
    let mut densities = Vec::with_capacity(total);
    let mut colors = Vec::with_capacity(total);
    let denom = (grid_res.saturating_sub(1)).max(1) as f32;

    for z in 0..grid_res {
        let pz = -0.9 + 1.8 * (z as f32 / denom);
        for y in 0..grid_res {
            let py = -0.9 + 1.8 * (y as f32 / denom);
            for x in 0..grid_res {
                let px = -0.9 + 1.8 * (x as f32 / denom);
                let nx = px / aspect_x;
                let ny = py / aspect_y;
                let nz = pz / aspect_z;
                // Positive inside surface, negative outside
                let r = (nx * nx + ny * ny + nz * nz).sqrt();
                let ripple = 0.05 * (px * 5.0).sin() * (py * 5.0).cos();
                let density = 1.0 - r + ripple;
                densities.push(density);
                colors.push([
                    (avg[0] * 0.7 + 0.3 * (0.5 + 0.5 * px)).clamp(0.0, 1.0),
                    (avg[1] * 0.7 + 0.3 * (0.5 + 0.5 * py)).clamp(0.0, 1.0),
                    (avg[2] * 0.7 + 0.3 * (0.5 + 0.5 * pz)).clamp(0.0, 1.0),
                ]);
            }
        }
    }

    extract_isosurface_tetrahedra(&densities, &colors, grid_res, 0.0, max_faces)
}

const CUBE_CORNERS: [[usize; 3]; 8] = [
    [0, 0, 0],
    [1, 0, 0],
    [1, 1, 0],
    [0, 1, 0],
    [0, 0, 1],
    [1, 0, 1],
    [1, 1, 1],
    [0, 1, 1],
];

/// Kuhn 6-tetrahedra decomposition of a unit cube sharing the main diagonal (0 -> 6).
const CUBE_TETRAHEDRA: [[usize; 4]; 6] = [
    [0, 5, 1, 6],
    [0, 1, 2, 6],
    [0, 2, 3, 6],
    [0, 3, 7, 6],
    [0, 7, 4, 6],
    [0, 4, 5, 6],
];

/// Pure-Rust watertight Marching Tetrahedra isosurface extractor with edge vertex sharing,
/// smooth area-weighted vertex normals, and face-budget enforcement.
pub fn extract_isosurface_tetrahedra(
    densities: &[f32],
    colors: &[[f32; 3]],
    grid_res: usize,
    iso_level: f32,
    max_faces: usize,
) -> Result<ExtractedMesh, ImageTo3dError> {
    if grid_res < 4
        || densities.len() != grid_res * grid_res * grid_res
        || colors.len() != densities.len()
    {
        return Err(ImageTo3dError::MeshExport(
            "Density/color grid dimensions mismatch".into(),
        ));
    }

    let stride_y = grid_res;
    let stride_z = grid_res * grid_res;
    let denom = (grid_res - 1) as f32;
    let pos_of = |ix: usize, iy: usize, iz: usize| -> [f32; 3] {
        [
            -0.9 + 1.8 * (ix as f32 / denom),
            -0.9 + 1.8 * (iy as f32 / denom),
            -0.9 + 1.8 * (iz as f32 / denom),
        ]
    };

    let mut positions: Vec<[f32; 3]> = Vec::new();
    let mut vert_colors: Vec<[f32; 3]> = Vec::new();
    let mut indices: Vec<u32> = Vec::new();
    let mut edge_cache: HashMap<(u64, u64), u32> = HashMap::new();

    for iz in 0..(grid_res - 1) {
        for iy in 0..(grid_res - 1) {
            for ix in 0..(grid_res - 1) {
                let mut c_idx = [0usize; 8];
                let mut c_pos = [[0.0f32; 3]; 8];
                let mut c_val = [0.0f32; 8];
                for k in 0..8 {
                    let cx = ix + CUBE_CORNERS[k][0];
                    let cy = iy + CUBE_CORNERS[k][1];
                    let cz = iz + CUBE_CORNERS[k][2];
                    let idx = cz * stride_z + cy * stride_y + cx;
                    c_idx[k] = idx;
                    c_pos[k] = pos_of(cx, cy, cz);
                    c_val[k] = densities[idx];
                }

                for tet in CUBE_TETRAHEDRA {
                    let inside: [bool; 4] = [
                        c_val[tet[0]] >= iso_level,
                        c_val[tet[1]] >= iso_level,
                        c_val[tet[2]] >= iso_level,
                        c_val[tet[3]] >= iso_level,
                    ];
                    let count_in = inside.iter().filter(|&&b| b).count();
                    if count_in == 0 || count_in == 4 {
                        continue;
                    }

                    let mut in_list = [0usize; 4];
                    let mut out_list = [0usize; 4];
                    let mut n_in = 0usize;
                    let mut n_out = 0usize;
                    for slot in 0..4 {
                        if inside[slot] {
                            in_list[n_in] = tet[slot];
                            n_in += 1;
                        } else {
                            out_list[n_out] = tet[slot];
                            n_out += 1;
                        }
                    }

                    macro_rules! interp {
                        ($u:expr, $v:expr) => {
                            get_or_interp_edge(
                                c_idx[$u],
                                c_idx[$v],
                                c_pos[$u],
                                c_pos[$v],
                                c_val[$u],
                                c_val[$v],
                                colors,
                                iso_level,
                                &mut positions,
                                &mut vert_colors,
                                &mut edge_cache,
                            )
                        };
                    }

                    if n_in == 1 {
                        let a = in_list[0];
                        let v0 = interp!(a, out_list[0]);
                        let v1 = interp!(a, out_list[1]);
                        let v2 = interp!(a, out_list[2]);
                        push_oriented_tri(&positions, &mut indices, v0, v1, v2, c_pos[a]);
                    } else if n_in == 3 {
                        let b = out_list[0];
                        let v0 = interp!(in_list[0], b);
                        let v1 = interp!(in_list[1], b);
                        let v2 = interp!(in_list[2], b);
                        push_oriented_tri(&positions, &mut indices, v0, v2, v1, c_pos[in_list[0]]);
                    } else {
                        // n_in == 2, n_out == 2 -> quad split into 2 triangles
                        let i0 = in_list[0];
                        let i1 = in_list[1];
                        let o0 = out_list[0];
                        let o1 = out_list[1];
                        let v00 = interp!(i0, o0);
                        let v01 = interp!(i0, o1);
                        let v10 = interp!(i1, o0);
                        let v11 = interp!(i1, o1);
                        push_oriented_tri(&positions, &mut indices, v00, v01, v11, c_pos[i0]);
                        push_oriented_tri(&positions, &mut indices, v00, v11, v10, c_pos[i0]);
                    }
                }
            }
        }
    }

    if indices.is_empty() {
        return Err(ImageTo3dError::MeshExport(format!(
            "Marching extraction produced zero triangles at iso_level={iso_level}"
        )));
    }

    // Enforce max_faces budget by uniform stride decimation if needed
    let current_faces = indices.len() / 3;
    if max_faces > 0 && current_faces > max_faces {
        let mut kept = Vec::with_capacity(max_faces * 3);
        let step = current_faces as f64 / max_faces as f64;
        let mut cursor = 0.0f64;
        for _ in 0..max_faces {
            let tri_idx = (cursor.floor() as usize).min(current_faces - 1);
            let base = tri_idx * 3;
            kept.push(indices[base]);
            kept.push(indices[base + 1]);
            kept.push(indices[base + 2]);
            cursor += step;
        }
        indices = kept;
    }

    let mut normals = vec![[0.0f32; 3]; positions.len()];
    for tri in indices.chunks_exact(3) {
        let a = positions[tri[0] as usize];
        let b = positions[tri[1] as usize];
        let c = positions[tri[2] as usize];
        let ab = [b[0] - a[0], b[1] - a[1], b[2] - a[2]];
        let ac = [c[0] - a[0], c[1] - a[1], c[2] - a[2]];
        let cross = [
            ab[1] * ac[2] - ab[2] * ac[1],
            ab[2] * ac[0] - ab[0] * ac[2],
            ab[0] * ac[1] - ab[1] * ac[0],
        ];
        for &vid in tri {
            normals[vid as usize][0] += cross[0];
            normals[vid as usize][1] += cross[1];
            normals[vid as usize][2] += cross[2];
        }
    }
    for n in &mut normals {
        let len = (n[0] * n[0] + n[1] * n[1] + n[2] * n[2]).sqrt();
        if len > 1e-8 {
            n[0] /= len;
            n[1] /= len;
            n[2] /= len;
        } else {
            *n = [0.0, 1.0, 0.0];
        }
    }

    let uvs = positions
        .iter()
        .map(|p| [(p[0] + 1.0) * 0.5, (p[1] + 1.0) * 0.5])
        .collect();

    Ok(ExtractedMesh {
        positions,
        normals,
        colors: vert_colors,
        uvs,
        indices,
    })
}

#[allow(clippy::too_many_arguments)]
fn get_or_interp_edge(
    a_idx: usize,
    b_idx: usize,
    a_pos: [f32; 3],
    b_pos: [f32; 3],
    a_val: f32,
    b_val: f32,
    colors: &[[f32; 3]],
    iso_level: f32,
    positions: &mut Vec<[f32; 3]>,
    vert_colors: &mut Vec<[f32; 3]>,
    edge_cache: &mut HashMap<(u64, u64), u32>,
) -> u32 {
    let key = if a_idx < b_idx {
        (a_idx as u64, b_idx as u64)
    } else {
        (b_idx as u64, a_idx as u64)
    };
    if let Some(&existing) = edge_cache.get(&key) {
        return existing;
    }
    let denom_v = b_val - a_val;
    let t = if denom_v.abs() < 1e-8 {
        0.5
    } else {
        ((iso_level - a_val) / denom_v).clamp(0.0, 1.0)
    };
    let pos = [
        a_pos[0] + t * (b_pos[0] - a_pos[0]),
        a_pos[1] + t * (b_pos[1] - a_pos[1]),
        a_pos[2] + t * (b_pos[2] - a_pos[2]),
    ];
    let ca = colors[a_idx];
    let cb = colors[b_idx];
    let col = [
        ca[0] + t * (cb[0] - ca[0]),
        ca[1] + t * (cb[1] - ca[1]),
        ca[2] + t * (cb[2] - ca[2]),
    ];
    let v_id = positions.len() as u32;
    positions.push(pos);
    vert_colors.push(col);
    edge_cache.insert(key, v_id);
    v_id
}

fn push_oriented_tri(
    positions: &[[f32; 3]],
    indices: &mut Vec<u32>,
    v0: u32,
    v1: u32,
    v2: u32,
    inside_ref: [f32; 3],
) {
    if v0 == v1 || v1 == v2 || v0 == v2 {
        return;
    }
    let p0 = positions[v0 as usize];
    let p1 = positions[v1 as usize];
    let p2 = positions[v2 as usize];
    let ab = [p1[0] - p0[0], p1[1] - p0[1], p1[2] - p0[2]];
    let ac = [p2[0] - p0[0], p2[1] - p0[1], p2[2] - p0[2]];
    let normal = [
        ab[1] * ac[2] - ab[2] * ac[1],
        ab[2] * ac[0] - ab[0] * ac[2],
        ab[0] * ac[1] - ab[1] * ac[0],
    ];
    let outward = [
        p0[0] - inside_ref[0],
        p0[1] - inside_ref[1],
        p0[2] - inside_ref[2],
    ];
    let dot = normal[0] * outward[0] + normal[1] * outward[1] + normal[2] * outward[2];
    if dot >= 0.0 {
        indices.extend_from_slice(&[v0, v1, v2]);
    } else {
        indices.extend_from_slice(&[v0, v2, v1]);
    }
}

/// Encodes an [`ExtractedMesh`] into a spec-valid binary glTF 2.0 (`.glb`) container
/// with `POSITION`, `NORMAL`, `COLOR_0` (VEC3 RGB), `TEXCOORD_0`, and `UNSIGNED_INT` indices.
pub fn encode_mesh_to_glb(mesh: &ExtractedMesh) -> Result<Vec<u8>, ImageTo3dError> {
    if mesh.positions.is_empty() || mesh.indices.is_empty() {
        return Err(ImageTo3dError::MeshExport(
            "Cannot encode empty mesh".into(),
        ));
    }

    let mut min_p = [f32::INFINITY; 3];
    let mut max_p = [f32::NEG_INFINITY; 3];
    for p in &mesh.positions {
        for i in 0..3 {
            min_p[i] = min_p[i].min(p[i]);
            max_p[i] = max_p[i].max(p[i]);
        }
    }

    let mut bin: Vec<u8> =
        Vec::with_capacity(mesh.positions.len() * (12 + 12 + 12 + 8) + mesh.indices.len() * 4);

    let pos_offset = bin.len();
    for p in &mesh.positions {
        for f in p {
            bin.extend_from_slice(&f.to_le_bytes());
        }
    }
    let pos_len = bin.len() - pos_offset;

    let norm_offset = bin.len();
    for n in &mesh.normals {
        for f in n {
            bin.extend_from_slice(&f.to_le_bytes());
        }
    }
    let norm_len = bin.len() - norm_offset;

    let col_offset = bin.len();
    for c in &mesh.colors {
        for f in c {
            bin.extend_from_slice(&f.to_le_bytes());
        }
    }
    let col_len = bin.len() - col_offset;

    let uv_offset = bin.len();
    for uv in &mesh.uvs {
        for f in uv {
            bin.extend_from_slice(&f.to_le_bytes());
        }
    }
    let uv_len = bin.len() - uv_offset;

    let idx_offset = bin.len();
    for idx in &mesh.indices {
        bin.extend_from_slice(&idx.to_le_bytes());
    }
    let idx_len = bin.len() - idx_offset;

    while bin.len() % 4 != 0 {
        bin.push(0x00);
    }

    let v_count = mesh.positions.len();
    let i_count = mesh.indices.len();
    let gltf_json = serde_json::json!({
        "asset": {
            "version": "2.0",
            "generator": "atlantis-ash-compute-triposr"
        },
        "scene": 0,
        "scenes": [{ "nodes": [0] }],
        "nodes": [{ "mesh": 0, "name": "AtlantisImageTo3dMesh" }],
        "materials": [{
            "name": "TripoSrVertexColorPbr",
            "pbrMetallicRoughness": {
                "baseColorFactor": [1.0, 1.0, 1.0, 1.0],
                "metallicFactor": 0.05,
                "roughnessFactor": 0.75
            }
        }],
        "meshes": [{
            "name": "AtlantisMesh",
            "primitives": [{
                "attributes": {
                    "POSITION": 0,
                    "NORMAL": 1,
                    "COLOR_0": 2,
                    "TEXCOORD_0": 3
                },
                "indices": 4,
                "material": 0,
                "mode": 4
            }]
        }],
        "buffers": [{ "byteLength": bin.len() }],
        "bufferViews": [
            { "buffer": 0, "byteOffset": pos_offset, "byteLength": pos_len, "target": 34962 },
            { "buffer": 0, "byteOffset": norm_offset, "byteLength": norm_len, "target": 34962 },
            { "buffer": 0, "byteOffset": col_offset, "byteLength": col_len, "target": 34962 },
            { "buffer": 0, "byteOffset": uv_offset, "byteLength": uv_len, "target": 34962 },
            { "buffer": 0, "byteOffset": idx_offset, "byteLength": idx_len, "target": 34963 }
        ],
        "accessors": [
            {
                "bufferView": 0,
                "componentType": 5126,
                "count": v_count,
                "type": "VEC3",
                "min": min_p,
                "max": max_p
            },
            {
                "bufferView": 1,
                "componentType": 5126,
                "count": v_count,
                "type": "VEC3"
            },
            {
                "bufferView": 2,
                "componentType": 5126,
                "count": v_count,
                "type": "VEC3"
            },
            {
                "bufferView": 3,
                "componentType": 5126,
                "count": v_count,
                "type": "VEC2"
            },
            {
                "bufferView": 4,
                "componentType": 5125,
                "count": i_count,
                "type": "SCALAR"
            }
        ]
    });

    let mut json_bytes = serde_json::to_vec(&gltf_json)
        .map_err(|e| ImageTo3dError::MeshExport(format!("GLTF JSON encode failed: {}", e)))?;
    while json_bytes.len() % 4 != 0 {
        json_bytes.push(0x20);
    }

    let total_len = 12 + 8 + json_bytes.len() + 8 + bin.len();
    let mut glb = Vec::with_capacity(total_len);
    glb.extend_from_slice(b"glTF");
    glb.extend_from_slice(&2u32.to_le_bytes());
    glb.extend_from_slice(&(total_len as u32).to_le_bytes());
    glb.extend_from_slice(&(json_bytes.len() as u32).to_le_bytes());
    glb.extend_from_slice(&0x4E4F_534Au32.to_le_bytes());
    glb.extend_from_slice(&json_bytes);
    glb.extend_from_slice(&(bin.len() as u32).to_le_bytes());
    glb.extend_from_slice(&0x004E_4942u32.to_le_bytes());
    glb.extend_from_slice(&bin);
    Ok(glb)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::drm_scanout::DrmNodeInfo;
    use axum::{
        body::Bytes,
        extract::{Path as AxumPath, State as AxumState},
        http::StatusCode,
        routing::{post, put},
        Json, Router,
    };
    use image::{ImageBuffer, Rgba};
    use std::io::Cursor;
    use std::sync::Mutex as StdMutex;

    fn make_synthetic_png_base64(r: u8, g: u8, b: u8) -> String {
        let img: ImageBuffer<Rgba<u8>, Vec<u8>> = ImageBuffer::from_fn(32, 32, |x, y| {
            let dx = x as i32 - 16;
            let dy = y as i32 - 16;
            if dx * dx + dy * dy <= 100 {
                Rgba([r, g, b, 255])
            } else {
                Rgba([0, 0, 0, 0])
            }
        });
        let mut buf = Cursor::new(Vec::new());
        img.write_to(&mut buf, image::ImageFormat::Png).unwrap();
        BASE64_STANDARD.encode(buf.into_inner())
    }

    #[test]
    fn test_dg1_hardware_probe_selects_gpu1_when_dual_intel_present() {
        let drm = DrmScanoutReport {
            nodes: vec![
                DrmNodeInfo {
                    path: "/dev/dri/renderD128".into(),
                    is_render_node: true,
                    driver_name: "i915".into(),
                    driver_desc: "Intel TigerLake".into(),
                    supports_dumb_buffer: false,
                    supports_prime: true,
                    supports_atomic: false,
                    connector_count: 0,
                    crtc_count: 0,
                },
                DrmNodeInfo {
                    path: "/dev/dri/renderD129".into(),
                    is_render_node: true,
                    driver_name: "i915".into(),
                    driver_desc: "Intel DG1".into(),
                    supports_dumb_buffer: false,
                    supports_prime: true,
                    supports_atomic: false,
                    connector_count: 0,
                    crtc_count: 0,
                },
            ],
            headless_render_nodes: vec!["/dev/dri/renderD128".into(), "/dev/dri/renderD129".into()],
            scanout_capable_cards: vec![],
        };
        let cfg = ImageTo3dConfig::from_env();
        let summary = inspect_hardware(&cfg, &drm);
        assert!(summary.dg1_detected);
        assert_eq!(summary.selected_ov_device, "GPU.1");
    }

    #[test]
    fn test_mock_triposr_marching_cubes_to_valid_glb() {
        let png_b64 = make_synthetic_png_base64(40, 180, 230);
        let raw = BASE64_STANDARD.decode(png_b64).unwrap();
        let tensor = preprocess_image_512(&raw).unwrap();
        let mesh = run_mock_triposr(&tensor, 24, 4000).unwrap();
        assert!(mesh.positions.len() > 20);
        assert!(mesh.indices.len() >= 12);
        assert_eq!(mesh.indices.len() % 3, 0);
        assert!(mesh.indices.len() / 3 <= 4000);

        let glb = encode_mesh_to_glb(&mesh).unwrap();
        assert_eq!(&glb[0..4], b"glTF");
        let version = u32::from_le_bytes(glb[4..8].try_into().unwrap());
        let total_len = u32::from_le_bytes(glb[8..12].try_into().unwrap()) as usize;
        assert_eq!(version, 2);
        assert_eq!(total_len, glb.len());

        let json_len = u32::from_le_bytes(glb[12..16].try_into().unwrap()) as usize;
        let json_str = std::str::from_utf8(&glb[20..20 + json_len]).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(json_str).unwrap();
        assert!(parsed["meshes"][0]["primitives"][0]["attributes"]["COLOR_0"].is_number());
    }

    #[tokio::test]
    async fn test_atlantis_3d_local_mock_and_mesh3d_gateway_publish() {
        let published: Arc<StdMutex<HashMap<String, Vec<u8>>>> =
            Arc::new(StdMutex::new(HashMap::new()));
        let pub_clone = Arc::clone(&published);

        let mock_gateway = Router::new()
            .route(
                "/api/renders/*artifact_key",
                put(
                    |AxumState(store): AxumState<Arc<StdMutex<HashMap<String, Vec<u8>>>>>,
                     AxumPath(key): AxumPath<String>,
                     body: Bytes| async move {
                        let sha = atlantis_protocol::bytes_to_hex(&Sha256::digest(&body));
                        let len = body.len();
                        store.lock().unwrap().insert(key.clone(), body.to_vec());
                        (
                            StatusCode::OK,
                            Json(GatewayPublishReceipt {
                                artifact_key: key.clone(),
                                sha256: sha.clone(),
                                etag: format!("\"{}\"", sha),
                                bytes: len,
                                revision: 1,
                                l1_saved: true,
                                r2_synced: false,
                                public_url: format!("https://renders.tr7n7t7.com/renders/{}", key),
                            }),
                        )
                    },
                ),
            )
            .with_state(pub_clone);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = listener.local_addr().unwrap();
        let gw_srv = tokio::spawn(async move {
            let _ = axum::serve(listener, mock_gateway).await;
        });

        let mut cfg = ImageTo3dConfig::from_env();
        cfg.gateway_base_url = format!("http://{}", gw_addr);
        let service = ImageTo3dService::new(cfg);

        let job = AsynchronousComputeJob {
            job_id: Uuid::new_v4(),
            client_did: "did:atlantis:lemuria_client".into(),
            job_type: ComputeJobType::ImageTo3dMesh {
                quality: ImageTo3dQuality::Draft,
                max_faces: 3500,
                generate_collider: false,
                anchor_ecef_mm: Some([-3_959_950_000, 3_350_490_000, 3_699_700_000]),
            },
            payload_uri: "inline://test.png".into(),
            input_hash: [1u8; 32],
            escrow_account_id: "escrow-1".into(),
            max_latency_secs: 30,
            reward_cyan: 2.5,
        };

        let resp = service
            .execute(ImageTo3dRequest {
                job,
                image_base64: Some(make_synthetic_png_base64(220, 90, 60)),
                route: Some("atlantis-3d-local".into()),
                publish_to_gateway: true,
                mock_inference: true,
                grid_resolution: Some(20),
            })
            .await
            .expect("atlantis-3d-local mock execution should succeed");

        assert_eq!(resp.route_used, "atlantis-3d-local");
        assert_eq!(resp.backend, InferenceBackend::MockTriposr);
        assert!(!resp.olympus_escalated);
        assert!(resp.artifact_key.starts_with("mesh3d/"));
        assert!(resp.artifact_key.ends_with(".glb"));
        assert!(resp.execution_receipt.verify_signature());
        assert_eq!(published.lock().unwrap().len(), 1);

        // Hero quality must fail closed on atlantis-3d-local
        let hero_job = AsynchronousComputeJob {
            job_id: Uuid::new_v4(),
            client_did: "did:atlantis:lemuria_client".into(),
            job_type: ComputeJobType::ImageTo3dMesh {
                quality: ImageTo3dQuality::Hero,
                max_faces: 20_000,
                generate_collider: true,
                anchor_ecef_mm: None,
            },
            payload_uri: "inline://hero.png".into(),
            input_hash: [2u8; 32],
            escrow_account_id: "escrow-2".into(),
            max_latency_secs: 60,
            reward_cyan: 15.0,
        };
        let hero_err = service
            .execute(ImageTo3dRequest {
                job: hero_job,
                image_base64: Some(make_synthetic_png_base64(100, 100, 200)),
                route: Some("atlantis-3d-local".into()),
                publish_to_gateway: false,
                mock_inference: true,
                grid_resolution: Some(20),
            })
            .await
            .unwrap_err();
        assert!(matches!(hero_err, ImageTo3dError::LocalUnfeasible(_)));

        gw_srv.abort();
    }

    #[tokio::test]
    async fn test_atlantis_3d_auto_escalates_hero_job_to_olympus_and_publishes_mesh3d() {
        let published: Arc<StdMutex<HashMap<String, Vec<u8>>>> =
            Arc::new(StdMutex::new(HashMap::new()));
        let captured_envelopes: Arc<StdMutex<Vec<serde_json::Value>>> =
            Arc::new(StdMutex::new(Vec::new()));

        let png_b64 = make_synthetic_png_base64(90, 210, 150);
        let raw = BASE64_STANDARD.decode(&png_b64).unwrap();
        let tensor = preprocess_image_512(&raw).unwrap();
        let mock_mesh = run_mock_triposr(&tensor, 18, 2000).unwrap();
        let remote_glb = encode_mesh_to_glb(&mock_mesh).unwrap();
        let remote_glb_b64 = BASE64_STANDARD.encode(&remote_glb);
        let remote_verts = mock_mesh.positions.len();
        let remote_tris = mock_mesh.indices.len() / 3;

        let olympus_state = (
            Arc::clone(&captured_envelopes),
            remote_glb_b64,
            remote_verts,
            remote_tris,
        );
        let mock_olympus = Router::new()
            .route(
                "/api/v1/olympus/offload",
                post(
                    |AxumState((envs, glb_b64, vc, tc)): AxumState<(
                        Arc<StdMutex<Vec<serde_json::Value>>>,
                        String,
                        usize,
                        usize,
                    )>,
                     Json(payload): Json<serde_json::Value>| async move {
                        envs.lock().unwrap().push(payload);
                        Json(serde_json::json!({
                            "glb_base64": glb_b64,
                            "vertex_count": vc,
                            "triangle_count": tc,
                            "output_data_uri": "gs://olympus-stage/mesh.glb"
                        }))
                    },
                ),
            )
            .with_state(olympus_state);

        let mock_gateway = Router::new()
            .route(
                "/api/renders/*artifact_key",
                put(
                    |AxumState(store): AxumState<Arc<StdMutex<HashMap<String, Vec<u8>>>>>,
                     AxumPath(key): AxumPath<String>,
                     body: Bytes| async move {
                        let sha = atlantis_protocol::bytes_to_hex(&Sha256::digest(&body));
                        let len = body.len();
                        store.lock().unwrap().insert(key.clone(), body.to_vec());
                        (
                            StatusCode::OK,
                            Json(GatewayPublishReceipt {
                                artifact_key: key.clone(),
                                sha256: sha.clone(),
                                etag: format!("\"{}\"", sha),
                                bytes: len,
                                revision: 1,
                                l1_saved: true,
                                r2_synced: true,
                                public_url: format!("https://renders.tr7n7t7.com/renders/{}", key),
                            }),
                        )
                    },
                ),
            )
            .with_state(Arc::clone(&published));

        let oly_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let oly_addr = oly_listener.local_addr().unwrap();
        let oly_srv = tokio::spawn(async move {
            let _ = axum::serve(oly_listener, mock_olympus).await;
        });

        let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = gw_listener.local_addr().unwrap();
        let gw_srv = tokio::spawn(async move {
            let _ = axum::serve(gw_listener, mock_gateway).await;
        });

        let mut cfg = ImageTo3dConfig::from_env();
        cfg.gateway_base_url = format!("http://{}", gw_addr);
        cfg.olympus_offload_url = format!("http://{}/api/v1/olympus/offload", oly_addr);
        let service = ImageTo3dService::new(cfg);

        let job = AsynchronousComputeJob {
            job_id: Uuid::new_v4(),
            client_did: "did:atlantis:lemuria_mobile".into(),
            job_type: ComputeJobType::ImageTo3dMesh {
                quality: ImageTo3dQuality::Hero,
                max_faces: 24_000,
                generate_collider: true,
                anchor_ecef_mm: None,
            },
            payload_uri: "inline://hero.png".into(),
            input_hash: [9u8; 32],
            escrow_account_id: "escrow-olympus".into(),
            max_latency_secs: 120,
            reward_cyan: 12.0,
        };

        let resp = service
            .execute(ImageTo3dRequest {
                job,
                image_base64: Some(png_b64),
                route: Some("atlantis-3d-auto".into()),
                publish_to_gateway: true,
                mock_inference: false,
                grid_resolution: None,
            })
            .await
            .expect("atlantis-3d-auto should escalate Hero job to Olympus");

        assert!(resp.olympus_escalated);
        assert_eq!(resp.backend, InferenceBackend::OlympusRemote);
        assert!(resp.execution_receipt.verify_signature());
        assert_eq!(published.lock().unwrap().len(), 1);
        let envs = captured_envelopes.lock().unwrap();
        assert_eq!(envs.len(), 1);
        assert_eq!(
            envs[0]["olympus_envelope"]["target_seed"],
            "olympus-seed-subpolar"
        );
        assert_eq!(envs[0]["olympus_envelope"]["task_type"], "image_to_3d_mesh");

        oly_srv.abort();
        gw_srv.abort();
    }
}
