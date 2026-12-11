//! Reconnect home network action (OFF-168).
//!
//! Local agent / `kuroshio-actuator` surface for restoring Club Home Wi-Fi and the
//! interim `kuroshio0` mesh overlay after DHCP rotation or partition:
//!
//! 1. Inspect link health (`nmcli` / iface state — mockable).
//! 2. Pull latest Wi-Fi profiles from the local vault (in-process or loopback API).
//! 3. Apply preferred SSID via nmcli (dry-run by default in tests).
//! 4. Trigger mesh reconnect against the existing OFF-167 bridge (**does not**
//!    reinvent mesh config generation).
//!
//! **Security:** raw PSKs never appear in `Debug`, logs, or the public report.
//! Bluetooth partition transport lives in `kuroshio_pi_link` (OFF-169) and feeds
//! the same vault Wi-Fi / nmcli apply paths — this module is not reworked for BT.

use crate::network_vault::WifiProfile;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::process::Command;
use tracing::info;

/// Canonical DistroDirective / actuator action name (snake_case).
pub const ACTION_NAME: &str = "reconnect_home_network";

/// PascalCase alias accepted by the actuator dispatch surface.
pub const ACTION_NAME_PASCAL: &str = "ReconnectHomeNetwork";

/// Overlay iface from OFF-167 — reconnect only; do not regenerate configs here.
pub const MESH_IFACE: &str = "kuroshio0";

/// Olympus rendezvous host on the interim overlay.
pub const MESH_HUB_ADDR: &str = "10.77.0.1";

/// Returns true when `action` names this reconnect directive.
pub fn is_reconnect_action(action: &str) -> bool {
    let t = action.trim();
    t.eq_ignore_ascii_case(ACTION_NAME) || t.eq_ignore_ascii_case(ACTION_NAME_PASCAL)
}

/// Request body for `POST /api/network/reconnect-home` (and actuator params).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconnectRequest {
    /// When true (default), plan nmcli / mesh steps without mutating the host.
    #[serde(default = "default_dry_run")]
    pub dry_run: bool,
    /// Optional preferred SSID; otherwise the first vault Wi-Fi profile is used.
    #[serde(default)]
    pub ssid: Option<String>,
    /// Wi-Fi device name for nmcli (default `wlan0`).
    #[serde(default = "default_wifi_device")]
    pub wifi_device: String,
}

fn default_dry_run() -> bool {
    true
}

fn default_wifi_device() -> String {
    "wlan0".into()
}

impl Default for ReconnectRequest {
    fn default() -> Self {
        Self {
            dry_run: true,
            ssid: None,
            wifi_device: default_wifi_device(),
        }
    }
}

/// Secret-free snapshot of local link posture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkHealth {
    pub wifi_device: String,
    pub wifi_connected: bool,
    pub wifi_ssid: Option<String>,
    pub mesh_iface_up: bool,
    pub mesh_hub_reachable: bool,
    pub notes: Vec<String>,
}

/// One planned or executed step (never contains a PSK).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconnectStep {
    pub stage: String,
    pub detail: String,
    pub ok: bool,
}

/// Public result returned to agents / actuator (PSK-free).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconnectReport {
    pub action: String,
    pub status: String,
    pub dry_run: bool,
    pub selected_ssid: Option<String>,
    pub wifi_profile_count: usize,
    pub link_before: LinkHealth,
    pub link_after: Option<LinkHealth>,
    pub steps: Vec<ReconnectStep>,
}

/// Backend for NetworkManager / nmcli operations (live or mocked).
pub trait NmcliBackend {
    fn inspect_wifi(&self, device: &str) -> LinkWifiSnapshot;
    /// Apply a Wi-Fi profile. Implementations must **not** log `psk`.
    fn apply_wifi(
        &self,
        device: &str,
        ssid: &str,
        psk: &str,
        dry_run: bool,
    ) -> Result<ReconnectStep, String>;
}

/// Mesh overlay reconnect backend (uses existing OFF-167 iface; no config rewrite).
pub trait MeshBackend {
    fn inspect_mesh(&self) -> LinkMeshSnapshot;
    fn reconnect_mesh(&self, dry_run: bool) -> Result<ReconnectStep, String>;
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LinkWifiSnapshot {
    pub connected: bool,
    pub ssid: Option<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LinkMeshSnapshot {
    pub iface_up: bool,
    pub hub_reachable: bool,
    pub notes: Vec<String>,
}

/// Credentials pulled from the vault for apply — `Debug` redacts the PSK.
#[derive(Clone)]
pub struct WifiCred {
    pub ssid: String,
    pub psk: String,
    pub masked_psk: String,
}

impl fmt::Debug for WifiCred {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WifiCred")
            .field("ssid", &self.ssid)
            .field("psk", &"<redacted>")
            .field("masked_psk", &self.masked_psk)
            .finish()
    }
}

impl From<&WifiProfile> for WifiCred {
    fn from(p: &WifiProfile) -> Self {
        Self {
            ssid: p.ssid.clone(),
            psk: p.psk.clone(),
            masked_psk: p.masked_psk.clone(),
        }
    }
}

/// Select the profile to apply (preferred SSID, else first sorted vault entry).
pub fn select_wifi_profile<'a>(
    profiles: &'a [WifiCred],
    preferred_ssid: Option<&str>,
) -> Result<&'a WifiCred, String> {
    if profiles.is_empty() {
        return Err("no wifi profiles in local vault".into());
    }
    if let Some(want) = preferred_ssid.map(str::trim).filter(|s| !s.is_empty()) {
        return profiles
            .iter()
            .find(|p| p.ssid == want)
            .ok_or_else(|| format!("ssid '{want}' not found in vault wifi profiles"));
    }
    Ok(&profiles[0])
}

fn compose_link_health(device: &str, wifi: LinkWifiSnapshot, mesh: LinkMeshSnapshot) -> LinkHealth {
    let mut notes = wifi.notes;
    notes.extend(mesh.notes);
    LinkHealth {
        wifi_device: device.to_string(),
        wifi_connected: wifi.connected,
        wifi_ssid: wifi.ssid,
        mesh_iface_up: mesh.iface_up,
        mesh_hub_reachable: mesh.hub_reachable,
        notes,
    }
}

/// Core reconnect pipeline used by home_node HTTP and (via HTTP) kuroshio-actuator.
pub fn run_reconnect(
    profiles: &[WifiCred],
    req: &ReconnectRequest,
    nmcli: &dyn NmcliBackend,
    mesh: &dyn MeshBackend,
) -> ReconnectReport {
    let wifi_before = nmcli.inspect_wifi(&req.wifi_device);
    let mesh_before = mesh.inspect_mesh();
    let link_before = compose_link_health(&req.wifi_device, wifi_before, mesh_before);

    // Metadata only — never log raw PSKs.
    info!(
        action = ACTION_NAME,
        dry_run = req.dry_run,
        wifi_profile_count = profiles.len(),
        preferred_ssid = req.ssid.as_deref().unwrap_or(""),
        wifi_connected = link_before.wifi_connected,
        mesh_iface_up = link_before.mesh_iface_up,
        "reconnect_home_network starting"
    );

    let mut steps = Vec::new();
    steps.push(ReconnectStep {
        stage: "inspect".into(),
        detail: format!(
            "wifi_connected={} mesh_up={} hub={}",
            link_before.wifi_connected, link_before.mesh_iface_up, link_before.mesh_hub_reachable
        ),
        ok: true,
    });

    let selected = match select_wifi_profile(profiles, req.ssid.as_deref()) {
        Ok(p) => p,
        Err(e) => {
            steps.push(ReconnectStep {
                stage: "vault".into(),
                detail: e.clone(),
                ok: false,
            });
            return ReconnectReport {
                action: ACTION_NAME.into(),
                status: "FAILED".into(),
                dry_run: req.dry_run,
                selected_ssid: None,
                wifi_profile_count: profiles.len(),
                link_before,
                link_after: None,
                steps,
            };
        }
    };

    steps.push(ReconnectStep {
        stage: "vault".into(),
        detail: format!(
            "selected_ssid={} masked_psk={} profiles={}",
            selected.ssid,
            selected.masked_psk,
            profiles.len()
        ),
        ok: true,
    });

    match nmcli.apply_wifi(&req.wifi_device, &selected.ssid, &selected.psk, req.dry_run) {
        Ok(step) => steps.push(step),
        Err(e) => {
            // Ensure error strings cannot echo the PSK.
            let safe = sanitize_error(&e, &selected.psk);
            steps.push(ReconnectStep {
                stage: "nmcli".into(),
                detail: safe.clone(),
                ok: false,
            });
            return ReconnectReport {
                action: ACTION_NAME.into(),
                status: "FAILED".into(),
                dry_run: req.dry_run,
                selected_ssid: Some(selected.ssid.clone()),
                wifi_profile_count: profiles.len(),
                link_before,
                link_after: None,
                steps,
            };
        }
    }

    match mesh.reconnect_mesh(req.dry_run) {
        Ok(step) => steps.push(step),
        Err(e) => {
            steps.push(ReconnectStep {
                stage: "mesh".into(),
                detail: e,
                ok: false,
            });
            return ReconnectReport {
                action: ACTION_NAME.into(),
                status: "FAILED".into(),
                dry_run: req.dry_run,
                selected_ssid: Some(selected.ssid.clone()),
                wifi_profile_count: profiles.len(),
                link_before,
                link_after: None,
                steps,
            };
        }
    }

    let link_after = if req.dry_run {
        None
    } else {
        Some(compose_link_health(
            &req.wifi_device,
            nmcli.inspect_wifi(&req.wifi_device),
            mesh.inspect_mesh(),
        ))
    };

    let status = if req.dry_run {
        "DRY_RUN".to_string()
    } else {
        "EXECUTED".to_string()
    };

    info!(
        action = ACTION_NAME,
        status = %status,
        selected_ssid = %selected.ssid,
        steps = steps.len(),
        "reconnect_home_network finished"
    );

    ReconnectReport {
        action: ACTION_NAME.into(),
        status,
        dry_run: req.dry_run,
        selected_ssid: Some(selected.ssid.clone()),
        wifi_profile_count: profiles.len(),
        link_before,
        link_after,
        steps,
    }
}

fn sanitize_error(msg: &str, psk: &str) -> String {
    if psk.is_empty() {
        return msg.to_string();
    }
    msg.replace(psk, "<redacted>")
}

// -----------------------------------------------------------------------------
// Live / dry-run backends
// -----------------------------------------------------------------------------

/// Records planned nmcli argv without executing (unit tests + default HTTP dry-run).
#[derive(Debug, Default, Clone)]
pub struct DryRunNmcli {
    pub wifi_connected: bool,
    pub current_ssid: Option<String>,
}

impl NmcliBackend for DryRunNmcli {
    fn inspect_wifi(&self, _device: &str) -> LinkWifiSnapshot {
        LinkWifiSnapshot {
            connected: self.wifi_connected,
            ssid: self.current_ssid.clone(),
            notes: vec!["nmcli=dry_run_backend".into()],
        }
    }

    fn apply_wifi(
        &self,
        device: &str,
        ssid: &str,
        _psk: &str,
        dry_run: bool,
    ) -> Result<ReconnectStep, String> {
        // Intentionally ignore `_psk` — never format it into the step detail.
        Ok(ReconnectStep {
            stage: "nmcli".into(),
            detail: format!(
                "planned: nmcli device wifi connect {ssid} ifname {device} (password=<redacted>) dry_run={dry_run}"
            ),
            ok: true,
        })
    }
}

/// Live nmcli backend. Prefer dry-run in CI; live path for operator hosts only.
#[derive(Debug, Default, Clone)]
pub struct LiveNmcli;

impl NmcliBackend for LiveNmcli {
    fn inspect_wifi(&self, device: &str) -> LinkWifiSnapshot {
        let output = Command::new("nmcli")
            .args([
                "-t",
                "-f",
                "GENERAL.STATE,GENERAL.CONNECTION",
                "device",
                "show",
                device,
            ])
            .output();
        match output {
            Ok(out) if out.status.success() => {
                let text = String::from_utf8_lossy(&out.stdout);
                let connected = text.contains("100 (connected)") || text.contains(":connected");
                let ssid = text
                    .lines()
                    .find_map(|l| l.strip_prefix("GENERAL.CONNECTION:"))
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty() && s != "--");
                LinkWifiSnapshot {
                    connected,
                    ssid,
                    notes: vec!["nmcli=live".into()],
                }
            }
            Ok(out) => LinkWifiSnapshot {
                connected: false,
                ssid: None,
                notes: vec![format!(
                    "nmcli inspect failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                )],
            },
            Err(e) => LinkWifiSnapshot {
                connected: false,
                ssid: None,
                notes: vec![format!("nmcli missing/unavailable: {e}")],
            },
        }
    }

    fn apply_wifi(
        &self,
        device: &str,
        ssid: &str,
        psk: &str,
        dry_run: bool,
    ) -> Result<ReconnectStep, String> {
        if dry_run {
            return DryRunNmcli::default().apply_wifi(device, ssid, psk, true);
        }
        let output = Command::new("nmcli")
            .args([
                "device", "wifi", "connect", ssid, "password", psk, "ifname", device,
            ])
            .output()
            .map_err(|e| format!("failed to spawn nmcli: {e}"))?;
        if output.status.success() {
            Ok(ReconnectStep {
                stage: "nmcli".into(),
                detail: format!("connected ssid={ssid} ifname={device}"),
                ok: true,
            })
        } else {
            let err = String::from_utf8_lossy(&output.stderr);
            Err(sanitize_error(err.trim(), psk))
        }
    }
}

/// Mesh reconnect against the existing `kuroshio0` iface (OFF-167). No config rewrite.
#[derive(Debug, Clone)]
pub struct DefaultMeshBackend {
    pub iface_up: bool,
    pub hub_reachable: bool,
}

impl Default for DefaultMeshBackend {
    fn default() -> Self {
        Self {
            iface_up: false,
            hub_reachable: false,
        }
    }
}

impl DefaultMeshBackend {
    /// Best-effort live inspect via `ip` + TCP/ICMP-free hub check using `ip link`.
    pub fn inspect_host() -> Self {
        let iface_up = Command::new("ip")
            .args(["-o", "link", "show", "dev", MESH_IFACE])
            .output()
            .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).contains("UP"))
            .unwrap_or(false);
        // Avoid interactive ping in library code; presence of a route/neigh is enough for posture.
        let hub_reachable = iface_up
            && Command::new("ip")
                .args(["route", "get", MESH_HUB_ADDR])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
        Self {
            iface_up,
            hub_reachable,
        }
    }
}

impl MeshBackend for DefaultMeshBackend {
    fn inspect_mesh(&self) -> LinkMeshSnapshot {
        LinkMeshSnapshot {
            iface_up: self.iface_up,
            hub_reachable: self.hub_reachable,
            notes: vec![format!("mesh_iface={MESH_IFACE} hub={MESH_HUB_ADDR}")],
        }
    }

    fn reconnect_mesh(&self, dry_run: bool) -> Result<ReconnectStep, String> {
        if dry_run {
            return Ok(ReconnectStep {
                stage: "mesh".into(),
                detail: format!(
                    "planned: ip link set {MESH_IFACE} up; re-check hub {MESH_HUB_ADDR} (no config rewrite)"
                ),
                ok: true,
            });
        }
        let down = Command::new("ip")
            .args(["link", "set", MESH_IFACE, "down"])
            .output();
        let up = Command::new("ip")
            .args(["link", "set", MESH_IFACE, "up"])
            .output()
            .map_err(|e| format!("mesh up failed: {e}"))?;
        if !up.status.success() {
            let err = String::from_utf8_lossy(&up.stderr);
            return Err(format!("mesh up failed: {}", err.trim()));
        }
        let _ = down; // best-effort bounce
        Ok(ReconnectStep {
            stage: "mesh".into(),
            detail: format!("bounced {MESH_IFACE}; hub target {MESH_HUB_ADDR}"),
            ok: true,
        })
    }
}

/// Build WifiCred list from vault profiles (PSK stays in memory only).
pub fn creds_from_vault_profiles(profiles: &[WifiProfile]) -> Vec<WifiCred> {
    profiles.iter().map(WifiCred::from).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_creds() -> Vec<WifiCred> {
        vec![
            WifiCred {
                ssid: "ClubHomeMesh".into(),
                psk: "super-secret-psk-do-not-log".into(),
                masked_psk: "su***og".into(),
            },
            WifiCred {
                ssid: "GuestLAN".into(),
                psk: "guest-psk".into(),
                masked_psk: "gu***sk".into(),
            },
        ]
    }

    #[test]
    fn action_name_aliases() {
        assert!(is_reconnect_action("reconnect_home_network"));
        assert!(is_reconnect_action("ReconnectHomeNetwork"));
        assert!(is_reconnect_action("RECONNECT_HOME_NETWORK"));
        assert!(!is_reconnect_action("ReapplyFirewall"));
        assert!(!is_reconnect_action(""));
    }

    #[test]
    fn select_prefers_ssid_else_first() {
        let creds = sample_creds();
        assert_eq!(
            select_wifi_profile(&creds, Some("GuestLAN")).unwrap().ssid,
            "GuestLAN"
        );
        assert_eq!(
            select_wifi_profile(&creds, None).unwrap().ssid,
            "ClubHomeMesh"
        );
        assert!(select_wifi_profile(&creds, Some("Missing")).is_err());
        assert!(select_wifi_profile(&[], None).is_err());
    }

    #[test]
    fn wifi_cred_debug_redacts_psk() {
        let c = &sample_creds()[0];
        let rendered = format!("{c:?}");
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains("super-secret-psk-do-not-log"));
        assert!(rendered.contains("ClubHomeMesh"));
    }

    #[test]
    fn dry_run_pipeline_never_echoes_psk() {
        let creds = sample_creds();
        let req = ReconnectRequest {
            dry_run: true,
            ssid: Some("ClubHomeMesh".into()),
            wifi_device: "wlan0".into(),
        };
        let nmcli = DryRunNmcli {
            wifi_connected: false,
            current_ssid: None,
        };
        let mesh = DefaultMeshBackend::default();
        let report = run_reconnect(&creds, &req, &nmcli, &mesh);
        assert_eq!(report.status, "DRY_RUN");
        assert_eq!(report.selected_ssid.as_deref(), Some("ClubHomeMesh"));
        assert_eq!(report.wifi_profile_count, 2);
        assert!(report.steps.iter().all(|s| s.ok));
        let blob = serde_json::to_string(&report).unwrap();
        assert!(!blob.contains("super-secret-psk-do-not-log"));
        assert!(!blob.contains("guest-psk"));
        assert!(blob.contains("<redacted>") || blob.contains("masked_psk"));
        assert!(blob.contains(MESH_IFACE));
    }

    #[test]
    fn empty_vault_fails_cleanly() {
        let req = ReconnectRequest::default();
        let report = run_reconnect(
            &[],
            &req,
            &DryRunNmcli::default(),
            &DefaultMeshBackend::default(),
        );
        assert_eq!(report.status, "FAILED");
        assert!(report.selected_ssid.is_none());
        assert!(report.steps.iter().any(|s| s.stage == "vault" && !s.ok));
    }

    #[test]
    fn sanitize_strips_psk_from_errors() {
        let psk = "hunter2-secret";
        assert_eq!(
            sanitize_error("nmcli failed: bad password hunter2-secret for ssid", psk),
            "nmcli failed: bad password <redacted> for ssid"
        );
    }

    #[test]
    fn mock_nmcli_failure_is_sanitized() {
        struct Boom;
        impl NmcliBackend for Boom {
            fn inspect_wifi(&self, _: &str) -> LinkWifiSnapshot {
                LinkWifiSnapshot::default()
            }
            fn apply_wifi(
                &self,
                _: &str,
                _: &str,
                psk: &str,
                _: bool,
            ) -> Result<ReconnectStep, String> {
                Err(format!("connect failed using {psk}"))
            }
        }
        let creds = sample_creds();
        let req = ReconnectRequest {
            dry_run: false,
            ssid: None,
            wifi_device: "wlan0".into(),
        };
        let report = run_reconnect(&creds, &req, &Boom, &DefaultMeshBackend::default());
        assert_eq!(report.status, "FAILED");
        let blob = serde_json::to_string(&report).unwrap();
        assert!(!blob.contains("super-secret-psk-do-not-log"));
        assert!(blob.contains("<redacted>"));
    }
}
