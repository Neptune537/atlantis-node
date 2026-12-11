//! Cross-router WireGuard-compatible mesh bridge (OFF-167).
//!
//! Defines the interim `kuroshio0` overlay on `10.77.0.0/24` with Olympus as the
//! rendezvous hub. Generates userspace-compatible `wg-quick` / boringtun configs
//! without creating a live interface (CI-safe). Private keys and PSKs are never
//! logged or included in `Debug` / health payloads.
//!
//! This is an interim IP overlay toward a batman-class Pearl underlay — do not
//! treat WireGuard as the final Kuroshio OS radio story.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Overlay interface name applied by wg-quick / boringtun.
pub const MESH_IFACE: &str = "kuroshio0";

/// Overlay IPv4 subnet (Olympus `.1`, Screen Pi `.59`, Seed Pi `.58`, RF Pi `.147`).
pub const MESH_SUBNET_CIDR: &str = "10.77.0.0/24";

/// Default WireGuard listen / rendezvous UDP port.
pub const MESH_LISTEN_PORT: u16 = 51820;

/// Schema id for serialized mesh roster documents.
pub const MESH_ROSTER_SCHEMA: &str = "kuroshio.mesh_bridge.roster.v1";

/// Fixed host assignments on the overlay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MeshNodeRole {
    /// Rendezvous hub — `10.77.0.1`.
    Olympus,
    /// Screen Pi — `10.77.0.59`.
    ScreenPi,
    /// Seed / Atlantis home Pi — `10.77.0.58`.
    SeedPi,
    /// RF / standby Pi — `10.77.0.147`.
    RfPi,
}

impl MeshNodeRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Olympus => "olympus",
            Self::ScreenPi => "screen_pi",
            Self::SeedPi => "seed_pi",
            Self::RfPi => "rf_pi",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "olympus" | "hub" | "rendezvous" => Some(Self::Olympus),
            "screen_pi" | "screen" | "sebastian" | "zero" => Some(Self::ScreenPi),
            "seed_pi" | "seed" | "atlantis" => Some(Self::SeedPi),
            "rf_pi" | "rf" | "triton" | "standby" => Some(Self::RfPi),
            _ => None,
        }
    }

    pub fn overlay_host(self) -> u8 {
        match self {
            Self::Olympus => 1,
            Self::ScreenPi => 59,
            Self::SeedPi => 58,
            Self::RfPi => 147,
        }
    }

    pub fn overlay_addr(self) -> Ipv4Addr {
        Ipv4Addr::new(10, 77, 0, self.overlay_host())
    }

    pub fn overlay_cidr(self) -> String {
        format!("{}/24", self.overlay_addr())
    }

    pub fn is_rendezvous_hub(self) -> bool {
        matches!(self, Self::Olympus)
    }

    pub fn all() -> &'static [Self] {
        &[Self::Olympus, Self::ScreenPi, Self::SeedPi, Self::RfPi]
    }
}

/// Public peer descriptor — safe to serialize and log (no private material).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshPeerPublic {
    pub role: MeshNodeRole,
    pub node_id: String,
    /// Base64 WireGuard public key (curve25519).
    pub public_key: String,
    /// Optional LAN/WAN endpoint `host:port` for initial rendezvous.
    pub endpoint: Option<String>,
    pub persistent_keepalive_secs: u16,
}

/// Cluster roster used to generate per-node configs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshRoster {
    pub schema: String,
    pub iface: String,
    pub subnet_cidr: String,
    pub listen_port: u16,
    pub rendezvous_role: MeshNodeRole,
    pub peers: Vec<MeshPeerPublic>,
}

impl Default for MeshRoster {
    fn default() -> Self {
        Self {
            schema: MESH_ROSTER_SCHEMA.to_string(),
            iface: MESH_IFACE.to_string(),
            subnet_cidr: MESH_SUBNET_CIDR.to_string(),
            listen_port: MESH_LISTEN_PORT,
            rendezvous_role: MeshNodeRole::Olympus,
            peers: Vec::new(),
        }
    }
}

impl MeshRoster {
    pub fn with_peers(peers: Vec<MeshPeerPublic>) -> Self {
        Self {
            peers,
            ..Self::default()
        }
    }

    pub fn peer(&self, role: MeshNodeRole) -> Option<&MeshPeerPublic> {
        self.peers.iter().find(|p| p.role == role)
    }

    pub fn rendezvous(&self) -> Option<&MeshPeerPublic> {
        self.peer(self.rendezvous_role)
    }

    /// Validate structural invariants (no live iface required).
    pub fn validate(&self) -> Result<(), MeshBridgeError> {
        if self.iface != MESH_IFACE {
            return Err(MeshBridgeError::InvalidIface(self.iface.clone()));
        }
        if self.subnet_cidr != MESH_SUBNET_CIDR {
            return Err(MeshBridgeError::InvalidSubnet(self.subnet_cidr.clone()));
        }
        if self.rendezvous_role != MeshNodeRole::Olympus {
            return Err(MeshBridgeError::InvalidRendezvous);
        }
        if self.listen_port == 0 {
            return Err(MeshBridgeError::InvalidListenPort);
        }
        let mut seen = std::collections::BTreeSet::new();
        for peer in &self.peers {
            if !seen.insert(peer.role) {
                return Err(MeshBridgeError::DuplicateRole(peer.role));
            }
            if peer.public_key.trim().is_empty() {
                return Err(MeshBridgeError::MissingPublicKey(peer.role));
            }
            if looks_like_secret_material(&peer.public_key) {
                return Err(MeshBridgeError::SuspiciousKeyMaterial);
            }
        }
        Ok(())
    }
}

/// Local private key held only for config emission — never logged.
#[derive(Clone)]
pub struct MeshPrivateKey {
    /// Standard WireGuard base64 private key (32 raw bytes → base64).
    raw_b64: String,
}

impl MeshPrivateKey {
    pub fn from_base64(s: impl Into<String>) -> Result<Self, MeshBridgeError> {
        let raw_b64 = s.into().trim().to_string();
        if raw_b64.is_empty() {
            return Err(MeshBridgeError::MissingPrivateKey);
        }
        Ok(Self { raw_b64 })
    }

    /// Load from a mode-0600 file; contents must be a single base64 key line.
    pub fn load_file(path: &Path) -> Result<Self, MeshBridgeError> {
        let text = std::fs::read_to_string(path).map_err(|e| MeshBridgeError::Io(e.to_string()))?;
        let line = text
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.starts_with('#'))
            .ok_or(MeshBridgeError::MissingPrivateKey)?;
        Self::from_base64(line)
    }

    pub fn as_base64(&self) -> &str {
        &self.raw_b64
    }
}

impl fmt::Debug for MeshPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MeshPrivateKey([REDACTED])")
    }
}

impl fmt::Display for MeshPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum MeshBridgeError {
    #[error("mesh iface must be {MESH_IFACE}, got {0}")]
    InvalidIface(String),
    #[error("mesh subnet must be {MESH_SUBNET_CIDR}, got {0}")]
    InvalidSubnet(String),
    #[error("rendezvous hub must be Olympus")]
    InvalidRendezvous,
    #[error("listen port must be non-zero")]
    InvalidListenPort,
    #[error("duplicate mesh role {0:?}")]
    DuplicateRole(MeshNodeRole),
    #[error("missing public key for role {0:?}")]
    MissingPublicKey(MeshNodeRole),
    #[error("missing private key for local node")]
    MissingPrivateKey,
    #[error("local role {0:?} not present in roster")]
    LocalRoleMissing(MeshNodeRole),
    #[error("key material looks like a private key or PSK — refused")]
    SuspiciousKeyMaterial,
    #[error("io error: {0}")]
    Io(String),
}

/// Optional pre-shared key for WG peers — redacted in Debug; never written to health JSON.
#[derive(Clone)]
pub struct MeshPsk {
    raw_b64: String,
}

impl MeshPsk {
    pub fn from_base64(s: impl Into<String>) -> Result<Self, MeshBridgeError> {
        let raw_b64 = s.into().trim().to_string();
        if raw_b64.is_empty() {
            return Err(MeshBridgeError::SuspiciousKeyMaterial);
        }
        Ok(Self { raw_b64 })
    }

    pub fn as_base64(&self) -> &str {
        &self.raw_b64
    }
}

impl fmt::Debug for MeshPsk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MeshPsk([REDACTED])")
    }
}

/// Inputs for emitting a node-local WireGuard config (no live apply).
#[derive(Debug, Clone)]
pub struct MeshConfigRequest<'a> {
    pub local_role: MeshNodeRole,
    pub private_key: &'a MeshPrivateKey,
    pub roster: &'a MeshRoster,
    /// Optional PSK applied to every peer stanza (never logged).
    pub psk: Option<&'a MeshPsk>,
}

/// Generated config artifact — private key present in `wg_quick` text only.
#[derive(Clone, PartialEq, Eq)]
pub struct GeneratedMeshConfig {
    pub iface: String,
    pub local_role: MeshNodeRole,
    pub local_addr: Ipv4Addr,
    pub wg_quick: String,
    /// Fingerprint of the emitted config with secrets stripped (SHA-256 hex).
    pub public_fingerprint: String,
}

impl fmt::Debug for GeneratedMeshConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedMeshConfig")
            .field("iface", &self.iface)
            .field("local_role", &self.local_role)
            .field("local_addr", &self.local_addr)
            .field("wg_quick", &"[REDACTED]")
            .field("public_fingerprint", &self.public_fingerprint)
            .finish()
    }
}

/// Build a `wg-quick`-compatible config usable by kernel WG or boringtun userspace.
/// Does **not** create `kuroshio0` or touch the live network stack.
pub fn generate_wg_quick_config(
    req: &MeshConfigRequest<'_>,
) -> Result<GeneratedMeshConfig, MeshBridgeError> {
    req.roster.validate()?;
    let local = req
        .roster
        .peer(req.local_role)
        .ok_or(MeshBridgeError::LocalRoleMissing(req.local_role))?;

    let mut out = String::new();
    out.push_str(&format!(
        "# Kuroshio mesh bridge ({MESH_ROSTER_SCHEMA}) — iface {MESH_IFACE}\n"
    ));
    out.push_str(&format!(
        "# role={} addr={} rendezvous=olympus\n",
        req.local_role.as_str(),
        req.local_role.overlay_cidr()
    ));
    out.push_str("# Apply with: wg-quick up <file>  OR  boringtun-cli (userspace)\n");
    out.push_str("# Do not commit this file; private key material is local-only.\n\n");
    out.push_str("[Interface]\n");
    out.push_str(&format!("PrivateKey = {}\n", req.private_key.as_base64()));
    out.push_str(&format!("Address = {}\n", req.local_role.overlay_cidr()));
    out.push_str(&format!("ListenPort = {}\n", req.roster.listen_port));

    for peer in &req.roster.peers {
        if peer.role == req.local_role {
            continue;
        }
        out.push('\n');
        out.push_str(&format!(
            "# peer {} ({})\n",
            peer.node_id,
            peer.role.as_str()
        ));
        out.push_str("[Peer]\n");
        out.push_str(&format!("PublicKey = {}\n", peer.public_key.trim()));
        if let Some(psk) = req.psk {
            out.push_str(&format!("PresharedKey = {}\n", psk.as_base64()));
        }
        out.push_str(&format!("AllowedIPs = {}/32\n", peer.role.overlay_addr()));
        // Spokes pin endpoint to Olympus rendezvous; hub may list spoke endpoints.
        let endpoint = peer.endpoint.as_deref().or_else(|| {
            if !req.local_role.is_rendezvous_hub() && peer.role.is_rendezvous_hub() {
                req.roster.rendezvous().and_then(|r| r.endpoint.as_deref())
            } else {
                None
            }
        });
        if let Some(ep) = endpoint {
            out.push_str(&format!("Endpoint = {}\n", ep));
        } else if peer.role.is_rendezvous_hub() && !req.local_role.is_rendezvous_hub() {
            // Spokes always need a hub endpoint when generating a deployable config.
            return Err(MeshBridgeError::Io(
                "olympus rendezvous endpoint required for spoke configs".into(),
            ));
        }
        let keepalive = if peer.persistent_keepalive_secs == 0 {
            // NAT-friendly default for spokes talking to the hub.
            if peer.role.is_rendezvous_hub() || req.local_role.is_rendezvous_hub() {
                25
            } else {
                0
            }
        } else {
            peer.persistent_keepalive_secs
        };
        if keepalive > 0 {
            out.push_str(&format!("PersistentKeepalive = {}\n", keepalive));
        }
    }

    let public_fingerprint =
        fingerprint_public_config(req.local_role, local, req.roster, req.psk.is_some());

    Ok(GeneratedMeshConfig {
        iface: MESH_IFACE.to_string(),
        local_role: req.local_role,
        local_addr: req.local_role.overlay_addr(),
        wg_quick: out,
        public_fingerprint,
    })
}

/// Write config to disk with mode 0600 on Unix. Never logs file contents.
pub fn write_wg_quick_file(path: &Path, cfg: &GeneratedMeshConfig) -> Result<(), MeshBridgeError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| MeshBridgeError::Io(e.to_string()))?;
    }
    std::fs::write(path, &cfg.wg_quick).map_err(|e| MeshBridgeError::Io(e.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(path)
            .map_err(|e| MeshBridgeError::Io(e.to_string()))?
            .permissions();
        perms.set_mode(0o600);
        std::fs::set_permissions(path, perms).map_err(|e| MeshBridgeError::Io(e.to_string()))?;
    }
    Ok(())
}

/// Suggested boringtun / userspace launch argv (no live spawn).
pub fn boringtun_suggested_argv(iface: &str, conf_path: &Path) -> Vec<String> {
    vec![
        "boringtun-cli".into(),
        iface.to_string(),
        "--foreground".into(),
        // Operators still `wg setconf` / `wg-quick` the conf; this documents the userspace daemon.
        format!("# conf={}", conf_path.display()),
    ]
}

fn fingerprint_public_config(
    local_role: MeshNodeRole,
    local: &MeshPeerPublic,
    roster: &MeshRoster,
    has_psk: bool,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(MESH_ROSTER_SCHEMA.as_bytes());
    hasher.update(b"|");
    hasher.update(local_role.as_str().as_bytes());
    hasher.update(b"|");
    hasher.update(local.public_key.as_bytes());
    hasher.update(b"|");
    hasher.update(roster.listen_port.to_string().as_bytes());
    hasher.update(b"|psk=");
    hasher.update(if has_psk { b"1" } else { b"0" });
    for peer in &roster.peers {
        if peer.role == local_role {
            continue;
        }
        hasher.update(b"|");
        hasher.update(peer.role.as_str().as_bytes());
        hasher.update(b":");
        hasher.update(peer.public_key.as_bytes());
        if let Some(ep) = &peer.endpoint {
            hasher.update(b"@");
            hasher.update(ep.as_bytes());
        }
    }
    format!("{:x}", hasher.finalize())
}

fn looks_like_secret_material(public_key: &str) -> bool {
    let lower = public_key.to_ascii_lowercase();
    lower.contains("private") || lower.contains("preshared") || lower.contains("psk=")
}

// -----------------------------------------------------------------------------
// Tunnel connector health fence (opaque 502 avoidance)
// -----------------------------------------------------------------------------

/// Public tunnel / cloudflared-facing connector posture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelConnectorStatus {
    Online,
    /// Intentionally fenced — health must fail closed (HTTP 503), not hang into 502.
    Fenced {
        reason: String,
    },
}

impl TunnelConnectorStatus {
    pub fn is_fenced(&self) -> bool {
        matches!(self, Self::Fenced { .. })
    }

    pub fn http_status_code(&self) -> u16 {
        match self {
            Self::Online => 200,
            Self::Fenced { .. } => 503,
        }
    }
}

/// Mutable fence used by `kuroshio_pi_link` / operators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelConnectorFence {
    pub status: TunnelConnectorStatus,
    pub mesh_hub_reachable: bool,
    pub updated_unix: u64,
}

impl Default for TunnelConnectorFence {
    fn default() -> Self {
        Self {
            status: TunnelConnectorStatus::Online,
            mesh_hub_reachable: false,
            updated_unix: 0,
        }
    }
}

impl TunnelConnectorFence {
    pub fn online() -> Self {
        Self {
            status: TunnelConnectorStatus::Online,
            mesh_hub_reachable: true,
            updated_unix: now_unix(),
        }
    }

    pub fn fence(reason: impl Into<String>) -> Self {
        Self {
            status: TunnelConnectorStatus::Fenced {
                reason: reason.into(),
            },
            mesh_hub_reachable: false,
            updated_unix: now_unix(),
        }
    }

    /// Decide fence posture from WAN / home-node / mesh-hub reachability.
    ///
    /// When the node is partitioned from both WAN and the Olympus mesh hub, the
    /// public tunnel connector is fenced so ingress returns a deliberate 503
    /// instead of an opaque upstream 502.
    pub fn evaluate(
        wan_available: bool,
        home_node_reachable: bool,
        mesh_hub_reachable: bool,
    ) -> Self {
        let updated_unix = now_unix();
        if mesh_hub_reachable || (wan_available && home_node_reachable) {
            return Self {
                status: TunnelConnectorStatus::Online,
                mesh_hub_reachable,
                updated_unix,
            };
        }
        let reason = if !wan_available && !mesh_hub_reachable {
            "wan_down_mesh_hub_unreachable"
        } else if !home_node_reachable && !mesh_hub_reachable {
            "home_partitioned_without_mesh"
        } else {
            "connector_fenced"
        };
        Self {
            status: TunnelConnectorStatus::Fenced {
                reason: reason.into(),
            },
            mesh_hub_reachable,
            updated_unix,
        }
    }

    /// Secret-free JSON body for `/health` (and similar).
    pub fn health_body(&self, service: &str) -> serde_json::Value {
        match &self.status {
            TunnelConnectorStatus::Online => serde_json::json!({
                "status": "HEALTHY",
                "service": service,
                "tunnel_connector": "online",
                "mesh_iface": MESH_IFACE,
                "mesh_hub_reachable": self.mesh_hub_reachable,
                "updated_unix": self.updated_unix,
            }),
            TunnelConnectorStatus::Fenced { reason } => serde_json::json!({
                "status": "FENCED",
                "service": service,
                "tunnel_connector": "fenced",
                "reason": reason,
                "mesh_iface": MESH_IFACE,
                "mesh_hub_reachable": self.mesh_hub_reachable,
                "updated_unix": self.updated_unix,
            }),
        }
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Default path for a generated node config under a data dir.
pub fn default_wg_conf_path(data_dir: &Path, role: MeshNodeRole) -> PathBuf {
    data_dir
        .join("mesh")
        .join(format!("kuroshio0-{}.conf", role.as_str()))
}

/// Example roster for unit tests / dry-run docs (placeholder public keys only).
pub fn example_roster_for_tests() -> MeshRoster {
    MeshRoster::with_peers(vec![
        MeshPeerPublic {
            role: MeshNodeRole::Olympus,
            node_id: "olympus".into(),
            public_key: "OlympusPublicKeyPlaceholder00000000000000000=".into(),
            endpoint: Some(format!("olympus.example.invalid:{MESH_LISTEN_PORT}")),
            persistent_keepalive_secs: 0,
        },
        MeshPeerPublic {
            role: MeshNodeRole::ScreenPi,
            node_id: "sebastian".into(),
            public_key: "ScreenPiPublicKeyPlaceholder000000000000000=".into(),
            endpoint: None,
            persistent_keepalive_secs: 25,
        },
        MeshPeerPublic {
            role: MeshNodeRole::SeedPi,
            node_id: "seed".into(),
            public_key: "SeedPiPublicKeyPlaceholder00000000000000000=".into(),
            endpoint: None,
            persistent_keepalive_secs: 25,
        },
        MeshPeerPublic {
            role: MeshNodeRole::RfPi,
            node_id: "triton".into(),
            public_key: "RfPiPublicKeyPlaceholder0000000000000000000=".into(),
            endpoint: None,
            persistent_keepalive_secs: 25,
        },
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn overlay_addrs_match_locked_plan() {
        assert_eq!(
            MeshNodeRole::Olympus.overlay_addr(),
            Ipv4Addr::new(10, 77, 0, 1)
        );
        assert_eq!(
            MeshNodeRole::ScreenPi.overlay_addr(),
            Ipv4Addr::new(10, 77, 0, 59)
        );
        assert_eq!(
            MeshNodeRole::SeedPi.overlay_addr(),
            Ipv4Addr::new(10, 77, 0, 58)
        );
        assert_eq!(
            MeshNodeRole::RfPi.overlay_addr(),
            Ipv4Addr::new(10, 77, 0, 147)
        );
        assert!(MeshNodeRole::Olympus.is_rendezvous_hub());
        assert!(!MeshNodeRole::ScreenPi.is_rendezvous_hub());
    }

    #[test]
    fn role_parse_aliases() {
        assert_eq!(MeshNodeRole::parse("hub"), Some(MeshNodeRole::Olympus));
        assert_eq!(
            MeshNodeRole::parse("sebastian"),
            Some(MeshNodeRole::ScreenPi)
        );
        assert_eq!(MeshNodeRole::parse("triton"), Some(MeshNodeRole::RfPi));
        assert_eq!(MeshNodeRole::parse("nope"), None);
    }

    #[test]
    fn generate_spoke_config_pins_olympus_endpoint() {
        let roster = example_roster_for_tests();
        let sk =
            MeshPrivateKey::from_base64("LocalPrivateKeyPlaceholderDoNotUseInProd000=").unwrap();
        let cfg = generate_wg_quick_config(&MeshConfigRequest {
            local_role: MeshNodeRole::ScreenPi,
            private_key: &sk,
            roster: &roster,
            psk: None,
        })
        .expect("spoke config");

        assert_eq!(cfg.iface, MESH_IFACE);
        assert_eq!(cfg.local_addr, Ipv4Addr::new(10, 77, 0, 59));
        assert!(cfg.wg_quick.contains("[Interface]"));
        assert!(cfg.wg_quick.contains("Address = 10.77.0.59/24"));
        assert!(cfg
            .wg_quick
            .contains("Endpoint = olympus.example.invalid:51820"));
        assert!(cfg.wg_quick.contains("AllowedIPs = 10.77.0.1/32"));
        assert!(cfg.wg_quick.contains("PersistentKeepalive = 25"));
        // Private key appears in file text only; Debug redacts it.
        let dbg = format!("{:?}", cfg);
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("LocalPrivateKeyPlaceholder"));
        assert!(!cfg.public_fingerprint.is_empty());
    }

    #[test]
    fn generate_hub_config_lists_spokes_without_forcing_endpoints() {
        let roster = example_roster_for_tests();
        let sk =
            MeshPrivateKey::from_base64("HubPrivateKeyPlaceholderDoNotUseInProd00000=").unwrap();
        let cfg = generate_wg_quick_config(&MeshConfigRequest {
            local_role: MeshNodeRole::Olympus,
            private_key: &sk,
            roster: &roster,
            psk: None,
        })
        .expect("hub config");
        assert!(cfg.wg_quick.contains("AllowedIPs = 10.77.0.59/32"));
        assert!(cfg.wg_quick.contains("AllowedIPs = 10.77.0.58/32"));
        assert!(cfg.wg_quick.contains("AllowedIPs = 10.77.0.147/32"));
        assert!(!cfg.wg_quick.contains("Endpoint = olympus.example.invalid"));
    }

    #[test]
    fn psk_redacted_and_written_only_to_conf() {
        let roster = example_roster_for_tests();
        let sk =
            MeshPrivateKey::from_base64("LocalPrivateKeyPlaceholderDoNotUseInProd000=").unwrap();
        let psk = MeshPsk::from_base64("PskMaterialPlaceholderDoNotLogOrCommit00000=").unwrap();
        let cfg = generate_wg_quick_config(&MeshConfigRequest {
            local_role: MeshNodeRole::SeedPi,
            private_key: &sk,
            roster: &roster,
            psk: Some(&psk),
        })
        .unwrap();
        assert!(cfg.wg_quick.contains("PresharedKey = "));
        let dbg = format!("{:?} {:?}", sk, psk);
        assert!(dbg.contains("REDACTED"));
        assert!(!dbg.contains("PskMaterial"));
        assert!(!dbg.contains("LocalPrivateKey"));
        let health = TunnelConnectorFence::online().health_body("kuroshio_mesh_bridge");
        let health_s = health.to_string();
        assert!(!health_s.contains("PskMaterial"));
        assert!(!health_s.contains("PrivateKey"));
    }

    #[test]
    fn write_conf_is_mode_0600_and_readable() {
        let dir =
            std::env::temp_dir().join(format!("kuroshio-mesh-bridge-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = default_wg_conf_path(&dir, MeshNodeRole::RfPi);
        let roster = example_roster_for_tests();
        let sk =
            MeshPrivateKey::from_base64("RfPrivateKeyPlaceholderDoNotUseInProd000000=").unwrap();
        let cfg = generate_wg_quick_config(&MeshConfigRequest {
            local_role: MeshNodeRole::RfPi,
            private_key: &sk,
            roster: &roster,
            psk: None,
        })
        .unwrap();
        write_wg_quick_file(&path, &cfg).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("Address = 10.77.0.147/24"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn spoke_without_hub_endpoint_errors() {
        let mut roster = example_roster_for_tests();
        roster.peers[0].endpoint = None;
        let sk =
            MeshPrivateKey::from_base64("LocalPrivateKeyPlaceholderDoNotUseInProd000=").unwrap();
        let err = generate_wg_quick_config(&MeshConfigRequest {
            local_role: MeshNodeRole::ScreenPi,
            private_key: &sk,
            roster: &roster,
            psk: None,
        })
        .unwrap_err();
        assert!(matches!(err, MeshBridgeError::Io(_)));
    }

    #[test]
    fn tunnel_fence_fails_closed_when_partitioned() {
        let fenced = TunnelConnectorFence::evaluate(false, false, false);
        assert!(fenced.status.is_fenced());
        assert_eq!(fenced.status.http_status_code(), 503);
        let body = fenced.health_body("kuroshio_pi_link");
        assert_eq!(body["status"], "FENCED");
        assert_eq!(body["tunnel_connector"], "fenced");

        let online = TunnelConnectorFence::evaluate(false, false, true);
        assert!(!online.status.is_fenced());
        assert_eq!(online.status.http_status_code(), 200);
        assert_eq!(online.health_body("kuroshio_pi_link")["status"], "HEALTHY");

        let via_wan = TunnelConnectorFence::evaluate(true, true, false);
        assert!(!via_wan.status.is_fenced());
    }

    #[test]
    fn boringtun_argv_documents_userspace_path() {
        let argv = boringtun_suggested_argv(MESH_IFACE, Path::new("/tmp/kuroshio0.conf"));
        assert_eq!(argv[0], "boringtun-cli");
        assert_eq!(argv[1], "kuroshio0");
        assert!(argv.iter().any(|a| a.contains("kuroshio0.conf")));
    }

    #[test]
    fn roster_rejects_wrong_subnet_or_iface() {
        let mut roster = example_roster_for_tests();
        roster.iface = "wg0".into();
        assert!(matches!(
            roster.validate(),
            Err(MeshBridgeError::InvalidIface(_))
        ));
        roster = example_roster_for_tests();
        roster.subnet_cidr = "10.99.0.0/24".into();
        assert!(matches!(
            roster.validate(),
            Err(MeshBridgeError::InvalidSubnet(_))
        ));
    }
}
