//! TR7N7T7 Car Sentry Daemon (Rust)
//! Runs on the Solar-powered SenseCAP M1 / Raspberry Pi vehicle node.
//! Detects vehicle tampering, vibration, door breaches, and unauthorized ignition.
//! Broadcasts low-overhead 915MHz LoRa RF emergency alert packets to the home Emrit seed node.

use atlantis_protocol::{
    bytes_to_hex, hex_to_bytes, AtlantisProtocolError, LocationDisclosurePolicy,
    PearlEnclaveIdentity, PrivateLocationTelemetry, PublicLocationDisclosure,
};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const WGS84_SEMI_MAJOR_AXIS_M: f64 = 6_378_137.0;
const WGS84_ECCENTRICITY_SQ: f64 = 6.694_379_990_14e-3;

/// Physical / RF Trigger Event that caused the security alarm to fire
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TamperTrigger {
    /// Accelerometer / gyro detected sudden shock, tilt, or tow-truck winch motion
    VibrationTiltShock,
    /// Magnetic reed switch or CAN bus sensed unauthorized door or trunk opening
    DoorBreached,
    /// 12V ACC / Cigarette lighter powered on while authorized BLE keyfob is absent
    UnauthorizedIgnition,
    /// BLE RSSI signal of owner keyfob dropped while car is moving
    BleOwnerDisconnected,
    /// Manual SOS panic button pressed inside the vehicle
    ManualPanicButton,
}

/// Security state of the vehicle sentry daemon
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SentryArmState {
    Disarmed,
    ArmedStandby,
    TamperWarning,
    TheftBreachAlert,
}

/// 64-bit WGS84 Geodetic coordinates anchored to the Nautilus digital twin
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct VehicleGeoAnchor {
    pub latitude: f64,
    pub longitude: f64,
    pub altitude_meters: f64,
}

impl VehicleGeoAnchor {
    /// Converts geodetic WGS84 coordinates to 64-bit Earth-Centered, Earth-Fixed `(x, y, z)` meters.
    pub fn to_ecef(&self) -> (f64, f64, f64) {
        let lat = self.latitude.to_radians();
        let lon = self.longitude.to_radians();
        let sin_lat = lat.sin();
        let cos_lat = lat.cos();
        let n = WGS84_SEMI_MAJOR_AXIS_M / (1.0 - WGS84_ECCENTRICITY_SQ * sin_lat * sin_lat).sqrt();
        let x = (n + self.altitude_meters) * cos_lat * lon.cos();
        let y = (n + self.altitude_meters) * cos_lat * lon.sin();
        let z = (n * (1.0 - WGS84_ECCENTRICITY_SQ) + self.altitude_meters) * sin_lat;
        (x, y, z)
    }

    /// Builds vaulted `PrivateLocationTelemetry` anchored in 64-bit ECEF.
    pub fn to_private_telemetry(&self, timestamp_epoch_sec: u64) -> PrivateLocationTelemetry {
        let (ecef_x_m, ecef_y_m, ecef_z_m) = self.to_ecef();
        PrivateLocationTelemetry {
            latitude_deg: self.latitude,
            longitude_deg: self.longitude,
            altitude_m: self.altitude_meters,
            ecef_x_m,
            ecef_y_m,
            ecef_z_m,
            timestamp_ms: timestamp_epoch_sec.saturating_mul(1000),
        }
    }

    /// Quantizes WGS84 coordinates into a coarse deterministic sector ID for public obfuscation.
    pub fn coarse_sector_id(&self) -> u32 {
        let lat_q = ((self.latitude + 90.0) * 10.0).round() as u32;
        let lon_q = ((self.longitude + 180.0) * 10.0).round() as u32;
        lat_q.saturating_mul(3600).saturating_add(lon_q)
    }

    /// Computes a deterministic SHA-256 privacy seal over the 64-bit ECEF coordinates and nonce.
    pub fn ecef_privacy_seal(&self, packet_nonce: u32) -> String {
        let (x, y, z) = self.to_ecef();
        let mut hasher = Sha256::new();
        hasher.update(b"ECEF_PRIVACY_SEAL_V1:");
        hasher.update(x.to_le_bytes());
        hasher.update(y.to_le_bytes());
        hasher.update(z.to_le_bytes());
        hasher.update(packet_nonce.to_le_bytes());
        bytes_to_hex(&hasher.finalize())
    }
}

/// Transport rail selection for the sealed car sentry radio frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SentryRadioRail {
    /// Option A: Public 915 MHz Meshtastic repeaters + mqtt.meshtastic.org community gateways
    PublicMeshtasticMqtt,
    /// Option B: Sovereign self-hosted zero-trust relay (`mqtt.tr7n7t7.com` / `/api/lora/uplink`)
    SovereignZeroTrustRelay,
    /// Simultaneous encrypted dispatch over both Option A and Option B
    DualRedundantMesh,
}

/// Compact 915MHz LoRa RF Emergency Broadcast Packet (Wire representation)
/// Designed to fit in a single LoRaWAN SF7-SF10 radio frame (<= 51 bytes payload)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoraSentryPacket {
    /// TR7N7T7 Node DID prefix (e.g. "did:tr7n7t7:node:car-sensecap-01")
    pub vehicle_did: String,
    /// Current Arm state
    pub state: SentryArmState,
    /// Exact tamper trigger
    pub trigger: TamperTrigger,
    /// Unix timestamp in seconds
    pub timestamp_epoch_sec: u64,
    /// Vehicle coordinates (WGS84)
    pub geo: VehicleGeoAnchor,
    /// Solar voltage (e.g. 5.12V) and battery capacity (0-100%)
    pub solar_usb_voltage: f32,
    /// Sequence counter for replay attack protection
    pub packet_nonce: u32,
}

impl LoraSentryPacket {
    /// Encodes the sentry packet into compact JSON or binary bytes for SX1302/SX1303 LoRa packet forwarder
    pub fn to_radio_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }

    /// Applies `LocationDisclosurePolicy` and returns the privacy-filtered alert payload (never exposing raw GPS).
    pub fn to_discord_alert_payload_with_policy(&self, policy: &LocationDisclosurePolicy) -> String {
        let trigger_desc = match self.trigger {
            TamperTrigger::VibrationTiltShock => "🚨 VIBRATION / TILT / TOWING DETECTED",
            TamperTrigger::DoorBreached => "🚪 VEHICLE DOOR BREACHED",
            TamperTrigger::UnauthorizedIgnition => "⚠️ UNAUTHORIZED IGNITION TRIP",
            TamperTrigger::BleOwnerDisconnected => "📡 OWNER BLE KEYFOB DISCONNECTED IN MOTION",
            TamperTrigger::ManualPanicButton => "🆘 EMERGENCY MANUAL PANIC ACTIVATED",
        };

        let private_telemetry = self.geo.to_private_telemetry(self.timestamp_epoch_sec);
        let disclosure = policy.apply(&private_telemetry, &self.vehicle_did);
        let ecef_seal = self.geo.ecef_privacy_seal(self.packet_nonce);
        let sector_summary = match &disclosure {
            PublicLocationDisclosure::Hidden => "Hidden (PrivateVaultOnly)".to_string(),
            PublicLocationDisclosure::ObfuscatedSector { sector_id, .. } => {
                format!("Obfuscated Sector #{}", sector_id)
            }
            PublicLocationDisclosure::ActiveCorridor {
                fuzzy_radius_m,
                job_id,
                ..
            } => format!("Corridor {} (±{:.0}m)", job_id, fuzzy_radius_m),
            PublicLocationDisclosure::ZeroKnowledgeProof { is_inside, .. } => {
                format!("ZK-Geofence Verified (inside={})", is_inside)
            }
        };

        serde_json::json!({
            "username": "TR7N7T7 Vehicle Sentry (RF 915MHz)",
            "avatar_url": "https://tr7n7t7.com/app-icons/icon-192x192.png",
            "embeds": [{
                "title": trigger_desc,
                "description": format!(
                    "**Vehicle DID:** `{}`\n**Status:** `{:?}`\n**Solar USB Voltage:** {:.2}V\n**Nautilus 3D Anchor:** [View Live Globe](https://tr7n7t7.com)",
                    self.vehicle_did, self.state, self.solar_usb_voltage
                ),
                "color": 0xFF0033,
                "fields": [
                    {
                        "name": "🛡️ Privacy-Filtered Location",
                        "value": format!("{}\nECEF Seal: `{}...`", sector_summary, &ecef_seal[..16]),
                        "inline": true
                    },
                    {
                        "name": "📻 RF Sub-GHz Band",
                        "value": "915.0 MHz (Dual-Mode ChaCha20 AEAD)",
                        "inline": true
                    }
                ],
                "footer": { "text": "TR7N7T7 Anti-Theft Mesh & Seed Node Anchor (LocationDisclosurePolicy Enforced)" }
            }]
        }).to_string()
    }

    /// Formats a Discord alert payload using coarse sector obfuscation by default (zero raw lat/lon exposure).
    pub fn to_discord_alert_payload(&self, _webhook_url: &str) -> String {
        let policy = LocationDisclosurePolicy::ObfuscatedSector {
            sector_id: self.geo.coarse_sector_id(),
        };
        self.to_discord_alert_payload_with_policy(&policy)
    }
}

/// Encrypted + Ed25519-signed dual-mode frame safe for broadcast across both Public Meshtastic MQTT
/// repeaters and the Sovereign Self-Hosted Zero-Trust Relay.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SealedDualModeRadioFrame {
    pub version: u8,
    pub sender_did: String,
    pub packet_nonce: u64,
    pub timestamp_epoch_sec: u64,
    pub transport_rail: SentryRadioRail,
    pub public_location: PublicLocationDisclosure,
    pub ecef_privacy_seal: String,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
    pub signature_hex: String,
}

impl SealedDualModeRadioFrame {
    pub const CURRENT_VERSION: u8 = 1;

    fn compute_aad(
        version: u8,
        sender_did: &str,
        packet_nonce: u64,
        timestamp_epoch_sec: u64,
        transport_rail: SentryRadioRail,
    ) -> Vec<u8> {
        format!(
            "TR7N7T7_SENTRY_AAD_V1:{}:{}:{}:{}:{:?}",
            version, sender_did, packet_nonce, timestamp_epoch_sec, transport_rail
        )
        .into_bytes()
    }

    fn compute_signing_digest(
        version: u8,
        sender_did: &str,
        packet_nonce: u64,
        timestamp_epoch_sec: u64,
        transport_rail: SentryRadioRail,
        public_location: &PublicLocationDisclosure,
        ecef_privacy_seal: &str,
        nonce_hex: &str,
        ciphertext_hex: &str,
    ) -> Result<[u8; 32], AtlantisProtocolError> {
        let pub_loc_json = serde_json::to_vec(public_location)
            .map_err(|e| AtlantisProtocolError::SerializationError(e.to_string()))?;
        let mut hasher = Sha256::new();
        hasher.update(b"TR7N7T7_SENTRY_OUTER_SIG_V1:");
        hasher.update([version]);
        hasher.update(b":");
        hasher.update(sender_did.as_bytes());
        hasher.update(b":");
        hasher.update(packet_nonce.to_le_bytes());
        hasher.update(b":");
        hasher.update(timestamp_epoch_sec.to_le_bytes());
        hasher.update(b":");
        hasher.update(format!("{:?}", transport_rail).as_bytes());
        hasher.update(b":");
        hasher.update(&pub_loc_json);
        hasher.update(b":");
        hasher.update(ecef_privacy_seal.as_bytes());
        hasher.update(b":");
        hasher.update(nonce_hex.as_bytes());
        hasher.update(b":");
        hasher.update(ciphertext_hex.as_bytes());
        Ok(hasher.finalize().into())
    }

    /// Encrypts `LoraSentryPacket` with ChaCha20-Poly1305 AEAD and signs the public header with Ed25519.
    pub fn seal(
        identity: &PearlEnclaveIdentity,
        aead_key: &[u8; 32],
        packet: &LoraSentryPacket,
        transport_rail: SentryRadioRail,
        policy: &LocationDisclosurePolicy,
    ) -> Result<Self, AtlantisProtocolError> {
        let version = Self::CURRENT_VERSION;
        let packet_nonce = u64::from(packet.packet_nonce);
        let timestamp_epoch_sec = packet.timestamp_epoch_sec;
        let private_telemetry = packet.geo.to_private_telemetry(timestamp_epoch_sec);
        let public_location = policy.apply(&private_telemetry, identity.did());
        let ecef_privacy_seal = packet.geo.ecef_privacy_seal(packet.packet_nonce);

        let plaintext = serde_json::to_vec(packet)
            .map_err(|e| AtlantisProtocolError::SerializationError(e.to_string()))?;

        let mut nonce_hasher = Sha256::new();
        nonce_hasher.update(b"TR7N7T7_SENTRY_AEAD_NONCE_V1:");
        nonce_hasher.update(identity.did().as_bytes());
        nonce_hasher.update(packet_nonce.to_le_bytes());
        nonce_hasher.update(timestamp_epoch_sec.to_le_bytes());
        nonce_hasher.update(Uuid::new_v4().as_bytes());
        let nonce_digest = nonce_hasher.finalize();
        let nonce_bytes: [u8; 12] = nonce_digest[..12]
            .try_into()
            .map_err(|_| AtlantisProtocolError::CryptoError("Invalid nonce slice".into()))?;
        let nonce = Nonce::from_slice(&nonce_bytes);

        let aad = Self::compute_aad(
            version,
            identity.did(),
            packet_nonce,
            timestamp_epoch_sec,
            transport_rail,
        );
        let cipher = ChaCha20Poly1305::new_from_slice(aead_key)
            .map_err(|e| AtlantisProtocolError::CryptoError(format!("Cipher init error: {}", e)))?;
        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: &plaintext,
                    aad: &aad,
                },
            )
            .map_err(|e| AtlantisProtocolError::CryptoError(format!("AEAD seal failed: {}", e)))?;

        let nonce_hex = bytes_to_hex(&nonce_bytes);
        let ciphertext_hex = bytes_to_hex(&ciphertext);
        let digest = Self::compute_signing_digest(
            version,
            identity.did(),
            packet_nonce,
            timestamp_epoch_sec,
            transport_rail,
            &public_location,
            &ecef_privacy_seal,
            &nonce_hex,
            &ciphertext_hex,
        )?;
        let signature_hex = bytes_to_hex(&identity.sign_raw_digest(&digest));

        Ok(Self {
            version,
            sender_did: identity.did().to_string(),
            packet_nonce,
            timestamp_epoch_sec,
            transport_rail,
            public_location,
            ecef_privacy_seal,
            nonce_hex,
            ciphertext_hex,
            signature_hex,
        })
    }

    /// Verifies the Ed25519 signature and decrypts the ChaCha20-Poly1305 AEAD payload.
    pub fn verify_and_open(&self, aead_key: &[u8; 32]) -> Result<LoraSentryPacket, AtlantisProtocolError> {
        if self.version != Self::CURRENT_VERSION {
            return Err(AtlantisProtocolError::CryptoError(format!(
                "Unsupported frame version {}",
                self.version
            )));
        }

        let digest = Self::compute_signing_digest(
            self.version,
            &self.sender_did,
            self.packet_nonce,
            self.timestamp_epoch_sec,
            self.transport_rail,
            &self.public_location,
            &self.ecef_privacy_seal,
            &self.nonce_hex,
            &self.ciphertext_hex,
        )?;
        if !PearlEnclaveIdentity::verify_raw_digest(
            &self.sender_did,
            &digest,
            &self.signature_hex,
        ) {
            return Err(AtlantisProtocolError::CryptoError(
                "Ed25519 frame signature verification failed".into(),
            ));
        }

        let nonce_bytes = hex_to_bytes(&self.nonce_hex)?;
        if nonce_bytes.len() != 12 {
            return Err(AtlantisProtocolError::CryptoError(
                "Invalid ChaCha20-Poly1305 nonce length".into(),
            ));
        }
        let ciphertext = hex_to_bytes(&self.ciphertext_hex)?;
        let aad = Self::compute_aad(
            self.version,
            &self.sender_did,
            self.packet_nonce,
            self.timestamp_epoch_sec,
            self.transport_rail,
        );

        let cipher = ChaCha20Poly1305::new_from_slice(aead_key)
            .map_err(|e| AtlantisProtocolError::CryptoError(format!("Cipher init error: {}", e)))?;
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                AtlantisProtocolError::CryptoError("ChaCha20-Poly1305 AEAD decryption/AAD check failed".into())
            })?;

        serde_json::from_slice(&plaintext)
            .map_err(|e| AtlantisProtocolError::SerializationError(e.to_string()))
    }
}

/// Vehicle Sentry Controller Daemon
pub struct VehicleSentryController {
    pub vehicle_did: String,
    pub arm_state: SentryArmState,
    pub last_known_geo: VehicleGeoAnchor,
    pub solar_usb_voltage: f32,
    pub packet_nonce: u32,
    pub authorized_ble_macs: Vec<String>,
}

impl VehicleSentryController {
    pub fn new(vehicle_did: &str, initial_geo: VehicleGeoAnchor) -> Self {
        Self {
            vehicle_did: vehicle_did.to_string(),
            arm_state: SentryArmState::ArmedStandby,
            last_known_geo: initial_geo,
            solar_usb_voltage: 5.15,
            packet_nonce: 0,
            authorized_ble_macs: Vec::new(),
        }
    }

    /// Register an authorized owner's phone or keyfob BLE MAC address
    pub fn add_authorized_ble_device(&mut self, mac: &str) {
        self.authorized_ble_macs.push(mac.to_uppercase());
    }

    /// Evaluates sensor inputs and triggers an emergency radio packet if breach occurs
    pub fn evaluate_sensor_tick(
        &mut self,
        shock_g_force: f32,
        door_switch_open: bool,
        ignition_active: bool,
        visible_ble_macs: &[String],
    ) -> Option<LoraSentryPacket> {
        let owner_present = visible_ble_macs
            .iter()
            .any(|mac| self.authorized_ble_macs.contains(&mac.to_uppercase()));

        // If disarmed or owner is authenticated inside the vehicle, do not trigger theft alert
        if self.arm_state == SentryArmState::Disarmed || (owner_present && !door_switch_open) {
            return None;
        }

        // 1. Check for unauthorized ignition keying
        if ignition_active && !owner_present {
            self.arm_state = SentryArmState::TheftBreachAlert;
            return Some(self.build_alert_packet(TamperTrigger::UnauthorizedIgnition));
        }

        // 2. Check for physical door opening
        if door_switch_open && !owner_present {
            self.arm_state = SentryArmState::TheftBreachAlert;
            return Some(self.build_alert_packet(TamperTrigger::DoorBreached));
        }

        // 3. Check for severe shock / tilt / window break (threshold > 1.8 G)
        if shock_g_force > 1.8 {
            self.arm_state = SentryArmState::TamperWarning;
            return Some(self.build_alert_packet(TamperTrigger::VibrationTiltShock));
        }

        None
    }

    fn build_alert_packet(&mut self, trigger: TamperTrigger) -> LoraSentryPacket {
        self.packet_nonce += 1;
        let now_epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        LoraSentryPacket {
            vehicle_did: self.vehicle_did.clone(),
            state: self.arm_state,
            trigger,
            timestamp_epoch_sec: now_epoch,
            geo: self.last_known_geo,
            solar_usb_voltage: self.solar_usb_voltage,
            packet_nonce: self.packet_nonce,
        }
    }
}

pub const DEFAULT_G35_FSM_VAULT_DIR: &str = "/home/zero/data/vehicle-fsm/2006-g35-coupe";

/// Canonical section specification for the 2006 Infiniti G35 Coupe (V35 / VQ35DE) NICOclub FSM.
#[derive(Debug, Clone, Serialize)]
pub struct G35FsmSectionSpec {
    pub code: &'static str,
    pub pdf_filename: &'static str,
    pub title: &'static str,
    pub subsystem: &'static str,
    pub factory_specs: &'static [&'static str],
    pub diagnostic_procedures: &'static [&'static str],
}

/// On-disk inventory and checksum status for one FSM section inside the Pi vault.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct G35FsmSectionStatus {
    pub code: String,
    pub pdf_filename: String,
    pub title: String,
    pub subsystem: String,
    pub pdf_present: bool,
    pub pdf_bytes: u64,
    pub pdf_sha256: Option<String>,
    pub pdf_path: String,
    pub spec_card_path: String,
    pub factory_specs: Vec<String>,
    pub diagnostic_procedures: Vec<String>,
}

/// Complete manifest stored at `<vault_dir>/fsm_manifest.json` for offline Pi diagnostics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct G35FsmVaultManifest {
    pub vehicle_profile: String,
    pub model_year: u16,
    pub chassis_code: String,
    pub engine_code: String,
    pub vault_dir: String,
    pub generated_at_epoch_sec: u64,
    pub total_sections: usize,
    pub present_pdfs: usize,
    pub missing_pdfs: Vec<String>,
    pub sections: Vec<G35FsmSectionStatus>,
}

/// Offline DTC troubleshooting dossier anchored to the local 2006 G35 Coupe FSM vault.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct G35DtcDiagnosticEntry {
    pub code: String,
    pub title: String,
    pub fsm_section: String,
    pub fsm_pdf_path: String,
    pub fsm_pdf_available: bool,
    pub fsm_spec_card_path: String,
    pub subsystem: String,
    pub v35_coupe_location: String,
    pub root_causes: Vec<String>,
    pub verification_and_relearn_steps: Vec<String>,
}

/// Live OBD-II PID telemetry snapshot collected from the host 2006 G35 Coupe.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct G35ObdLiveSnapshot {
    pub battery_voltage_v: f32,
    pub coolant_temp_c: f32,
    pub rpm: u16,
    pub stft_pct: f32,
    pub ltft_pct: f32,
    pub maf_gps: f32,
    pub ignition_timing_deg: f32,
}

impl Default for G35ObdLiveSnapshot {
    fn default() -> Self {
        Self {
            battery_voltage_v: 14.1,
            coolant_temp_c: 88.0,
            rpm: 650,
            stft_pct: 0.8,
            ltft_pct: 1.5,
            maf_gps: 3.4,
            ignition_timing_deg: 15.0,
        }
    }
}

/// Threshold evaluation finding for a live OBD-II PID against 2006 VQ35DE factory specs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct G35PidFinding {
    pub pid_name: String,
    pub measured_value: String,
    pub factory_range: String,
    pub severity: String,
    pub fsm_section: String,
    pub guidance: String,
}

/// Complete privacy-filtered host-car diagnostic report anchored in 64-bit ECEF.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct G35DiagnosticReport {
    pub vehicle_profile: String,
    pub vehicle_did: String,
    pub timestamp_epoch_sec: u64,
    pub vault_dir: String,
    pub fsm_sections_indexed: usize,
    pub fsm_pdfs_present: usize,
    pub public_location: PublicLocationDisclosure,
    pub ecef_privacy_seal: String,
    #[serde(skip_serializing, default)]
    pub vaulted_ecef_coords: (f64, f64, f64),
    pub live_snapshot: G35ObdLiveSnapshot,
    pub pid_findings: Vec<G35PidFinding>,
    pub dtc_diagnoses: Vec<G35DtcDiagnosticEntry>,
    pub relearn_procedures: Vec<String>,
}

const CANONICAL_G35_2006_FSM_CATALOG: &[G35FsmSectionSpec] = &[
    G35FsmSectionSpec {
        code: "fwd",
        pdf_filename: "fwd.pdf",
        title: "Foreword",
        subsystem: "General Documentation",
        factory_specs: &[
            "Model: 2006 Infiniti G35 Coupe (CV35 / V35 Coupe, VQ35DE 3.5L V6 DOHC)",
            "Consult-II / OBD-II CAN & ISO 9141/14230 hybrid diagnostics notation",
        ],
        diagnostic_procedures: &["Verify publication applicability to 2006 Coupe VIN and trim (6MT RevUp vs 5AT)."],
    },
    G35FsmSectionSpec {
        code: "gi",
        pdf_filename: "gi.pdf",
        title: "General Information",
        subsystem: "Identification, Lifting & Wiring",
        factory_specs: &[
            "Chassis/VIN plate: RH firewall cowl & LH dash; VQ35DE engine number RH block",
            "Pinch-weld jack points & 4-point lift pads; avoid rear diff finned cover as jack point",
            "Wiring harness connector terminal test rules (backprobe only; never force probe front)",
        ],
        diagnostic_procedures: &[
            "Inspect harness grounds and connector pin tension before condemning ECM/BCM.",
            "Disconnect negative battery terminal >= 3 min prior to SRS or harness service.",
        ],
    },
    G35FsmSectionSpec {
        code: "ma",
        pdf_filename: "ma.pdf",
        title: "Maintenance",
        subsystem: "Scheduled Fluids & Filters",
        factory_specs: &[
            "Engine oil capacity: 4.7 L (5 qt) w/ filter (5W-30 API SM/GF-4); drain plug 29-39 N-m",
            "6MT (CD009): 2.9 L 75W-85 GL-4; 5AT (RE5R05A): 10.3 L Nissan Matic J",
            "Rear diff (R200V): 1.4 L 80W-90 GL-5; Coolant total: 8.6-8.9 L (50/50 green)",
            "Wheel lug nuts: 98-118 N-m (72-87 ft-lb); Spark plugs: NGK PLFR5A-11 (1.1 mm gap)",
        ],
        diagnostic_procedures: &["Check fluid level/condition and inspect belts (4PK945 / 6PK1175) before load testing."],
    },
    G35FsmSectionSpec {
        code: "em",
        pdf_filename: "em.pdf",
        title: "Engine Mechanical",
        subsystem: "VQ35DE Valvetrain, Timing & Compression",
        factory_specs: &[
            "VQ35DE compression at 300 RPM: Std 1,275 kPa (185 psi), Min 981 kPa (142 psi), Diff <= 98 kPa (14 psi)",
            "Valve clearance (cold): Intake 0.26-0.34 mm, Exhaust 0.29-0.37 mm",
            "2006 6MT Coupe RevUp uses dual intake/exhaust CVTC; 5AT uses intake-only CVTC",
        ],
        diagnostic_procedures: &[
            "Perform dry/wet compression and leak-down test for multi-cylinder misfire (P0300).",
            "Check timing chain tensioner extension and cam phaser sprocket alignment under front cover.",
        ],
    },
    G35FsmSectionSpec {
        code: "lu",
        pdf_filename: "lu.pdf",
        title: "Engine Lubrication System",
        subsystem: "Oil Pump, Gallery & Cooler",
        factory_specs: &[
            "Oil pressure (warm @ 80 C): Idle >= 98 kPa (14 psi); 2,000 RPM >= 294 kPa (43 psi); 6,000 RPM >= 392 kPa (57 psi)",
            "Rear timing cover oil gallery gaskets prone to blowout on high-mileage VQ35DE (low oil pressure -> P0011/P0021)",
        ],
        diagnostic_procedures: &[
            "Tap mechanical oil pressure gauge at oil pressure switch port near oil filter/cooler.",
            "Inspect VTC solenoid screens for sludge or torn O-rings if pressure drops when hot.",
        ],
    },
    G35FsmSectionSpec {
        code: "co",
        pdf_filename: "co.pdf",
        title: "Engine Cooling System",
        subsystem: "Radiator, Thermostat & Bleeder",
        factory_specs: &[
            "Thermostat opens: 76.5 C (170 F); full open 90 C (194 F) >= 8.0 mm lift",
            "Radiator cap relief pressure: 78-98 kPa (11.4-14.2 psi); Fan switch ON ~95-100 C",
            "VQ35DE heater hose bleeder port on RH rear firewall pipe required to purge air pockets",
        ],
        diagnostic_procedures: &[
            "Pressure test system to 137 kPa (20 psi); bleed with spill-free funnel & rear bleeder screw.",
            "Verify both cooling fans step through Low and High speeds via IPDM active test.",
        ],
    },
    G35FsmSectionSpec {
        code: "ec",
        pdf_filename: "ec.pdf",
        title: "Engine Control System",
        subsystem: "ECM, Sensors, EVAP, Misfire & Relearns",
        factory_specs: &[
            "Target warm idle: 650 +/- 50 RPM (P/N); Base ignition timing: 15 +/- 2 deg BTDC",
            "MAF sensor at warm idle: 2.0-6.0 g/s (~1.0-1.4 V); at 2,500 RPM no load: 7.0-20.0 g/s",
            "CKP (POS) & CMP (PHASE) Hall-effect 5V/12V square wave sensors; Fuel trim normal +/- 10%",
        ],
        diagnostic_procedures: &[
            "Execute Accelerator Pedal Released Position, Throttle Valve Closed Position, and Idle Air Volume Learning (IAVL).",
            "Use ECM Pedal Dance Diagnostic Test Mode II to read/erase DTCs if OBD-II bridge is unavailable.",
        ],
    },
    G35FsmSectionSpec {
        code: "fl",
        pdf_filename: "fl.pdf",
        title: "Fuel System",
        subsystem: "Returnless Fuel Pump & Dampers",
        factory_specs: &[
            "Fuel rail pressure (returnless): ~350 kPa (51 psi) at idle and all loads",
            "Fuel pump fuse 15A in IPDM E/R; saddle tank transfer jet pump balances LH/RH halves",
        ],
        diagnostic_procedures: &["Tee fuel pressure gauge between damper and rail; verify pressure holds >= 5 min key-off."],
    },
    G35FsmSectionSpec {
        code: "ex",
        pdf_filename: "ex.pdf",
        title: "Exhaust System",
        subsystem: "Manifolds, Cats & Y-Pipe",
        factory_specs: &[
            "Dual catalytic converters (Bank 1 RH / Bank 2 LH) with upstream A/F and downstream HO2S",
            "Manifold-to-cat flange nuts: 43-55 N-m (replace exhaust crush gaskets on separation)",
        ],
        diagnostic_procedures: &["Smoke test exhaust upstream of A/F sensors before diagnosing P0420/P0430/P1273."],
    },
    G35FsmSectionSpec {
        code: "acc",
        pdf_filename: "acc.pdf",
        title: "Accelerator Control System",
        subsystem: "APP Sensor & Drive-by-Wire",
        factory_specs: &[
            "Dual redundant APP1/APP2 potentiometer tracks: APP1 ~0.65-0.95 V released, ~4.0-4.7 V WOT; APP2 ~0.5x APP1",
        ],
        diagnostic_procedures: &["Perform Accelerator Pedal Released Position Learning after APP connector or ECM service."],
    },
    G35FsmSectionSpec {
        code: "cl",
        pdf_filename: "cl.pdf",
        title: "Clutch",
        subsystem: "6MT Hydraulic Actuation & DMF",
        factory_specs: &[
            "Clutch fluid: DOT 3; Slave cylinder clevis/fork freeplay self-adjusting hydraulic",
            "Dual-mass flywheel max runout 0.1 mm; clutch pedal switch & interlock switch clearance 0.74-1.96 mm",
        ],
        diagnostic_procedures: &["Inspect CSC/slave cylinder and master pushrod for weeping behind clutch pedal."],
    },
    G35FsmSectionSpec {
        code: "mt",
        pdf_filename: "mt.pdf",
        title: "Manual Transmission",
        subsystem: "CD009 6-Speed Gearbox",
        factory_specs: &[
            "Transmission model: CD009 6-speed (2005-2007 upgraded triple-cone brass synchros)",
            "Oil fill/drain plugs: 25-34 N-m; 2.9 L 75W-85 API GL-4 only (no GL-5 sulfur)",
        ],
        diagnostic_procedures: &["Inspect reverse lamp switch and neutral position switch continuity for cruise/idle behavior."],
    },
    G35FsmSectionSpec {
        code: "at",
        pdf_filename: "at.pdf",
        title: "Automatic Transmission",
        subsystem: "RE5R05A 5-Speed Electronic AT",
        factory_specs: &[
            "RE5R05A integrated TCM inside valve body; communicates via CAN-H/CAN-L to ECM",
            "Fluid: Nissan Matic J only, check warm @ 30-50 C via bolted dipstick",
        ],
        diagnostic_procedures: &["Check AT line pressure and CAN U1000/TCM power before condemning valve body."],
    },
    G35FsmSectionSpec {
        code: "pr",
        pdf_filename: "pr.pdf",
        title: "Propeller Shaft",
        subsystem: "Carbon/Steel Driveshaft & Center Bearing",
        factory_specs: &[
            "2006 Coupe 1-piece/2-piece shaft flange bolts: 64-74 N-m; max runout 0.6 mm",
        ],
        diagnostic_procedures: &["Index-mark companion flange before unbolting to preserve balance."],
    },
    G35FsmSectionSpec {
        code: "rfd",
        pdf_filename: "rfd.pdf",
        title: "Rear Final Drive",
        subsystem: "R200V Differential & VLSD",
        factory_specs: &[
            "Final drive ratio: 3.538 (6MT VLSD) / 3.357 (5AT); Ring gear backlash 0.10-0.15 mm",
            "Diff rear cover bush fluid check: inspect for black silicone tear indicating torn rear subframe bushing",
        ],
        diagnostic_procedures: &["Check axle stub splines and VLSD preload if clunking on decel/accel transitions."],
    },
    G35FsmSectionSpec {
        code: "fax",
        pdf_filename: "fax.pdf",
        title: "Front Axle",
        subsystem: "Front Hubs & Wheel Bearings",
        factory_specs: &[
            "Front wheel bearing locknut: 118-157 N-m (stake/cotter); Max axial play 0.05 mm",
            "Hub-to-knuckle 4 bolts: 73-93 N-m; ABS tone ring magnetic encoder built into hub seal",
        ],
        diagnostic_procedures: &["Inspect front wheel speed sensor air gap & magnetic encoder cleanliness for VDC/ABS codes."],
    },
    G35FsmSectionSpec {
        code: "rax",
        pdf_filename: "rax.pdf",
        title: "Rear Axle",
        subsystem: "Rear Half-Shafts & Bearings",
        factory_specs: &[
            "Rear axle spindle nut: 206-274 N-m (152-202 ft-lb) with new cotter pin",
            "6-bolt inner half-shaft flange bolts: 59-74 N-m; common axle-click solved by greasing hub splines",
        ],
        diagnostic_procedures: &["Torque spindle nut and check CV boots + rear ABS sensor pulse."],
    },
    G35FsmSectionSpec {
        code: "fsu",
        pdf_filename: "fsu.pdf",
        title: "Front Suspension",
        subsystem: "Multi-Link Aluminum Front Arms",
        factory_specs: &[
            "Front camber: -0 deg 55' to +0 deg 35' (Coupe sport); Caster: +7 deg 20' to +8 deg 50'",
            "Compression rod (lower curved arm) & front lower link inner bushings prone to tear; torque bushings at curb weight",
        ],
        diagnostic_procedures: &["Pry-check compression rod ball joint & upper control arm ball joint play unloaded."],
    },
    G35FsmSectionSpec {
        code: "rsu",
        pdf_filename: "rsu.pdf",
        title: "Rear Suspension",
        subsystem: "Multi-Link Rear Camber/Toe Arms",
        factory_specs: &[
            "Rear camber: -1 deg 55' to -0 deg 55'; Total toe-in: 0-4 mm (camber & toe eccentric bolts)",
            "Torque all rubber suspension link bolts with vehicle resting at normal curb ride height",
        ],
        diagnostic_procedures: &["Inspect rear spring bucket & toe link eccentric washers if uneven inner tire wear occurs."],
    },
    G35FsmSectionSpec {
        code: "br",
        pdf_filename: "br.pdf",
        title: "Brake System",
        subsystem: "Hydraulics, Calipers & Rotors",
        factory_specs: &[
            "2006 Coupe 2-piston front rotors: 320x28 mm (min thickness 26.0 mm); Rear: 308x16 mm (min 14.0 mm)",
            "Caliper torque member bolts: Front 123-157 N-m, Rear 72-97 N-m; Max rotor runout 0.05 mm",
        ],
        diagnostic_procedures: &["Bleed order: RR -> LF -> LR -> RF with DOT 3/4; verify brake booster vacuum check valve."],
    },
    G35FsmSectionSpec {
        code: "pb",
        pdf_filename: "pb.pdf",
        title: "Parking Brake System",
        subsystem: "Rear Drum-in-Hat Shoes & Cables",
        factory_specs: &[
            "Parking brake pedal/lever stroke: 6-7 notches (hand lever) / 4-5 notches (foot pedal) at 196 N",
            "Shoe minimum lining thickness: 1.5 mm; Drum ID wear limit: 173.0 mm",
        ],
        diagnostic_procedures: &["Adjust star-wheel through rotor access hole until locked, then back off 5-6 clicks."],
    },
    G35FsmSectionSpec {
        code: "brc",
        pdf_filename: "brc.pdf",
        title: "Brake Control System",
        subsystem: "ABS / EBD / VDC & Steering Angle Sensor",
        factory_specs: &[
            "VDC/ABS actuator communicates with ECM, Steering Angle Sensor (STRG), and Yaw/G-sensor via CAN",
            "Low system voltage (< 10.5 V) sets C1109 Battery Voltage Abnormal; alignment change sets C1143",
        ],
        diagnostic_procedures: &[
            "Run Steering Angle Sensor Neutral Position Adjustment on level ground after steering/alignment work.",
            "Inspect brake fluid level switch & stop lamp switch (VDC OFF + SLIP warning lights trigger together).",
        ],
    },
    G35FsmSectionSpec {
        code: "ps",
        pdf_filename: "ps.pdf",
        title: "Power Steering System",
        subsystem: "Rack & Pinion, Pump & Pressure Switch",
        factory_specs: &[
            "Fluid: Nissan PSF or Dexron VI ATF; Pump relief pressure ~8,330-9,020 kPa",
            "PSP sensor feeds ECM to bump idle speed ~50-100 RPM during stationary lock turns",
        ],
        diagnostic_procedures: &["Inspect return hose clamps and rack bellows for ATF seepage."],
    },
    G35FsmSectionSpec {
        code: "sb",
        pdf_filename: "sb.pdf",
        title: "Seat Belts",
        subsystem: "Pretensioners & Coupe Extender",
        factory_specs: &[
            "Anchor bolts: 43-55 N-m; Pyrotechnic pretensioners controlled by Diagnosis Sensor Unit",
        ],
        diagnostic_procedures: &["Never test pretensioner squibs with an analog ohmmeter; use Consult/SRS diagnostic blink codes."],
    },
    G35FsmSectionSpec {
        code: "srs",
        pdf_filename: "srs.pdf",
        title: "Supplemental Restraint System (SRS)",
        subsystem: "Airbags, Spiral Cable & Occupant Sensor",
        factory_specs: &[
            "Wait >= 3 minutes after disconnecting negative battery before unplugging yellow SRS connectors",
            "Driver module spiral cable (clockspring) common source of B1049 Open Circuit",
        ],
        diagnostic_procedures: &[
            "Read SRS flash codes via ignition ON/door-switch diagnostic mode or OBD-II SRS scanner.",
            "Reset SRS warning lamp using 7-second ignition ON / 3-second OFF cycle after repair.",
        ],
    },
    G35FsmSectionSpec {
        code: "bl",
        pdf_filename: "bl.pdf",
        title: "Body, Lock & Security System",
        subsystem: "NATS IVIS Immobilizer, Doors & Trunk",
        factory_specs: &[
            "Coupe frameless door glass auto-drops ~10 mm when handle switch trips; requires window motor limit reset after battery loss",
            "NATS antenna amp around ignition key cylinder unlocks ECM fuel/spark via BCM",
        ],
        diagnostic_procedures: &["Check NATS security indicator LED steady-on vs blinking when key turns ON."],
    },
    G35FsmSectionSpec {
        code: "gw",
        pdf_filename: "gw.pdf",
        title: "Glasses, Window System & Mirrors",
        subsystem: "Frameless Coupe Power Windows & Reset",
        factory_specs: &[
            "Coupe window regulator motor hall sensor requires limit switch initialization after disconnect",
        ],
        diagnostic_procedures: &[
            "Window Reset: Close door, hold switch UP until closed + 3 sec, open fully, hold reset button on motor 5 sec while rolling up.",
        ],
    },
    G35FsmSectionSpec {
        code: "rf",
        pdf_filename: "rf.pdf",
        title: "Roof",
        subsystem: "Sunroof Motor & Headliner",
        factory_specs: &["Sunroof motor limit switch reset: Hold TILT UP until cycle completes and motor stops."],
        diagnostic_procedures: &["Clear front A-pillar sunroof drain tubes if passenger footwell BCM carpet dampness occurs."],
    },
    G35FsmSectionSpec {
        code: "ei",
        pdf_filename: "ei.pdf",
        title: "Exterior & Interior",
        subsystem: "Bumpers, Trim & Coupe Aero Panels",
        factory_specs: &["Front bumper fascia retainers and undertray splash shield fastener map"],
        diagnostic_procedures: &["Remove undertray cleanly before oil filter, radiator drain, or lower crank sensor access."],
    },
    G35FsmSectionSpec {
        code: "ip",
        pdf_filename: "ip.pdf",
        title: "Instrument Panel",
        subsystem: "Dash Carrier & HVAC Finisher",
        factory_specs: &["Double-DIN integrated radio/AC finisher screws & clock spring removal sequence"],
        diagnostic_procedures: &["Protect center console finisher when removing HVAC/AV amplifier assembly."],
    },
    G35FsmSectionSpec {
        code: "se",
        pdf_filename: "se.pdf",
        title: "Seat",
        subsystem: "Power Coupe Seats & Side Airbags",
        factory_specs: &["Seat mounting bolts: 43-55 N-m; Coupe walk-in switch & seat weight sensor"],
        diagnostic_procedures: &["Disconnect battery >= 3 min before unplugging under-seat yellow side-airbag harness."],
    },
    G35FsmSectionSpec {
        code: "atc",
        pdf_filename: "atc.pdf",
        title: "Automatic Air Conditioner",
        subsystem: "Dual-Zone HVAC & Mode Doors",
        factory_specs: &[
            "Refrigerant: R-134a 550 +/- 50 g; Compressor oil: Nissan Type S 150 ml",
            "Unified A/C Auto Amp integrated on audio/HVAC board; self-diag via OFF + 5-sec temperature cycle",
        ],
        diagnostic_procedures: &["Run AC Auto Amp self-diagnosis (mode 1-5) for sunload, intake, and blend-door feedback."],
    },
    G35FsmSectionSpec {
        code: "sc",
        pdf_filename: "sc.pdf",
        title: "Starting & Charging System",
        subsystem: "Battery, Starter & Alternator",
        factory_specs: &[
            "Battery resting OCV >= 12.6 V; Cranking >= 9.6 V; Charging regulated voltage: 13.8-14.7 V",
            "Alternator rated output: 110A @ 5,000 RPM; IPDM E/R Starter Relay controls terminal 50",
        ],
        diagnostic_procedures: &[
            "Verify battery negative cable body ground & engine-to-chassis ground strap resistance < 0.1 ohm.",
            "Confirm alternator sense fuse (10A) and IPDM relay before replacing alternator/starter.",
        ],
    },
    G35FsmSectionSpec {
        code: "lt",
        pdf_filename: "lt.pdf",
        title: "Lighting System",
        subsystem: "HID Xenon Headlamps & LED Tails",
        factory_specs: &[
            "2006 Coupe Projector HID: D2S 35W ballast beneath headlamp; LED tail lamp assemblies",
            "Headlamp & fog relays integrated inside IPDM E/R (passenger battery cowl box)",
        ],
        diagnostic_procedures: &["Run IPDM Auto Active Test (10x driver door switch within 20s) to cycle lamps and fans."],
    },
    G35FsmSectionSpec {
        code: "di",
        pdf_filename: "di.pdf",
        title: "Driver Information System",
        subsystem: "Combination Meter, Fuel Sender & TPMS",
        factory_specs: &[
            "Unified Meter & A/C Amp communicates with ECM/BCM over CAN; Fuel sender dual float (Main + Sub)",
            "Cluster gauge sweep self-test via trip reset + ignition sequence",
        ],
        diagnostic_procedures: &["Clean fuel level sender resistor cards if gauge sticks at 1/2 or triggers false empty."],
    },
    G35FsmSectionSpec {
        code: "ww",
        pdf_filename: "ww.pdf",
        title: "Wiper, Washer & Horn",
        subsystem: "IPDM Controlled Wipers & Horn",
        factory_specs: &["Wiper motor relays live inside IPDM E/R; controlled via BCM CAN command"],
        diagnostic_procedures: &["Use IPDM Auto Active Test to separate wiper motor/linkage faults from combo switch."],
    },
    G35FsmSectionSpec {
        code: "bcs",
        pdf_filename: "bcs.pdf",
        title: "Body Control System",
        subsystem: "BCM & Keyless / Interior Logic",
        factory_specs: &[
            "BCM located behind passenger kick panel (RH footwell); susceptible to sunroof/windshield water ingress",
        ],
        diagnostic_procedures: &["Inspect BCM connectors M18/M19/M20 for green corrosion if interior/lock/CAN glitches occur."],
    },
    G35FsmSectionSpec {
        code: "lan",
        pdf_filename: "lan.pdf",
        title: "LAN System",
        subsystem: "CAN Bus & UART Communication",
        factory_specs: &[
            "High-speed CAN (500 kbps) pins 6 (CAN-H) & 14 (CAN-L) at DLC; key-off resistance 54-66 ohm (two 120 ohm terminators in ECM & Meter)",
            "U1000/U1001 indicates CAN bus communication timeout or missing termination/ground",
        ],
        diagnostic_procedures: &[
            "Disconnect negative battery, measure DLC Pin 6 to Pin 14 = ~60 ohm (120 ohm = open bus/missing ECM or cluster).",
            "Check ECM/IPDM/ABS/BCM ground bolts on radiator core support and engine timing cover.",
        ],
    },
    G35FsmSectionSpec {
        code: "av",
        pdf_filename: "av.pdf",
        title: "Audio, Visual & Telephone System",
        subsystem: "Bose Audio, Navi & Amplifier",
        factory_specs: &[
            "Bose amplifier in trunk LH side; Steering wheel audio switches use resistive ladder to AV unit",
        ],
        diagnostic_procedures: &["Check Bose amp wake-up signal & audio/HVAC unified board solder joints if HVAC/radio freeze."],
    },
    G35FsmSectionSpec {
        code: "acs",
        pdf_filename: "acs.pdf",
        title: "Auto Cruise Control System",
        subsystem: "ASCD Steering Switches & Clutch/Brake Interlocks",
        factory_specs: &[
            "ASCD switches share spiral cable; Cancel switches on brake pedal (2 switches) & 6MT clutch pedal",
        ],
        diagnostic_procedures: &["Verify brake/clutch cancel switches adjust cleanly so SET light does not flash."],
    },
    G35FsmSectionSpec {
        code: "pg",
        pdf_filename: "pg.pdf",
        title: "Power Supply, Ground & Circuit Elements",
        subsystem: "Fusible Links, IPDM E/R & Ground Topology",
        factory_specs: &[
            "Battery positive fusible link block; IPDM E/R behind battery cowl; Interior fuse block LH driver kick panel",
            "Critical ECM/Sensor grounds: F14/F16 on engine intake collector/timing cover",
        ],
        diagnostic_procedures: &["Voltage-drop test battery positive to IPDM & engine ground straps under crank/fan load."],
    },
    G35FsmSectionSpec {
        code: "idx",
        pdf_filename: "idx.pdf",
        title: "Alphabetical Index",
        subsystem: "Master Cross-Reference",
        factory_specs: &["Master alphabetical keyword index across all 41 functional 2006 G35 Coupe FSM sections"],
        diagnostic_procedures: &["Cross-reference system names to exact 2-3 letter FSM PDF files."],
    },
];

/// Returns all 42 canonical sections of the 2006 Infiniti G35 Coupe NICOclub FSM.
pub fn canonical_g35_2006_fsm_catalog() -> &'static [G35FsmSectionSpec] {
    CANONICAL_G35_2006_FSM_CATALOG
}

fn sha256_hex(bytes: &[u8]) -> String {
    bytes_to_hex(&Sha256::digest(bytes))
}

fn render_g35_spec_card(section: &G35FsmSectionSpec, status: &G35FsmSectionStatus) -> String {
    let mut out = format!(
        "# 2006 Infiniti G35 Coupe FSM — {} (`{}`)\n\n",
        section.title, section.pdf_filename
    );
    out.push_str(&format!("- **Section Code:** `{}`\n", section.code));
    out.push_str(&format!("- **Subsystem:** {}\n", section.subsystem));
    out.push_str(&format!("- **PDF Path:** `{}`\n", status.pdf_path));
    out.push_str(&format!(
        "- **PDF Present:** {} ({} bytes)\n",
        if status.pdf_present { "YES" } else { "NO (awaiting NICOclub PDF drop)" },
        status.pdf_bytes
    ));
    if let Some(hash) = &status.pdf_sha256 {
        out.push_str(&format!("- **SHA-256:** `{}`\n", hash));
    }
    out.push_str("\n## Factory Specifications\n");
    for spec in section.factory_specs {
        out.push_str(&format!("- {}\n", spec));
    }
    out.push_str("\n## Diagnostic Procedures\n");
    for proc_step in section.diagnostic_procedures {
        out.push_str(&format!("- {}\n", proc_step));
    }
    out
}

fn sanitize_pdf_ascii(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '°' => out.push_str(" deg"),
            '±' => out.push_str("+/-"),
            'Ω' => out.push_str(" ohm"),
            '→' => out.push_str("->"),
            '—' | '–' => out.push('-'),
            c if (' '..='~').contains(&c) => out.push(c),
            _ => out.push(' '),
        }
    }
    out
}

fn escape_pdf_literal(input: &str) -> String {
    let ascii = sanitize_pdf_ascii(input);
    let mut escaped = String::with_capacity(ascii.len() + 8);
    for ch in ascii.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '(' => escaped.push_str("\\("),
            ')' => escaped.push_str("\\)"),
            c => escaped.push(c),
        }
    }
    escaped
}

fn wrap_pdf_line(text: &str, max_cols: usize) -> Vec<String> {
    let clean = sanitize_pdf_ascii(text);
    if clean.len() <= max_cols {
        return vec![clean];
    }
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in clean.split_whitespace() {
        if current.is_empty() {
            current.push_str(word);
        } else if current.len() + 1 + word.len() <= max_cols {
            current.push(' ');
            current.push_str(word);
        } else {
            lines.push(current);
            current = word.to_string();
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

struct PdfTextLine {
    bold: bool,
    size_pt: u8,
    leading_pt: u16,
    text: String,
}

fn build_pdf14_document(lines: &[PdfTextLine]) -> Vec<u8> {
    const PAGE_TOP_Y: i32 = 748;
    const PAGE_BOTTOM_Y: i32 = 50;
    const MARGIN_X: i32 = 46;

    let mut page_streams: Vec<Vec<u8>> = Vec::new();
    let mut cur_stream = String::new();
    let mut cur_y = PAGE_TOP_Y;

    let start_page = |stream: &mut String, y: &mut i32| {
        stream.clear();
        *y = PAGE_TOP_Y;
    };
    start_page(&mut cur_stream, &mut cur_y);

    for line in lines {
        let step = i32::from(line.leading_pt);
        if cur_y - step < PAGE_BOTTOM_Y && !cur_stream.is_empty() {
            page_streams.push(cur_stream.as_bytes().to_vec());
            start_page(&mut cur_stream, &mut cur_y);
        }
        if !line.text.is_empty() {
            let font = if line.bold { "F2" } else { "F1" };
            let escaped = escape_pdf_literal(&line.text);
            cur_stream.push_str(&format!(
                "BT /{} {} Tf 1 0 0 1 {} {} Tm ({}) Tj ET\n",
                font, line.size_pt, MARGIN_X, cur_y, escaped
            ));
        }
        cur_y -= step;
    }
    if !cur_stream.is_empty() || page_streams.is_empty() {
        page_streams.push(cur_stream.into_bytes());
    }

    let mut objects: Vec<Vec<u8>> = Vec::new();
    // 1: Catalog, 2: Pages placeholder, 3: Helvetica, 4: Helvetica-Bold
    objects.push(b"<< /Type /Catalog /Pages 2 0 R >>".to_vec());
    objects.push(Vec::new()); // filled after page IDs are known
    objects.push(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec());
    objects.push(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>".to_vec());

    let mut page_obj_ids = Vec::with_capacity(page_streams.len());
    for stream_bytes in page_streams {
        let page_obj_id = objects.len() + 1;
        let content_obj_id = page_obj_id + 1;
        page_obj_ids.push(page_obj_id);

        let page_dict = format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {} 0 R >>",
            content_obj_id
        );
        objects.push(page_dict.into_bytes());

        let mut content_obj = format!("<< /Length {} >>\nstream\n", stream_bytes.len()).into_bytes();
        content_obj.extend_from_slice(&stream_bytes);
        content_obj.extend_from_slice(b"\nendstream");
        objects.push(content_obj);
    }

    let kids_refs: Vec<String> = page_obj_ids.iter().map(|id| format!("{} 0 R", id)).collect();
    objects[1] = format!(
        "<< /Type /Pages /Kids [ {} ] /Count {} >>",
        kids_refs.join(" "),
        page_obj_ids.len()
    )
    .into_bytes();

    let mut pdf = Vec::new();
    pdf.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");

    let mut offsets = Vec::with_capacity(objects.len());
    for (idx, body) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        pdf.extend_from_slice(format!("{} 0 obj\n", idx + 1).as_bytes());
        pdf.extend_from_slice(body);
        pdf.extend_from_slice(b"\nendobj\n");
    }

    let xref_offset = pdf.len();
    pdf.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
    pdf.extend_from_slice(b"0000000000 65535 f \n");
    for offset in offsets {
        pdf.extend_from_slice(format!("{:010} 00000 n \n", offset).as_bytes());
    }
    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{}\n%%EOF\n",
            objects.len() + 1,
            xref_offset
        )
        .as_bytes(),
    );
    pdf
}

fn push_pdf_wrapped(
    lines: &mut Vec<PdfTextLine>,
    text: &str,
    bold: bool,
    size_pt: u8,
    leading_pt: u16,
    cols: usize,
) {
    for wrapped in wrap_pdf_line(text, cols) {
        lines.push(PdfTextLine {
            bold,
            size_pt,
            leading_pt,
            text: wrapped,
        });
    }
}

fn push_pdf_blank(lines: &mut Vec<PdfTextLine>, leading_pt: u16) {
    lines.push(PdfTextLine {
        bold: false,
        size_pt: 9,
        leading_pt,
        text: String::new(),
    });
}

/// Compiles a standalone standards-compliant PDF 1.4 offline reference dossier for one 2006 G35 Coupe FSM section.
pub fn render_g35_section_pdf_bytes(spec: &G35FsmSectionSpec) -> Vec<u8> {
    let mut lines: Vec<PdfTextLine> = Vec::new();

    push_pdf_wrapped(
        &mut lines,
        "2006 Infiniti G35 Coupe (CV35 / V35 / VQ35DE) - Offline FSM Diagnostic PDF",
        true,
        13,
        18,
        74,
    );
    push_pdf_wrapped(
        &mut lines,
        &format!("Section: {} ({}) | Subsystem: {}", spec.title, spec.pdf_filename, spec.subsystem),
        true,
        10,
        15,
        86,
    );
    push_pdf_wrapped(
        &mut lines,
        &format!("Section Code: {} | Kuroshio Pi Vehicle Vault Reference", spec.code),
        false,
        9,
        13,
        92,
    );
    push_pdf_blank(&mut lines, 8);

    push_pdf_wrapped(&mut lines, "1. Factory Specifications", true, 11, 15, 84);
    for item in spec.factory_specs {
        push_pdf_wrapped(&mut lines, &format!("* {}", item), false, 9, 13, 92);
    }
    push_pdf_blank(&mut lines, 8);

    push_pdf_wrapped(&mut lines, "2. Factory Diagnostic Procedures", true, 11, 15, 84);
    for step in spec.diagnostic_procedures {
        push_pdf_wrapped(&mut lines, &format!("* {}", step), false, 9, 13, 92);
    }

    let section_dtcs: Vec<&G35DtcRule> = G35_DTC_RULES
        .iter()
        .filter(|r| r.fsm_section == spec.code)
        .collect();
    if !section_dtcs.is_empty() {
        push_pdf_blank(&mut lines, 8);
        push_pdf_wrapped(
            &mut lines,
            &format!("3. Mapped OBD-II DTC Diagnostics ({}.pdf)", spec.code),
            true,
            11,
            15,
            84,
        );
        for dtc in section_dtcs {
            push_pdf_blank(&mut lines, 4);
            push_pdf_wrapped(&mut lines, &format!("{} - {}", dtc.code, dtc.title), true, 10, 14, 86);
            push_pdf_wrapped(
                &mut lines,
                &format!("  Location: {}", dtc.v35_coupe_location),
                false,
                9,
                12,
                92,
            );
            for cause in dtc.root_causes {
                push_pdf_wrapped(&mut lines, &format!("  - Cause: {}", cause), false, 9, 12, 92);
            }
            for step in dtc.verification_and_relearn_steps {
                push_pdf_wrapped(&mut lines, &format!("  - Verify/Relearn: {}", step), false, 9, 12, 92);
            }
        }
    }

    push_pdf_blank(&mut lines, 8);
    push_pdf_wrapped(
        &mut lines,
        "4. Standard V35 / VQ35DE Factory Relearn & Reset Quick Reference",
        true,
        11,
        15,
        84,
    );
    let relearns = [
        "ECM Pedal Dance Reset: Key ON 3s -> pump pedal 5x in 5s -> wait 7s -> hold pedal 10s (CEL blinks) -> release; hold 10s again to clear DTCs.",
        "Throttle Valve Closed Position Learning: Key ON >= 2s -> Key OFF >= 10s -> Key ON >= 2s -> Key OFF >= 10s.",
        "Idle Air Volume Learning (IAVL): Coolant 70-99 C, battery >= 12.9 V, loads OFF -> Key ON 3s -> 5x pedal in 5s -> wait 7s -> hold pedal ~20s until CEL stops blinking -> release within 3s -> start & idle 20s.",
        "Steering Angle Sensor Neutral Adjustment (C1143): Wheels straight on level surface -> reset SAS zero point -> drive straight > 15 km/h to clear VDC/SLIP.",
    ];
    for r in relearns {
        push_pdf_wrapped(&mut lines, &format!("* {}", r), false, 9, 13, 92);
    }

    build_pdf14_document(&lines)
}

/// Synthesizes all 42 offline 2006 G35 Coupe FSM PDFs into `target_dir`, preserving any existing PDF > 64 KB.
pub fn synthesize_offline_g35_fsm_pdfs(target_dir: &Path) -> Result<Vec<String>, std::io::Error> {
    const FULL_MANUAL_PRESERVE_BYTES: u64 = 65_536;
    fs::create_dir_all(target_dir)?;

    let mut synthesized = Vec::new();
    for spec in canonical_g35_2006_fsm_catalog() {
        let dest = target_dir.join(spec.pdf_filename);
        if dest.is_file() && fs::metadata(&dest)?.len() > FULL_MANUAL_PRESERVE_BYTES {
            continue;
        }
        let pdf_bytes = render_g35_section_pdf_bytes(spec);
        fs::write(&dest, pdf_bytes)?;
        synthesized.push(spec.pdf_filename.to_string());
    }
    synthesized.sort();
    Ok(synthesized)
}

/// Copies matching 2006 G35 Coupe FSM PDFs (case-insensitive) from `source_dir` into `<vault_dir>/pdfs/`.
pub fn ingest_g35_fsm_pdfs(source_dir: &Path, vault_dir: &Path) -> Result<Vec<String>, std::io::Error> {
    let pdfs_dir = vault_dir.join("pdfs");
    fs::create_dir_all(&pdfs_dir)?;

    if !source_dir.exists() {
        return Ok(Vec::new());
    }

    let mut ingested = Vec::new();
    for entry in fs::read_dir(source_dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let lower = fname.to_ascii_lowercase();
        if let Some(spec) = canonical_g35_2006_fsm_catalog()
            .iter()
            .find(|s| s.pdf_filename == lower)
        {
            let dest = pdfs_dir.join(spec.pdf_filename);
            fs::copy(&path, &dest)?;
            ingested.push(spec.pdf_filename.to_string());
        }
    }
    ingested.sort();
    Ok(ingested)
}

/// Generates `<vault_dir>/specs/<code>.md` reference cards and `<vault_dir>/fsm_manifest.json`.
pub fn sync_g35_fsm_vault(vault_dir: &Path) -> Result<G35FsmVaultManifest, std::io::Error> {
    let pdfs_dir = vault_dir.join("pdfs");
    let specs_dir = vault_dir.join("specs");
    fs::create_dir_all(&pdfs_dir)?;
    fs::create_dir_all(&specs_dir)?;

    let mut sections = Vec::with_capacity(canonical_g35_2006_fsm_catalog().len());
    let mut missing_pdfs = Vec::new();
    let mut present_pdfs = 0usize;

    for spec in canonical_g35_2006_fsm_catalog() {
        let pdf_path = pdfs_dir.join(spec.pdf_filename);
        let spec_card_path = specs_dir.join(format!("{}.md", spec.code));

        let (pdf_present, pdf_bytes, pdf_sha256) = if pdf_path.is_file() {
            let bytes = fs::read(&pdf_path)?;
            present_pdfs += 1;
            (true, bytes.len() as u64, Some(sha256_hex(&bytes)))
        } else {
            missing_pdfs.push(spec.pdf_filename.to_string());
            (false, 0, None)
        };

        let status = G35FsmSectionStatus {
            code: spec.code.to_string(),
            pdf_filename: spec.pdf_filename.to_string(),
            title: spec.title.to_string(),
            subsystem: spec.subsystem.to_string(),
            pdf_present,
            pdf_bytes,
            pdf_sha256,
            pdf_path: pdf_path.to_string_lossy().into_owned(),
            spec_card_path: spec_card_path.to_string_lossy().into_owned(),
            factory_specs: spec.factory_specs.iter().map(|s| (*s).to_string()).collect(),
            diagnostic_procedures: spec
                .diagnostic_procedures
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        };

        let card_md = render_g35_spec_card(spec, &status);
        fs::write(&spec_card_path, card_md)?;
        sections.push(status);
    }

    let now_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let manifest = G35FsmVaultManifest {
        vehicle_profile: "2006 Infiniti G35 Coupe (V35 / VQ35DE)".to_string(),
        model_year: 2006,
        chassis_code: "CV35 / V35 Coupe".to_string(),
        engine_code: "VQ35DE 3.5L V6".to_string(),
        vault_dir: vault_dir.to_string_lossy().into_owned(),
        generated_at_epoch_sec: now_sec,
        total_sections: sections.len(),
        present_pdfs,
        missing_pdfs,
        sections,
    };

    let manifest_json = serde_json::to_string_pretty(&manifest)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    fs::write(vault_dir.join("fsm_manifest.json"), manifest_json)?;

    Ok(manifest)
}

struct G35DtcRule {
    code: &'static str,
    title: &'static str,
    fsm_section: &'static str,
    subsystem: &'static str,
    v35_coupe_location: &'static str,
    root_causes: &'static [&'static str],
    verification_and_relearn_steps: &'static [&'static str],
}

const G35_DTC_RULES: &[G35DtcRule] = &[
    G35DtcRule {
        code: "P0300",
        title: "Random / Multiple Cylinder Misfire Detected",
        fsm_section: "ec",
        subsystem: "Ignition, Fuel & Mechanical",
        v35_coupe_location: "VQ35DE upper plenum / 6x ignition coils & fuel rail injectors",
        root_causes: &[
            "Oil-fouled spark plug wells (leaking valve cover spark plug tube seals)",
            "Failed coil pack or swapped coil harness connectors on cylinders 4 & 6",
            "Vacuum leak at intake plenum / PCV hose or low fuel pressure (< 350 kPa)",
        ],
        verification_and_relearn_steps: &[
            "Inspect spark plug tubes for oil pooling; swap suspected coil to trace misfire count.",
            "Check fuel rail pressure (~51 psi / 350 kPa) and compression (min 142 psi).",
        ],
    },
    G35DtcRule {
        code: "P0335",
        title: "Crankshaft Position Sensor (POS) Circuit",
        fsm_section: "ec",
        subsystem: "Engine Timing Sensors",
        v35_coupe_location: "Lower bellhousing bottom window between engine block and transmission",
        root_causes: &[
            "Failing CKP (POS) Hall-effect sensor (heat soak stall / hard restart)",
            "Oil contamination on sensor tip or damaged harness near bellhousing",
            "Degraded ECM ground or starter/flywheel signal ring damage",
        ],
        verification_and_relearn_steps: &[
            "Check 12V supply, ground, and 5V reference pulse at CKP connector (replace with OEM Hitachi).",
            "Clear DTCs and confirm hot restart stability without tachometer drop-out.",
        ],
    },
    G35DtcRule {
        code: "P0340",
        title: "Camshaft Position Sensor (PHASE) Circuit Bank 1",
        fsm_section: "ec",
        subsystem: "Engine Timing Sensors",
        v35_coupe_location: "Bank 1 (Passenger / RH rear cylinder head; straight-body or angled sensor by trim)",
        root_causes: &[
            "Heat-failed Bank 1 CMP (PHASE) sensor (classic VQ35DE limp/stalling failure)",
            "Sensor harness clip loose or oil intrusion at connector seal",
            "Timing chain stretch or low oil pressure affecting cam phase",
        ],
        verification_and_relearn_steps: &[
            "Replace Bank 1 CMP with OEM Hitachi sensor and check P0345 Bank 2 sensor as preventative pair.",
            "Verify 12V ignition feed, sensor ground, and clean 5V pulse to ECM.",
        ],
    },
    G35DtcRule {
        code: "P0345",
        title: "Camshaft Position Sensor (PHASE) Circuit Bank 2",
        fsm_section: "ec",
        subsystem: "Engine Timing Sensors",
        v35_coupe_location: "Bank 2 (Driver / LH rear cylinder head, angled housing behind plenum)",
        root_causes: &[
            "Failed Bank 2 CMP (PHASE) sensor",
            "Open/short in LH rear harness branch or contaminated connector",
        ],
        verification_and_relearn_steps: &[
            "Check 12V power and ground at Bank 2 CMP plug; install OEM Hitachi angled sensor.",
            "Perform ECM Pedal Dance reset / clear DTCs and verify hot idle restart.",
        ],
    },
    G35DtcRule {
        code: "P0011",
        title: "Intake Valve Timing Control (IVT) Performance Bank 1",
        fsm_section: "ec",
        subsystem: "CVTC Variable Valve Timing",
        v35_coupe_location: "Bank 1 (RH) front timing cover IVT solenoid & rear gallery",
        root_causes: &[
            "Low engine oil level or degraded oil pressure from blown rear timing gallery gaskets (see lu.pdf)",
            "Clogged/sticking Bank 1 IVT solenoid plunger or torn O-ring",
        ],
        verification_and_relearn_steps: &[
            "Check oil level immediately and measure hot idle oil pressure (>= 14 psi).",
            "Command Bank 1 IVT solenoid active test; inspect resistance (~7.0-7.5 ohm @ 20 C).",
        ],
    },
    G35DtcRule {
        code: "P0021",
        title: "Intake Valve Timing Control (IVT) Performance Bank 2",
        fsm_section: "ec",
        subsystem: "CVTC Variable Valve Timing",
        v35_coupe_location: "Bank 2 (LH) front timing cover IVT solenoid & cam sprocket",
        root_causes: &[
            "Insufficient oil pressure (< 14 psi hot idle / < 43 psi @ 2,000 RPM) from gallery gasket",
            "Sticking Bank 2 IVT solenoid or sludged oil screen",
        ],
        verification_and_relearn_steps: &[
            "Verify mechanical oil pressure at oil cooler port before replacing solenoids.",
            "Bench-test IVT solenoid with 12V pulse and inspect oil control passages.",
        ],
    },
    G35DtcRule {
        code: "P0014",
        title: "Exhaust Valve Timing Control Performance Bank 1 (2006 6MT RevUp)",
        fsm_section: "ec",
        subsystem: "RevUp Exhaust Retarder Timing",
        v35_coupe_location: "Bank 1 (RH) rear exhaust cam retarder solenoid cover",
        root_causes: &[
            "Low oil pressure or dirty oil starving RevUp magnetic exhaust retarder",
            "Sticking Bank 1 exhaust timing solenoid or worn magnetic clutch ring",
        ],
        verification_and_relearn_steps: &[
            "Verify oil pressure and inspect Bank 1 exhaust magnetic retarder coil resistance.",
            "Check brush contact wear inside RH exhaust timing cover.",
        ],
    },
    G35DtcRule {
        code: "P0024",
        title: "Exhaust Valve Timing Control Performance Bank 2 (2006 6MT RevUp)",
        fsm_section: "ec",
        subsystem: "RevUp Exhaust Retarder Timing",
        v35_coupe_location: "Bank 2 (LH) rear exhaust cam retarder solenoid cover",
        root_causes: &[
            "Low oil pressure or contaminated exhaust retarder magnet ring",
            "Bank 2 exhaust timing control solenoid electrical/mechanical bind",
        ],
        verification_and_relearn_steps: &[
            "Inspect LH exhaust retarder cover brushes and test coil resistance.",
            "Confirm oil pressure meets lu.pdf hot minimums.",
        ],
    },
    G35DtcRule {
        code: "P0171",
        title: "System Too Lean Bank 1",
        fsm_section: "ec",
        subsystem: "Air / Fuel Metering",
        v35_coupe_location: "Intake accordion tube, PCV hose, MAF housing & Bank 1 exhaust flange",
        root_causes: &[
            "Cracked ribbed rubber intake boot after MAF sensor or torn PCV hose",
            "Contaminated MAF hot-wire element or weak fuel pump (< 51 psi)",
            "Exhaust leak upstream of Bank 1 A/F sensor",
        ],
        verification_and_relearn_steps: &[
            "Smoke test intake tract from airbox to plenum; inspect MAF g/s at idle (2.0-6.0 g/s).",
            "Monitor STFT+LTFT Bank 1 vs Bank 2 at idle and 2,500 RPM.",
        ],
    },
    G35DtcRule {
        code: "P0174",
        title: "System Too Lean Bank 2",
        fsm_section: "ec",
        subsystem: "Air / Fuel Metering",
        v35_coupe_location: "Intake ducting, plenum gaskets & Bank 2 exhaust flange",
        root_causes: &[
            "Unmetered vacuum leak downstream of MAF affecting Bank 2",
            "Bank 2 exhaust leak pulling false O2 into A/F sensor",
            "Dirty MAF sensor or failing fuel pump",
        ],
        verification_and_relearn_steps: &[
            "Smoke test intake & Bank 2 manifold-to-cat joint; clean MAF with dedicated MAF cleaner.",
            "Verify fuel pressure holds steady at 350 kPa (51 psi).",
        ],
    },
    G35DtcRule {
        code: "P0420",
        title: "Catalyst System Efficiency Below Threshold Bank 1",
        fsm_section: "ec",
        subsystem: "Three-Way Catalyst & HO2S",
        v35_coupe_location: "Bank 1 (RH) catalytic converter & downstream heated O2 sensor",
        root_causes: &[
            "Degraded Bank 1 catalytic converter substrate (oil burn or age)",
            "Exhaust leak between upstream A/F and downstream HO2S",
            "Sluggish downstream Bank 1 O2 sensor mirroring upstream switching",
        ],
        verification_and_relearn_steps: &[
            "Compare Bank 1 downstream HO2S voltage waveform (should stay steady ~0.6-0.8V warm) against Bank 2.",
            "Check for exhaust leaks and oil consumption before replacing catalyst.",
        ],
    },
    G35DtcRule {
        code: "P0430",
        title: "Catalyst System Efficiency Below Threshold Bank 2",
        fsm_section: "ec",
        subsystem: "Three-Way Catalyst & HO2S",
        v35_coupe_location: "Bank 2 (LH) catalytic converter & downstream heated O2 sensor",
        root_causes: &[
            "Degraded Bank 2 catalytic converter substrate",
            "Exhaust leak at Bank 2 header/cat flange or faulty downstream O2 sensor",
        ],
        verification_and_relearn_steps: &[
            "Inspect flange gasket leaks and verify Bank 2 downstream O2 response at steady 2,000 RPM.",
        ],
    },
    G35DtcRule {
        code: "P0507",
        title: "Idle Air Control System RPM Higher Than Expected",
        fsm_section: "ec",
        subsystem: "Electronic Throttle Body & Idle Learning",
        v35_coupe_location: "70mm Hitachi Electronic Throttle Body (ETB) & intake plenum",
        root_causes: &[
            "Throttle body cleaned or disconnected without performing Idle Air Volume Learning (IAVL)",
            "Vacuum leak at lower intake plenum / brake booster hose / PCV valve",
            "Carbon ridge or failing ETB TPS/motor assembly",
        ],
        verification_and_relearn_steps: &[
            "Smoke test for vacuum leaks; confirm coolant >= 70 C, battery >= 12.9 V, all loads OFF.",
            "Perform: (1) Accelerator Pedal Released Learning, (2) Throttle Closed Learning, (3) Idle Air Volume Learning (IAVL).",
        ],
    },
    G35DtcRule {
        code: "P1148",
        title: "Closed Loop Control Function Bank 1",
        fsm_section: "ec",
        subsystem: "Air/Fuel Ratio Sensor Loop",
        v35_coupe_location: "Bank 1 (RH) upstream wideband A/F sensor",
        root_causes: &[
            "Bank 1 upstream A/F sensor heater or element fault (often paired with P1273/P1274)",
            "ECM unable to enter closed-loop fuel control on Bank 1",
        ],
        verification_and_relearn_steps: &[
            "Check A/F sensor 15A heater fuse in IPDM E/R and measure sensor heater resistance.",
            "Inspect Bank 1 A/F connector under RH engine bay heat shield.",
        ],
    },
    G35DtcRule {
        code: "P1168",
        title: "Closed Loop Control Function Bank 2",
        fsm_section: "ec",
        subsystem: "Air/Fuel Ratio Sensor Loop",
        v35_coupe_location: "Bank 2 (LH) upstream wideband A/F sensor",
        root_causes: &[
            "Bank 2 upstream A/F sensor heater/element fault (often paired with P1283/P1284)",
            "Open harness or blown IPDM A/F heater fuse",
        ],
        verification_and_relearn_steps: &[
            "Verify heater power/ground and replace failing Bank 2 upstream A/F sensor (Denso/OEM).",
        ],
    },
    G35DtcRule {
        code: "P1273",
        title: "Air Fuel Ratio (A/F) Sensor 1 Lean Shift Monitoring Bank 1",
        fsm_section: "ec",
        subsystem: "Wideband A/F Sensor Bank 1",
        v35_coupe_location: "Bank 1 (RH) exhaust manifold collector upstream of cat",
        root_causes: &[
            "Exhaust leak upstream of Bank 1 A/F sensor or intake vacuum leak",
            "Skewed Bank 1 upstream A/F sensor or leaking Bank 1 injector/low fuel pressure",
        ],
        verification_and_relearn_steps: &[
            "Smoke test exhaust and intake first; compare Bank 1 vs Bank 2 A/F current mA signal.",
        ],
    },
    G35DtcRule {
        code: "P1283",
        title: "Air Fuel Ratio (A/F) Sensor 1 Lean Shift Monitoring Bank 2",
        fsm_section: "ec",
        subsystem: "Wideband A/F Sensor Bank 2",
        v35_coupe_location: "Bank 2 (LH) exhaust manifold collector upstream of cat",
        root_causes: &[
            "Exhaust leak at Bank 2 header/cat joint or vacuum leak",
            "Aged Bank 2 upstream A/F sensor reporting skewed lean bias",
        ],
        verification_and_relearn_steps: &[
            "Inspect Bank 2 manifold gaskets and test A/F sensor bias; clear ECM self-learn after repair.",
        ],
    },
    G35DtcRule {
        code: "P2122",
        title: "Accelerator Pedal Position (APP) Sensor 1 Low Input",
        fsm_section: "acc",
        subsystem: "Electronic Throttle / Pedal",
        v35_coupe_location: "Accelerator pedal assembly inside driver footwell",
        root_causes: &[
            "APP Sensor 1 signal shorted low or lost 5V supply",
            "Loose pedal connector after interior/footwell work",
        ],
        verification_and_relearn_steps: &[
            "Measure 5V reference and ground at APP connector; verify APP1 ~0.75 V released -> ~4.3 V WOT.",
            "Run Accelerator Pedal Released Position Learning after reconnection.",
        ],
    },
    G35DtcRule {
        code: "P2127",
        title: "Accelerator Pedal Position (APP) Sensor 2 Low Input",
        fsm_section: "acc",
        subsystem: "Electronic Throttle / Pedal",
        v35_coupe_location: "Accelerator pedal assembly inside driver footwell",
        root_causes: &[
            "APP Sensor 2 track open/shorted low or corroded pedal pins",
        ],
        verification_and_relearn_steps: &[
            "Check APP2 voltage (~0.38 V released -> ~2.15 V WOT) and run Pedal Released Learning.",
        ],
    },
    G35DtcRule {
        code: "P2135",
        title: "Throttle Position Sensor 1/2 Range/Performance Correlation",
        fsm_section: "ec",
        subsystem: "Electronic Throttle Body",
        v35_coupe_location: "Throttle body attached to front intake plenum",
        root_causes: &[
            "TPS1 + TPS2 correlation mismatch inside Hitachi throttle body (causes limp mode)",
            "Damaged harness pins or moisture inside throttle body connector",
        ],
        verification_and_relearn_steps: &[
            "Inspect throttle connector pins; verify TPS1 + TPS2 sum stays constant (~5.0 V) across sweep.",
            "Replace throttle body if erratic, then execute Throttle Closed & IAVL relearns.",
        ],
    },
    G35DtcRule {
        code: "U1000",
        title: "CAN Communication Circuit Fault",
        fsm_section: "lan",
        subsystem: "500 kbps CAN Bus",
        v35_coupe_location: "ECM (passenger dash), IPDM E/R (cowl), BCM (RH kick), ABS/VDC, Cluster",
        root_causes: &[
            "Poor engine/ECM ground straps (F14/F16 on intake/timing cover) or battery terminal voltage drop",
            "Water intrusion on BCM or IPDM E/R connectors corrupting CAN-H/CAN-L",
            "Open CAN line or missing 120-ohm termination (total bus must read ~60 ohm key-off)",
        ],
        verification_and_relearn_steps: &[
            "Key-OFF, battery negative disconnected: verify DLC Pin 6 to Pin 14 = 54-66 ohm.",
            "Clean battery posts, chassis grounds, and check IPDM/BCM for moisture.",
        ],
    },
    G35DtcRule {
        code: "U1001",
        title: "CAN Communication Circuit Fault (ECM Line)",
        fsm_section: "lan",
        subsystem: "ECM / TCM / Meter CAN Bus",
        v35_coupe_location: "ECM harness branch behind glovebox to Unified Meter & IPDM",
        root_causes: &[
            "ECM CAN transceiver timeout due to voltage drop or ground corrosion",
            "Intermittent open in twisted-pair blue/pink CAN wires at firewall bulkhead",
        ],
        verification_and_relearn_steps: &[
            "Inspect ECM harness grounds and measure CAN-H (~2.6-3.2V) & CAN-L (~1.8-2.4V) key-on.",
        ],
    },
    G35DtcRule {
        code: "C1109",
        title: "ABS / VDC Battery Voltage Abnormal",
        fsm_section: "brc",
        subsystem: "ABS / VDC Control Unit Power",
        v35_coupe_location: "ABS/VDC actuator behind passenger headlight/battery area",
        root_causes: &[
            "Weak battery or corroded battery cables dropping < 10.5 V during cranking",
            "Alternator over/under-charging (> 16 V or < 12 V)",
        ],
        verification_and_relearn_steps: &[
            "Load-test battery and check charging voltage (13.8-14.7 V per sc.pdf); clear ABS/VDC history.",
        ],
    },
    G35DtcRule {
        code: "C1143",
        title: "Steering Angle Sensor Circuit / Neutral Not Calibrated",
        fsm_section: "brc",
        subsystem: "VDC Steering Angle Sensor",
        v35_coupe_location: "Behind steering wheel beneath spiral cable (clockspring)",
        root_causes: &[
            "Steering wheel/alignment altered or battery/sensor replaced without zero-point reset",
            "Dirty optical disk or unplugged steering angle sensor harness",
        ],
        verification_and_relearn_steps: &[
            "Center front wheels on level ground and perform Steering Angle Sensor Neutral Position Adjustment.",
            "Verify VDC OFF + SLIP warning lamps extinguish after calibration.",
        ],
    },
    G35DtcRule {
        code: "B1049",
        title: "Driver Airbag Module Open Circuit (Spiral Cable)",
        fsm_section: "srs",
        subsystem: "Supplemental Restraint System",
        v35_coupe_location: "Steering column spiral cable (clockspring) behind driver airbag",
        root_causes: &[
            "Broken ribbon conductor inside spiral cable (clockspring)",
            "Loose yellow connector behind driver airbag or under steering column shroud",
        ],
        verification_and_relearn_steps: &[
            "Disconnect negative battery >= 3 min; inspect yellow spiral cable connectors.",
            "Replace spiral cable if continuity fails, then clear SRS blink memory via ignition cycle.",
        ],
    },
];

/// Resolves an OBD-II DTC code against the 2006 G35 Coupe FSM database and local Pi vault paths.
pub fn lookup_g35_dtc(dtc: &str, vault_dir: &Path) -> G35DtcDiagnosticEntry {
    let normalized = dtc.trim().to_ascii_uppercase();
    if let Some(rule) = G35_DTC_RULES.iter().find(|r| r.code == normalized) {
        let pdf_path = vault_dir.join("pdfs").join(format!("{}.pdf", rule.fsm_section));
        let spec_card_path = vault_dir.join("specs").join(format!("{}.md", rule.fsm_section));
        return G35DtcDiagnosticEntry {
            code: normalized,
            title: rule.title.to_string(),
            fsm_section: rule.fsm_section.to_string(),
            fsm_pdf_path: pdf_path.to_string_lossy().into_owned(),
            fsm_pdf_available: pdf_path.is_file(),
            fsm_spec_card_path: spec_card_path.to_string_lossy().into_owned(),
            subsystem: rule.subsystem.to_string(),
            v35_coupe_location: rule.v35_coupe_location.to_string(),
            root_causes: rule.root_causes.iter().map(|s| (*s).to_string()).collect(),
            verification_and_relearn_steps: rule
                .verification_and_relearn_steps
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        };
    }

    let (fsm_section, subsystem) = match normalized.chars().next() {
        Some('U') => ("lan", "CAN / Network Communication"),
        Some('C') => ("brc", "ABS / VDC / Chassis Control"),
        Some('B') => ("bcs", "Body Control / SRS"),
        _ => ("ec", "Engine Control / Powertrain"),
    };
    let pdf_path = vault_dir.join("pdfs").join(format!("{}.pdf", fsm_section));
    let spec_card_path = vault_dir.join("specs").join(format!("{}.md", fsm_section));
    G35DtcDiagnosticEntry {
        code: normalized.clone(),
        title: format!("Generic V35 / OBD-II Code {} (consult {}.pdf)", normalized, fsm_section),
        fsm_section: fsm_section.to_string(),
        fsm_pdf_path: pdf_path.to_string_lossy().into_owned(),
        fsm_pdf_available: pdf_path.is_file(),
        fsm_spec_card_path: spec_card_path.to_string_lossy().into_owned(),
        subsystem: subsystem.to_string(),
        v35_coupe_location: "Consult the mapped FSM section index and wiring diagram.".to_string(),
        root_causes: vec![format!(
            "Code {} is not in the quick-lookup subset; verify freeze-frame data and {} section troubleshooting chart.",
            normalized, fsm_section
        )],
        verification_and_relearn_steps: vec![
            format!("Open local FSM reference card {} or PDF {}.", spec_card_path.display(), pdf_path.display()),
            "Inspect harness power, ground, and sensor signal integrity before component swap.".to_string(),
        ],
    }
}

fn evaluate_g35_live_pids(snapshot: &G35ObdLiveSnapshot) -> Vec<G35PidFinding> {
    let mut findings = Vec::new();
    if snapshot.battery_voltage_v < 12.2 || snapshot.battery_voltage_v > 14.9 {
        findings.push(G35PidFinding {
            pid_name: "battery_voltage_v".to_string(),
            measured_value: format!("{:.2} V", snapshot.battery_voltage_v),
            factory_range: "12.4-14.7 V (charging 13.8-14.7 V)".to_string(),
            severity: "WARN".to_string(),
            fsm_section: "sc".to_string(),
            guidance: "Check battery load, alternator sense fuse, and ground straps; low voltage trips C1109/U1000.".to_string(),
        });
    }
    if snapshot.coolant_temp_c > 105.0 {
        findings.push(G35PidFinding {
            pid_name: "coolant_temp_c".to_string(),
            measured_value: format!("{:.1} C", snapshot.coolant_temp_c),
            factory_range: "80.0-100.0 C warm operating".to_string(),
            severity: "CRIT".to_string(),
            fsm_section: "co".to_string(),
            guidance: "Over-temp warning: verify cooling fans, radiator cap (78-98 kPa), thermostat (76.5 C), and bleed air via RH firewall bleeder.".to_string(),
        });
    }
    if snapshot.rpm > 0 && (snapshot.rpm < 580 || snapshot.rpm > 800) && snapshot.coolant_temp_c >= 70.0 {
        findings.push(G35PidFinding {
            pid_name: "rpm".to_string(),
            measured_value: format!("{} RPM", snapshot.rpm),
            factory_range: "650 +/- 50 RPM (warm P/N)".to_string(),
            severity: "WARN".to_string(),
            fsm_section: "ec".to_string(),
            guidance: "Warm idle out of spec: smoke test for intake vacuum leaks and execute Idle Air Volume Learning (IAVL).".to_string(),
        });
    }
    if snapshot.stft_pct.abs() > 12.0 || snapshot.ltft_pct.abs() > 12.0 {
        findings.push(G35PidFinding {
            pid_name: "fuel_trims_pct".to_string(),
            measured_value: format!("STFT {:.1}% / LTFT {:.1}%", snapshot.stft_pct, snapshot.ltft_pct),
            factory_range: "-10.0% to +10.0%".to_string(),
            severity: "WARN".to_string(),
            fsm_section: "ec".to_string(),
            guidance: "Fuel trim excursion: inspect post-MAF intake boot, PCV hoses, exhaust manifold leaks, and fuel pressure (350 kPa).".to_string(),
        });
    }
    if snapshot.rpm >= 550 && snapshot.rpm <= 800 && (snapshot.maf_gps < 1.8 || snapshot.maf_gps > 6.5) {
        findings.push(G35PidFinding {
            pid_name: "maf_gps".to_string(),
            measured_value: format!("{:.2} g/s", snapshot.maf_gps),
            factory_range: "2.0-6.0 g/s at warm idle".to_string(),
            severity: "WARN".to_string(),
            fsm_section: "ec".to_string(),
            guidance: "MAF airflow at idle out of normal range; check air filter, intake leaks, and clean/test MAF sensor.".to_string(),
        });
    }
    if snapshot.rpm >= 550 && snapshot.rpm <= 800 && (snapshot.ignition_timing_deg < 10.0 || snapshot.ignition_timing_deg > 20.0) {
        findings.push(G35PidFinding {
            pid_name: "ignition_timing_deg".to_string(),
            measured_value: format!("{:.1} deg BTDC", snapshot.ignition_timing_deg),
            factory_range: "15 +/- 2 deg BTDC at warm idle".to_string(),
            severity: "INFO".to_string(),
            fsm_section: "ec".to_string(),
            guidance: "Base idle timing outside 15 +/- 2 deg BTDC; check CMP/CKP correlation and knock/ECT conditions.".to_string(),
        });
    }
    findings
}

/// Runs a complete offline host-car diagnostic pass anchored in 64-bit ECEF with privacy filtering.
pub fn diagnose_g35_host_car(
    dtcs: &[String],
    snapshot: &G35ObdLiveSnapshot,
    vault_dir: &Path,
    geo: &VehicleGeoAnchor,
    policy: &LocationDisclosurePolicy,
) -> G35DiagnosticReport {
    let timestamp_epoch_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let vehicle_did = "did:tr7n7t7:vehicle:2006-g35-coupe".to_string();
    let vaulted_ecef_coords = geo.to_ecef();
    let private_telemetry = geo.to_private_telemetry(timestamp_epoch_sec);
    let public_location = policy.apply(&private_telemetry, &vehicle_did);
    let ecef_privacy_seal = geo.ecef_privacy_seal(1);

    let catalog = canonical_g35_2006_fsm_catalog();
    let fsm_pdfs_present = catalog
        .iter()
        .filter(|s| vault_dir.join("pdfs").join(s.pdf_filename).is_file())
        .count();

    let dtc_diagnoses: Vec<G35DtcDiagnosticEntry> = dtcs
        .iter()
        .map(|d| d.trim())
        .filter(|d| !d.is_empty())
        .map(|d| lookup_g35_dtc(d, vault_dir))
        .collect();

    let pid_findings = evaluate_g35_live_pids(snapshot);

    G35DiagnosticReport {
        vehicle_profile: "2006 Infiniti G35 Coupe (V35 / VQ35DE)".to_string(),
        vehicle_did,
        timestamp_epoch_sec,
        vault_dir: vault_dir.to_string_lossy().into_owned(),
        fsm_sections_indexed: catalog.len(),
        fsm_pdfs_present,
        public_location,
        ecef_privacy_seal,
        vaulted_ecef_coords,
        live_snapshot: snapshot.clone(),
        pid_findings,
        dtc_diagnoses,
        relearn_procedures: vec![
            "ECM Pedal Dance Reset: Key ON 3s -> pump pedal 5x in 5s -> wait 7s -> hold pedal 10s (CEL blinks) -> release; hold 10s again to clear DTCs.".to_string(),
            "Throttle Valve Closed Position Learning: Key ON >= 2s -> Key OFF >= 10s -> Key ON >= 2s -> Key OFF >= 10s.".to_string(),
            "Idle Air Volume Learning (IAVL): Coolant 70-99 C, battery >= 12.9 V, loads OFF -> Key ON 3s -> 5x pedal in 5s -> wait 7s -> hold pedal ~20s until CEL stops blinking -> release within 3s -> start & idle 20s.".to_string(),
            "Steering Angle Sensor Neutral Adjustment (C1143): Wheels straight on level surface -> reset SAS zero point via Consult/CAN diagnostic frame -> drive straight > 15 km/h to clear VDC/SLIP.".to_string(),
        ],
    }
}

struct CliOptions {
    vault_dir: PathBuf,
    synthesize_pdfs_dir: Option<PathBuf>,
    ingest_pdfs_dir: Option<PathBuf>,
    fsm_status: bool,
    diagnose_dtcs: Vec<String>,
    snapshot: G35ObdLiveSnapshot,
}

fn parse_cli_options(args: &[String]) -> Result<Option<CliOptions>, String> {
    if args.len() <= 1 {
        return Ok(None);
    }
    let mut opts = CliOptions {
        vault_dir: PathBuf::from(DEFAULT_G35_FSM_VAULT_DIR),
        synthesize_pdfs_dir: None,
        ingest_pdfs_dir: None,
        fsm_status: false,
        diagnose_dtcs: Vec::new(),
        snapshot: G35ObdLiveSnapshot::default(),
    };

    let mut i = 1;
    while i < args.len() {
        let arg = args[i].as_str();
        let next_val = |idx: &mut usize, flag: &str| -> Result<String, String> {
            if *idx + 1 >= args.len() {
                return Err(format!("Missing value after {}", flag));
            }
            *idx += 1;
            Ok(args[*idx].clone())
        };
        match arg {
            "--vault-dir" => opts.vault_dir = PathBuf::from(next_val(&mut i, arg)?),
            "--synthesize-pdfs" => opts.synthesize_pdfs_dir = Some(PathBuf::from(next_val(&mut i, arg)?)),
            "--ingest-pdfs" => opts.ingest_pdfs_dir = Some(PathBuf::from(next_val(&mut i, arg)?)),
            "--fsm-status" => opts.fsm_status = true,
            "--diagnose" => {
                let raw = next_val(&mut i, arg)?;
                opts.diagnose_dtcs.extend(
                    raw.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty()),
                );
            }
            "--battery-v" => {
                let v = next_val(&mut i, arg)?;
                opts.snapshot.battery_voltage_v = v.parse().map_err(|_| format!("Invalid float: {}", v))?;
            }
            "--coolant-c" => {
                let v = next_val(&mut i, arg)?;
                opts.snapshot.coolant_temp_c = v.parse().map_err(|_| format!("Invalid float: {}", v))?;
            }
            "--rpm" => {
                let v = next_val(&mut i, arg)?;
                opts.snapshot.rpm = v.parse().map_err(|_| format!("Invalid integer: {}", v))?;
            }
            "--stft" => {
                let v = next_val(&mut i, arg)?;
                opts.snapshot.stft_pct = v.parse().map_err(|_| format!("Invalid float: {}", v))?;
            }
            "--ltft" => {
                let v = next_val(&mut i, arg)?;
                opts.snapshot.ltft_pct = v.parse().map_err(|_| format!("Invalid float: {}", v))?;
            }
            "--maf" => {
                let v = next_val(&mut i, arg)?;
                opts.snapshot.maf_gps = v.parse().map_err(|_| format!("Invalid float: {}", v))?;
            }
            "--timing" => {
                let v = next_val(&mut i, arg)?;
                opts.snapshot.ignition_timing_deg = v.parse().map_err(|_| format!("Invalid float: {}", v))?;
            }
            "--help" | "-h" => {
                return Err(
                    "Usage: tr7n7t7-car-sentry [--vault-dir PATH] [--synthesize-pdfs DIR] [--ingest-pdfs DIR] [--fsm-status] [--diagnose DTC_CSV] [--battery-v V] [--coolant-c C] [--rpm RPM] [--stft PCT] [--ltft PCT] [--maf GPS] [--timing DEG]"
                        .to_string(),
                );
            }
            other => return Err(format!("Unknown CLI argument: {}", other)),
        }
        i += 1;
    }

    Ok(Some(opts))
}

fn run_g35_cli(opts: CliOptions) -> Result<(), String> {
    if let Some(synth_dir) = &opts.synthesize_pdfs_dir {
        let generated = synthesize_offline_g35_fsm_pdfs(synth_dir)
            .map_err(|e| format!("Failed synthesizing PDFs into {}: {}", synth_dir.display(), e))?;
        println!(
            "Synthesized {} offline 2006 G35 Coupe FSM PDF(s) in {}",
            generated.len(),
            synth_dir.display()
        );
    }

    if let Some(src_dir) = &opts.ingest_pdfs_dir {
        let ingested = ingest_g35_fsm_pdfs(src_dir, &opts.vault_dir)
            .map_err(|e| format!("Failed ingesting PDFs from {}: {}", src_dir.display(), e))?;
        println!(
            "Ingested {} NICOclub PDF file(s) from {} -> {}/pdfs",
            ingested.len(),
            src_dir.display(),
            opts.vault_dir.display()
        );
        if !ingested.is_empty() {
            println!("  Files: {}", ingested.join(", "));
        }
    }

    if opts.fsm_status || opts.ingest_pdfs_dir.is_some() {
        let manifest = sync_g35_fsm_vault(&opts.vault_dir)
            .map_err(|e| format!("Failed syncing FSM vault {}: {}", opts.vault_dir.display(), e))?;
        println!(
            "2006 Infiniti G35 Coupe FSM Vault Ready: {} ({}/{} PDFs present, {} offline spec cards synced)",
            manifest.vault_dir, manifest.present_pdfs, manifest.total_sections, manifest.total_sections
        );
        if !manifest.missing_pdfs.is_empty() {
            println!("  Missing PDFs ({}): {}", manifest.missing_pdfs.len(), manifest.missing_pdfs.join(", "));
        }
    }

    if !opts.diagnose_dtcs.is_empty()
        || (!opts.fsm_status && opts.ingest_pdfs_dir.is_none() && opts.synthesize_pdfs_dir.is_none())
    {
        let geo = VehicleGeoAnchor {
            latitude: 41.8781,
            longitude: -87.6298,
            altitude_meters: 181.0,
        };
        let policy = LocationDisclosurePolicy::ObfuscatedSector {
            sector_id: geo.coarse_sector_id(),
        };
        let report = diagnose_g35_host_car(
            &opts.diagnose_dtcs,
            &opts.snapshot,
            &opts.vault_dir,
            &geo,
            &policy,
        );
        println!(
            "=== Host-Car Diagnostic Report: {} ({}/{}) ===",
            report.vehicle_profile, report.fsm_pdfs_present, report.fsm_sections_indexed
        );
        for entry in &report.dtc_diagnoses {
            println!(
                "[{}] {} | Section: {}.pdf ({}) | Location: {}",
                entry.code,
                entry.title,
                entry.fsm_section,
                if entry.fsm_pdf_available { "PDF READY" } else { "SPEC CARD READY (PDF MISSING)" },
                entry.v35_coupe_location
            );
        }
        for finding in &report.pid_findings {
            println!(
                "[PID:{}] {} = {} (spec: {}) -> {}.pdf: {}",
                finding.severity,
                finding.pid_name,
                finding.measured_value,
                finding.factory_range,
                finding.fsm_section,
                finding.guidance
            );
        }
        let json_out = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("Failed serializing diagnostic report: {}", e))?;
        println!("{}", json_out);
    }

    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match parse_cli_options(&args) {
        Ok(Some(opts)) => {
            if let Err(err) = run_g35_cli(opts) {
                eprintln!("Error: {}", err);
                std::process::exit(1);
            }
            return;
        }
        Ok(None) => {}
        Err(msg) => {
            println!("{}", msg);
            if !msg.starts_with("Usage:") {
                std::process::exit(1);
            }
            return;
        }
    }

    println!(">> Starting TR7N7T7 Car Sentry 915MHz LoRa Daemon (Solar SenseCAP)...");
    let mut sentry = VehicleSentryController::new(
        "did:tr7n7t7:node:sensecap-solar-01",
        VehicleGeoAnchor {
            latitude: 41.8781,
            longitude: -87.6298,
            altitude_meters: 181.0,
        },
    );

    sentry.add_authorized_ble_device("AA:BB:CC:DD:EE:FF");
    println!("✓ Sentry armed. Owner BLE registered: AA:BB:CC:DD:EE:FF");

    // Simulate sensor check: window impact shock (2.4G) with owner absent
    let breach_packet = sentry.evaluate_sensor_tick(2.4, false, false, &[]);
    if let Some(packet) = breach_packet {
        let identity = PearlEnclaveIdentity::from_secure_env("VEHICLE_SECRET_KEY", &packet.vehicle_did);
        let key_seed = std::env::var("ATLANTIS_LORA_MESH_KEY")
            .unwrap_or_else(|_| "kuroshio-local-enclave".to_string());
        let aead_key: [u8; 32] = Sha256::digest(format!("ATLANTIS_LORA_MESH_AEAD_KEY_V1:{}", key_seed).as_bytes()).into();
        let policy = LocationDisclosurePolicy::ObfuscatedSector {
            sector_id: packet.geo.coarse_sector_id(),
        };
        let sealed = SealedDualModeRadioFrame::seal(
            &identity,
            &aead_key,
            &packet,
            SentryRadioRail::DualRedundantMesh,
            &policy,
        )
        .expect("dual-mode radio frame sealed");

        println!("🚨 [SECURITY ALARM TRIPPED]");
        println!("   Trigger        : {:?}", packet.trigger);
        println!("   RF Frequency   : 915.0 MHz (Dual-Mode Meshtastic + Sovereign Relay)");
        println!("   Payload Nonce  : #{}", packet.packet_nonce);
        println!("   Ciphertext     : {} bytes (ChaCha20-Poly1305 AEAD)", sealed.ciphertext_hex.len() / 2);
        println!("   ECEF Seal      : {}...", &sealed.ecef_privacy_seal[..16]);
        println!("   Discord Webhook Payload generated with LocationDisclosurePolicy.");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sentry_door_breach_without_owner() {
        let mut sentry = VehicleSentryController::new(
            "did:tr7n7t7:node:sensecap-test",
            VehicleGeoAnchor {
                latitude: 34.0522,
                longitude: -118.2437,
                altitude_meters: 75.0,
            },
        );
        sentry.add_authorized_ble_device("AA:BB:CC:11:22:33");

        // Owner not present, door opens
        let alert = sentry.evaluate_sensor_tick(1.0, true, false, &[]);
        assert!(alert.is_some());
        let packet = alert.unwrap();
        assert_eq!(packet.trigger, TamperTrigger::DoorBreached);
        assert_eq!(packet.state, SentryArmState::TheftBreachAlert);
    }

    #[test]
    fn test_sentry_owner_present_no_false_alarm() {
        let mut sentry = VehicleSentryController::new(
            "did:tr7n7t7:node:sensecap-test",
            VehicleGeoAnchor {
                latitude: 40.7128,
                longitude: -74.0060,
                altitude_meters: 10.0,
            },
        );
        sentry.add_authorized_ble_device("AA:BB:CC:11:22:33");

        // Owner present in vehicle, car started
        let alert = sentry.evaluate_sensor_tick(
            1.2,
            false,
            true,
            &["AA:BB:CC:11:22:33".to_string()],
        );
        assert!(alert.is_none());
    }

    #[test]
    fn test_lora_packet_radio_bytes_and_discord_payload() {
        let packet = LoraSentryPacket {
            vehicle_did: "did:tr7n7t7:node:car-01".to_string(),
            state: SentryArmState::TheftBreachAlert,
            trigger: TamperTrigger::VibrationTiltShock,
            timestamp_epoch_sec: 1700000000,
            geo: VehicleGeoAnchor {
                latitude: 41.8781,
                longitude: -87.6298,
                altitude_meters: 180.0,
            },
            solar_usb_voltage: 5.12,
            packet_nonce: 42,
        };

        let radio_bytes = packet.to_radio_bytes().expect("Serialization failed");
        assert!(!radio_bytes.is_empty());

        let discord_json = packet.to_discord_alert_payload("https://discord.com/api/webhooks/test");
        assert!(discord_json.contains("🚨 VIBRATION / TILT / TOWING DETECTED"));
        assert!(discord_json.contains("915.0 MHz"));
        assert!(
            !discord_json.contains("41.8781") && !discord_json.contains("-87.6298"),
            "Discord payload must never leak raw lat/lon"
        );
        assert!(discord_json.contains("Obfuscated Sector #"));
    }

    #[test]
    fn test_dual_mode_sealed_radio_frame_aead_and_tamper_rejection() {
        let identity = PearlEnclaveIdentity::generate_ephemeral();
        let aead_key: [u8; 32] = Sha256::digest(b"test-sentry-aead-key-2026").into();
        let packet = LoraSentryPacket {
            vehicle_did: identity.did().to_string(),
            state: SentryArmState::TheftBreachAlert,
            trigger: TamperTrigger::UnauthorizedIgnition,
            timestamp_epoch_sec: 1732770000,
            geo: VehicleGeoAnchor {
                latitude: 41.8781,
                longitude: -87.6298,
                altitude_meters: 180.0,
            },
            solar_usb_voltage: 5.18,
            packet_nonce: 7,
        };

        let (ex, ey, ez) = packet.geo.to_ecef();
        // Chicago ECEF sanity check (~4.77M m distance from Earth center)
        let r = (ex * ex + ey * ey + ez * ez).sqrt();
        assert!(r > 6_350_000.0 && r < 6_390_000.0);

        let policy = LocationDisclosurePolicy::ObfuscatedSector {
            sector_id: packet.geo.coarse_sector_id(),
        };
        let sealed = SealedDualModeRadioFrame::seal(
            &identity,
            &aead_key,
            &packet,
            SentryRadioRail::DualRedundantMesh,
            &policy,
        )
        .expect("seal succeeds");

        // Zero raw coordinate leakage in public serialized frame
        let wire_json = serde_json::to_string(&sealed).unwrap();
        assert!(
            !wire_json.contains("41.8781") && !wire_json.contains("-87.6298"),
            "raw coordinates leaked into outer sealed radio frame"
        );

        let opened = sealed.verify_and_open(&aead_key).expect("open succeeds");
        assert_eq!(opened.packet_nonce, 7);
        assert_eq!(opened.geo.latitude, 41.8781);
        assert_eq!(opened.geo.longitude, -87.6298);

        // Wrong AEAD key must fail decryption
        let wrong_key: [u8; 32] = Sha256::digest(b"wrong-key").into();
        assert!(sealed.verify_and_open(&wrong_key).is_err());

        // Header / AAD / ciphertext tampering must fail verification
        let mut tampered_rail = sealed.clone();
        tampered_rail.transport_rail = SentryRadioRail::PublicMeshtasticMqtt;
        assert!(tampered_rail.verify_and_open(&aead_key).is_err());

        let mut tampered_ct = sealed.clone();
        let replacement_char = if tampered_ct.ciphertext_hex.starts_with('a') { "b" } else { "a" };
        tampered_ct.ciphertext_hex.replace_range(0..1, replacement_char);
        assert!(tampered_ct.verify_and_open(&aead_key).is_err());
    }

    #[test]
    fn test_g35_2006_fsm_catalog_completeness() {
        let catalog = canonical_g35_2006_fsm_catalog();
        assert_eq!(catalog.len(), 42);

        let mut seen_codes = std::collections::HashSet::new();
        for spec in catalog {
            assert!(!spec.code.is_empty());
            assert!(spec.pdf_filename.ends_with(".pdf"));
            assert!(!spec.title.is_empty());
            assert!(!spec.subsystem.is_empty());
            assert!(!spec.factory_specs.is_empty());
            assert!(!spec.diagnostic_procedures.is_empty());
            assert!(seen_codes.insert(spec.code), "duplicate FSM code {}", spec.code);
        }

        let expected = [
            "fwd", "gi", "ma", "em", "lu", "co", "ec", "fl", "ex", "acc", "cl", "mt", "at", "pr",
            "rfd", "fax", "rax", "fsu", "rsu", "br", "pb", "brc", "ps", "sb", "srs", "bl", "gw",
            "rf", "ei", "ip", "se", "atc", "sc", "lt", "di", "ww", "bcs", "lan", "av", "acs",
            "pg", "idx",
        ];
        for code in expected {
            assert!(seen_codes.contains(code), "missing FSM code {}", code);
        }

        let unique_id = Uuid::new_v4();
        let temp_root = std::env::temp_dir().join(format!("g35_fsm_test_{}", unique_id));
        let src_dir = temp_root.join("downloads");
        let vault_dir = temp_root.join("vault");

        let synthesized = synthesize_offline_g35_fsm_pdfs(&src_dir).expect("synthesize ok");
        assert_eq!(synthesized.len(), 42);
        for spec in catalog {
            let pdf_bytes = fs::read(src_dir.join(spec.pdf_filename)).expect("read synthesized pdf");
            assert!(pdf_bytes.starts_with(b"%PDF-1.4\n"), "missing PDF header for {}", spec.pdf_filename);
            assert!(pdf_bytes.ends_with(b"%%EOF\n"), "missing EOF for {}", spec.pdf_filename);
            let pdf_text = String::from_utf8_lossy(&pdf_bytes);
            assert!(pdf_text.contains("\nxref\n"), "missing xref table for {}", spec.pdf_filename);
            assert!(pdf_text.contains("\nstartxref\n"), "missing startxref for {}", spec.pdf_filename);
        }

        // Preserve any user-dropped full NICOclub manual PDF (> 64 KB) on re-synthesis
        let large_mock = vec![b'A'; 70_000];
        fs::write(src_dir.join("ec.pdf"), &large_mock).expect("write large mock pdf");
        let resynth = synthesize_offline_g35_fsm_pdfs(&src_dir).expect("resynthesize ok");
        assert_eq!(resynth.len(), 41);
        assert_eq!(fs::metadata(src_dir.join("ec.pdf")).unwrap().len(), 70_000);

        let ingested = ingest_g35_fsm_pdfs(&src_dir, &vault_dir).expect("ingest ok");
        assert_eq!(ingested.len(), 42);

        let manifest = sync_g35_fsm_vault(&vault_dir).expect("sync ok");
        assert_eq!(manifest.total_sections, 42);
        assert_eq!(manifest.present_pdfs, 42);
        assert!(manifest.missing_pdfs.is_empty());
        assert!(vault_dir.join("fsm_manifest.json").is_file());
        assert!(vault_dir.join("specs/ec.md").is_file());
        assert!(vault_dir.join("pdfs/ec.pdf").is_file());

        let _ = fs::remove_dir_all(&temp_root);
    }

    #[test]
    fn test_g35_host_car_dtc_and_pid_diagnosis() {
        let vault_dir = PathBuf::from(DEFAULT_G35_FSM_VAULT_DIR);
        let geo = VehicleGeoAnchor {
            latitude: 41.881832,
            longitude: -87.623177,
            altitude_meters: 181.0,
        };
        let policy = LocationDisclosurePolicy::ObfuscatedSector {
            sector_id: geo.coarse_sector_id(),
        };
        let dtcs = vec![
            "P0340".to_string(),
            "P0507".to_string(),
            "U1000".to_string(),
        ];
        let snapshot = G35ObdLiveSnapshot {
            battery_voltage_v: 11.4,
            coolant_temp_c: 109.5,
            rpm: 1150,
            stft_pct: 16.5,
            ltft_pct: 14.0,
            maf_gps: 7.2,
            ignition_timing_deg: 9.0,
        };

        let report = diagnose_g35_host_car(&dtcs, &snapshot, &vault_dir, &geo, &policy);
        assert_eq!(report.fsm_sections_indexed, 42);
        assert_eq!(report.dtc_diagnoses.len(), 3);
        assert_eq!(report.dtc_diagnoses[0].code, "P0340");
        assert_eq!(report.dtc_diagnoses[0].fsm_section, "ec");
        assert_eq!(report.dtc_diagnoses[1].code, "P0507");
        assert_eq!(report.dtc_diagnoses[1].fsm_section, "ec");
        assert_eq!(report.dtc_diagnoses[2].code, "U1000");
        assert_eq!(report.dtc_diagnoses[2].fsm_section, "lan");
        assert!(report.pid_findings.iter().any(|f| f.pid_name == "battery_voltage_v"));
        assert!(report.pid_findings.iter().any(|f| f.pid_name == "coolant_temp_c"));
        assert!(report.pid_findings.iter().any(|f| f.pid_name == "rpm"));
        assert!(report.pid_findings.iter().any(|f| f.pid_name == "fuel_trims_pct"));

        let (ex, ey, ez) = report.vaulted_ecef_coords;
        let r = (ex * ex + ey * ey + ez * ez).sqrt();
        assert!(r > 6_350_000.0 && r < 6_390_000.0);

        let serialized = serde_json::to_string(&report).expect("serialize diagnostic report");
        assert!(
            !serialized.contains("41.881832") && !serialized.contains("-87.623177"),
            "raw coordinates leaked into serialized diagnostic report"
        );
        assert!(matches!(
            report.public_location,
            PublicLocationDisclosure::ObfuscatedSector { .. }
        ));
    }
}
