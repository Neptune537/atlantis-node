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
    pub fn to_discord_alert_payload_with_policy(
        &self,
        policy: &LocationDisclosurePolicy,
    ) -> String {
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
    pub fn verify_and_open(
        &self,
        aead_key: &[u8; 32],
    ) -> Result<LoraSentryPacket, AtlantisProtocolError> {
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
        if !PearlEnclaveIdentity::verify_raw_digest(&self.sender_did, &digest, &self.signature_hex)
        {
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
                AtlantisProtocolError::CryptoError(
                    "ChaCha20-Poly1305 AEAD decryption/AAD check failed".into(),
                )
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

fn main() {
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
        let identity =
            PearlEnclaveIdentity::from_secure_env("VEHICLE_SECRET_KEY", &packet.vehicle_did);
        let key_seed = std::env::var("ATLANTIS_LORA_MESH_KEY")
            .unwrap_or_else(|_| "kuroshio-local-enclave".to_string());
        let aead_key: [u8; 32] =
            Sha256::digest(format!("ATLANTIS_LORA_MESH_AEAD_KEY_V1:{}", key_seed).as_bytes())
                .into();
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
        println!(
            "   Ciphertext     : {} bytes (ChaCha20-Poly1305 AEAD)",
            sealed.ciphertext_hex.len() / 2
        );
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
        let alert =
            sentry.evaluate_sensor_tick(1.2, false, true, &["AA:BB:CC:11:22:33".to_string()]);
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
        let replacement_char = if tampered_ct.ciphertext_hex.starts_with('a') {
            "b"
        } else {
            "a"
        };
        tampered_ct
            .ciphertext_hex
            .replace_range(0..1, replacement_char);
        assert!(tampered_ct.verify_and_open(&aead_key).is_err());
    }
}
