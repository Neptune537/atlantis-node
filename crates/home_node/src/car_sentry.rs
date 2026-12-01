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
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

/// Standard WGS84 ellipsoid constants for 64-bit ECEF projection.
const WGS84_SEMI_MAJOR_AXIS_M: f64 = 6_378_137.0;
const WGS84_ECCENTRICITY_SQ: f64 = 6.694_379_990_14e-3;

/// Converts geodetic WGS84 `(lat_deg, lon_deg, alt_m)` to 64-bit Earth-Centered, Earth-Fixed `(x, y, z)` meters.
pub fn wgs84_to_ecef(lat_deg: f64, lon_deg: f64, alt_m: f64) -> (f64, f64, f64) {
    let lat = lat_deg.to_radians();
    let lon = lon_deg.to_radians();
    let sin_lat = lat.sin();
    let cos_lat = lat.cos();
    let n = WGS84_SEMI_MAJOR_AXIS_M / (1.0 - WGS84_ECCENTRICITY_SQ * sin_lat * sin_lat).sqrt();
    let x = (n + alt_m) * cos_lat * lon.cos();
    let y = (n + alt_m) * cos_lat * lon.sin();
    let z = (n * (1.0 - WGS84_ECCENTRICITY_SQ) + alt_m) * sin_lat;
    (x, y, z)
}

/// Transport rail used by a dual-mode LoRa telemetry frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LoraTransportRail {
    /// Relayed over public 915 MHz Meshtastic repeaters and mqtt.meshtastic.org uplink gateways.
    PublicMeshtasticMqtt,
    /// Sent directly to the sovereign self-hosted zero-trust relay (e.g., mqtt.tr7n7t7.com / Cloudflare tunnel).
    SovereignZeroTrustRelay,
    /// Dispatched simultaneously across both public Meshtastic MQTT and the sovereign relay for resilience.
    DualRedundantMesh,
}

/// Physical trigger alerts detected by optocouplers, OBD-II, or software sentry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VehicleAlarmTrigger {
    DoorBreached,
    ShockDetected,
    TiltTowingDetected,
    GlassBreakAcoustic,
    IgnitionTamper,
    LowBatteryVoltage,
    PanicButton,
    SentryMotionDetected,
}

/// Compact security telemetry frame broadcasted over SX1262 LoRa (915 MHz) or saved to DTN spool.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VehicleSentryPacket {
    pub vehicle_id: String,
    pub timestamp_epoch_sec: u64,
    pub battery_voltage: f32,
    pub ignition_on: bool,
    pub lat_lon: (f64, f64),
    pub speed_kmh: f32,
    pub trigger: Option<VehicleAlarmTrigger>,
    pub signature: String,
}

impl VehicleSentryPacket {
    fn canonical_digest(
        vehicle_id: &str,
        ts: u64,
        battery_voltage: f32,
        ignition_on: bool,
        lat_lon: (f64, f64),
        speed_kmh: f32,
        trigger: Option<VehicleAlarmTrigger>,
    ) -> [u8; 32] {
        let payload = format!(
            "{}:{}:{:.2}:{}:{:.5}:{:.5}:{:.1}:{:?}",
            vehicle_id, ts, battery_voltage, ignition_on, lat_lon.0, lat_lon.1, speed_kmh, trigger
        );
        Sha256::digest(payload.as_bytes()).into()
    }

    /// Creates and cryptographically signs a sentry packet with the vehicle's Pearl Enclave DID.
    pub fn create_signed(
        identity: &PearlEnclaveIdentity,
        vehicle_id: impl Into<String>,
        battery_voltage: f32,
        ignition_on: bool,
        lat_lon: (f64, f64),
        speed_kmh: f32,
        trigger: Option<VehicleAlarmTrigger>,
    ) -> Result<Self, AtlantisProtocolError> {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let vid = vehicle_id.into();
        let digest = Self::canonical_digest(
            &vid,
            ts,
            battery_voltage,
            ignition_on,
            lat_lon,
            speed_kmh,
            trigger,
        );
        let sig_bytes = identity.sign_raw_digest(&digest);
        let signature = bytes_to_hex(&sig_bytes);

        Ok(Self {
            vehicle_id: vid,
            timestamp_epoch_sec: ts,
            battery_voltage,
            ignition_on,
            lat_lon,
            speed_kmh,
            trigger,
            signature,
        })
    }

    /// Verifies that the sentry packet signature matches the vehicle identity pubkey.
    pub fn verify_signature(
        &self,
        identity: &PearlEnclaveIdentity,
    ) -> Result<bool, AtlantisProtocolError> {
        self.verify_signature_for_did(identity.did())
    }

    /// Verifies the inner Ed25519 signature against any claimed `did:atlantis:...` public identifier.
    pub fn verify_signature_for_did(
        &self,
        sender_did: &str,
    ) -> Result<bool, AtlantisProtocolError> {
        let digest = Self::canonical_digest(
            &self.vehicle_id,
            self.timestamp_epoch_sec,
            self.battery_voltage,
            self.ignition_on,
            self.lat_lon,
            self.speed_kmh,
            self.trigger,
        );
        Ok(PearlEnclaveIdentity::verify_raw_digest(
            sender_did,
            &digest,
            &self.signature,
        ))
    }
}

/// Double-layer encrypted and signed dual-mode LoRa/Meshtastic mesh envelope:
/// - Inner `VehicleSentryPacket` is encrypted via ChaCha20-Poly1305 AEAD with AAD header binding.
/// - Outer metadata stores only privacy-filtered `PublicLocationDisclosure` and an Ed25519 signature.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EncryptedLoraMeshEnvelope {
    pub version: u8,
    pub sender_did: String,
    pub packet_nonce: u64,
    pub timestamp_epoch_sec: u64,
    pub transport_rail: LoraTransportRail,
    pub public_location: PublicLocationDisclosure,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
    pub outer_signature_hex: String,
}

impl EncryptedLoraMeshEnvelope {
    pub const CURRENT_VERSION: u8 = 1;

    fn compute_aad(
        version: u8,
        sender_did: &str,
        packet_nonce: u64,
        timestamp_epoch_sec: u64,
        transport_rail: LoraTransportRail,
    ) -> Vec<u8> {
        format!(
            "ATLANTIS_LORA_AAD_V1:{}:{}:{}:{}:{:?}",
            version, sender_did, packet_nonce, timestamp_epoch_sec, transport_rail
        )
        .into_bytes()
    }

    fn compute_outer_signing_digest(
        version: u8,
        sender_did: &str,
        packet_nonce: u64,
        timestamp_epoch_sec: u64,
        transport_rail: LoraTransportRail,
        public_location: &PublicLocationDisclosure,
        nonce_hex: &str,
        ciphertext_hex: &str,
    ) -> Result<[u8; 32], AtlantisProtocolError> {
        let pub_loc_json = serde_json::to_vec(public_location)
            .map_err(|e| AtlantisProtocolError::SerializationError(e.to_string()))?;
        let mut hasher = Sha256::new();
        hasher.update(b"ATLANTIS_LORA_OUTER_SIG_V1:");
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
        hasher.update(nonce_hex.as_bytes());
        hasher.update(b":");
        hasher.update(ciphertext_hex.as_bytes());
        Ok(hasher.finalize().into())
    }

    /// Encrypts and signs a `VehicleSentryPacket` into an `EncryptedLoraMeshEnvelope`.
    pub fn seal(
        identity: &PearlEnclaveIdentity,
        aead_key: &[u8; 32],
        packet: &VehicleSentryPacket,
        packet_nonce: u64,
        transport_rail: LoraTransportRail,
        policy: &LocationDisclosurePolicy,
    ) -> Result<Self, AtlantisProtocolError> {
        let version = Self::CURRENT_VERSION;
        let timestamp_epoch_sec = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let (ecef_x_m, ecef_y_m, ecef_z_m) = wgs84_to_ecef(packet.lat_lon.0, packet.lat_lon.1, 0.0);
        let private_telemetry = PrivateLocationTelemetry {
            latitude_deg: packet.lat_lon.0,
            longitude_deg: packet.lat_lon.1,
            altitude_m: 0.0,
            ecef_x_m,
            ecef_y_m,
            ecef_z_m,
            timestamp_ms: packet.timestamp_epoch_sec.saturating_mul(1000),
        };
        let public_location = policy.apply(&private_telemetry, identity.did());

        let plaintext = serde_json::to_vec(packet)
            .map_err(|e| AtlantisProtocolError::SerializationError(e.to_string()))?;

        // Unique 96-bit ChaCha20-Poly1305 nonce combining DID, monotonic counter, timestamp, and CSPRNG UUID entropy
        let mut nonce_hasher = Sha256::new();
        nonce_hasher.update(b"ATLANTIS_LORA_AEAD_NONCE_V1:");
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
        let outer_digest = Self::compute_outer_signing_digest(
            version,
            identity.did(),
            packet_nonce,
            timestamp_epoch_sec,
            transport_rail,
            &public_location,
            &nonce_hex,
            &ciphertext_hex,
        )?;
        let outer_signature_hex = bytes_to_hex(&identity.sign_raw_digest(&outer_digest));

        Ok(Self {
            version,
            sender_did: identity.did().to_string(),
            packet_nonce,
            timestamp_epoch_sec,
            transport_rail,
            public_location,
            nonce_hex,
            ciphertext_hex,
            outer_signature_hex,
        })
    }

    /// Verifies the outer Ed25519 signature, AEAD + AAD integrity, and inner `VehicleSentryPacket` signature.
    pub fn verify_and_open(
        &self,
        aead_key: &[u8; 32],
    ) -> Result<VehicleSentryPacket, AtlantisProtocolError> {
        if self.version != Self::CURRENT_VERSION {
            return Err(AtlantisProtocolError::CryptoError(format!(
                "Unsupported envelope version {}",
                self.version
            )));
        }

        let outer_digest = Self::compute_outer_signing_digest(
            self.version,
            &self.sender_did,
            self.packet_nonce,
            self.timestamp_epoch_sec,
            self.transport_rail,
            &self.public_location,
            &self.nonce_hex,
            &self.ciphertext_hex,
        )?;
        if !PearlEnclaveIdentity::verify_raw_digest(
            &self.sender_did,
            &outer_digest,
            &self.outer_signature_hex,
        ) {
            return Err(AtlantisProtocolError::CryptoError(
                "Outer Ed25519 envelope signature verification failed".into(),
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

        let packet: VehicleSentryPacket = serde_json::from_slice(&plaintext)
            .map_err(|e| AtlantisProtocolError::SerializationError(e.to_string()))?;

        if !packet.verify_signature_for_did(&self.sender_did)? {
            return Err(AtlantisProtocolError::CryptoError(
                "Inner VehicleSentryPacket signature mismatch for sender_did".into(),
            ));
        }

        Ok(packet)
    }
}

/// MQTT Service Envelope received from a community Meshtastic gateway or mqtt.meshtastic.org bridge.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MeshtasticMqttServiceEnvelope {
    pub channel_id: String,
    pub gateway_id: String,
    pub rssi_dbm: Option<i32>,
    pub snr_db: Option<f32>,
    pub hop_limit: u8,
    pub envelope: EncryptedLoraMeshEnvelope,
}

/// Verified, decrypted, and vaulted telemetry record stored in the Home Node security gate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerifiedLoraTelemetryRecord {
    pub sender_did: String,
    pub packet_nonce: u64,
    pub timestamp_epoch_sec: u64,
    pub transport_rail: LoraTransportRail,
    pub gateway_id: Option<String>,
    pub rssi_dbm: Option<i32>,
    pub snr_db: Option<f32>,
    pub public_location: PublicLocationDisclosure,
    pub ecef_coords: (f64, f64, f64),
    pub vehicle_id: String,
    pub battery_voltage: f32,
    pub ignition_on: bool,
    pub speed_kmh: f32,
    pub trigger: Option<VehicleAlarmTrigger>,
    pub vaulted_private_location: PrivateLocationTelemetry,
}

/// Security gate enforcing Ed25519 auth, monotonic anti-replay, ChaCha20-Poly1305 AEAD decryption,
/// and vaulting of private coordinates inside Atlantis Home Node.
#[derive(Debug, Clone)]
pub struct LoraMeshSecurityGate {
    aead_key: [u8; 32],
    pub highest_nonce_by_did: HashMap<String, u64>,
    pub records: Vec<VerifiedLoraTelemetryRecord>,
    pub rejected_count: u64,
}

impl LoraMeshSecurityGate {
    pub fn new(aead_key: [u8; 32]) -> Self {
        Self {
            aead_key,
            highest_nonce_by_did: HashMap::new(),
            records: Vec::new(),
            rejected_count: 0,
        }
    }

    /// Ingests an encrypted dual-mode LoRa envelope, validating signatures, anti-replay nonces,
    /// AEAD integrity, and inner signature before recording vaulted telemetry.
    pub fn ingest_envelope(
        &mut self,
        env: EncryptedLoraMeshEnvelope,
        gateway_id: Option<String>,
        rssi_dbm: Option<i32>,
        snr_db: Option<f32>,
    ) -> Result<VerifiedLoraTelemetryRecord, AtlantisProtocolError> {
        if env.packet_nonce == 0 {
            self.rejected_count += 1;
            return Err(AtlantisProtocolError::CryptoError(
                "Packet nonce must be >= 1".into(),
            ));
        }

        if let Some(&last_nonce) = self.highest_nonce_by_did.get(&env.sender_did) {
            if env.packet_nonce <= last_nonce {
                self.rejected_count += 1;
                return Err(AtlantisProtocolError::CryptoError(format!(
                    "Replay rejected for {}: nonce {} <= highest seen {}",
                    env.sender_did, env.packet_nonce, last_nonce
                )));
            }
        }

        let packet = match env.verify_and_open(&self.aead_key) {
            Ok(pkt) => pkt,
            Err(err) => {
                self.rejected_count += 1;
                return Err(err);
            }
        };

        let ecef_coords = wgs84_to_ecef(packet.lat_lon.0, packet.lat_lon.1, 0.0);
        let vaulted_private_location = PrivateLocationTelemetry {
            latitude_deg: packet.lat_lon.0,
            longitude_deg: packet.lat_lon.1,
            altitude_m: 0.0,
            ecef_x_m: ecef_coords.0,
            ecef_y_m: ecef_coords.1,
            ecef_z_m: ecef_coords.2,
            timestamp_ms: packet.timestamp_epoch_sec.saturating_mul(1000),
        };

        self.highest_nonce_by_did
            .insert(env.sender_did.clone(), env.packet_nonce);

        let record = VerifiedLoraTelemetryRecord {
            sender_did: env.sender_did,
            packet_nonce: env.packet_nonce,
            timestamp_epoch_sec: env.timestamp_epoch_sec,
            transport_rail: env.transport_rail,
            gateway_id,
            rssi_dbm,
            snr_db,
            public_location: env.public_location,
            ecef_coords,
            vehicle_id: packet.vehicle_id,
            battery_voltage: packet.battery_voltage,
            ignition_on: packet.ignition_on,
            speed_kmh: packet.speed_kmh,
            trigger: packet.trigger,
            vaulted_private_location,
        };

        // Bound in-memory history to the latest 256 verified records
        if self.records.len() >= 256 {
            self.records.remove(0);
        }
        self.records.push(record.clone());
        Ok(record)
    }
}

/// Simulated / hardware interface for PDM GPIO lines.
#[derive(Debug, Clone, Default)]
pub struct PdmHardwareInterface {
    pub pin_acc_ignition: bool,
    pub pin_door_sensor: bool,
    pub pin_shock_sensor: bool,
    pub relay_siren_active: bool,
    pub relay_starter_kill_active: bool,
}

impl PdmHardwareInterface {
    pub fn new() -> Self {
        Self::default()
    }

    /// Evaluates hardware lines to detect alarm conditions.
    pub fn evaluate_triggers(&mut self, voltage: f32) -> Option<VehicleAlarmTrigger> {
        if voltage < 11.8 {
            return Some(VehicleAlarmTrigger::LowBatteryVoltage);
        }
        if self.pin_shock_sensor {
            self.relay_siren_active = true;
            return Some(VehicleAlarmTrigger::ShockDetected);
        }
        if self.pin_door_sensor && !self.pin_acc_ignition {
            self.relay_siren_active = true;
            return Some(VehicleAlarmTrigger::DoorBreached);
        }
        None
    }

    /// Engages or disengages anti-theft starter-kill relay.
    pub fn set_starter_kill(&mut self, kill: bool) {
        self.relay_starter_kill_active = kill;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_car_sentry_packet_signature_and_verification() {
        let identity = PearlEnclaveIdentity::generate_ephemeral();
        let packet = VehicleSentryPacket::create_signed(
            &identity,
            "vehicle_vin_9921",
            12.6,
            false,
            (41.8781, -87.6298),
            0.0,
            Some(VehicleAlarmTrigger::DoorBreached),
        )
        .expect("packet signed");

        assert!(packet.verify_signature(&identity).expect("verified"));
    }

    #[test]
    fn test_pdm_alarm_evaluation_and_relays() {
        let mut pdm = PdmHardwareInterface::new();
        assert_eq!(pdm.evaluate_triggers(12.4), None);

        // Door opened while ignition off
        pdm.pin_door_sensor = true;
        let trigger = pdm.evaluate_triggers(12.4);
        assert_eq!(trigger, Some(VehicleAlarmTrigger::DoorBreached));
        assert!(pdm.relay_siren_active);

        // Low voltage trigger (XH-M609 cutoff threshold)
        pdm.pin_door_sensor = false;
        let low_v = pdm.evaluate_triggers(11.6);
        assert_eq!(low_v, Some(VehicleAlarmTrigger::LowBatteryVoltage));
    }

    fn test_aead_key() -> [u8; 32] {
        Sha256::digest(b"test-lora-mesh-aead-key-2026").into()
    }

    #[test]
    fn test_dual_mode_envelope_seal_open_and_privacy_filter() {
        let identity = PearlEnclaveIdentity::generate_ephemeral();
        let aead_key = test_aead_key();
        let raw_lat = 41.881832;
        let raw_lon = -87.623177;

        let packet = VehicleSentryPacket::create_signed(
            &identity,
            "kuroshio-field-pi-01",
            12.8,
            true,
            (raw_lat, raw_lon),
            42.5,
            Some(VehicleAlarmTrigger::SentryMotionDetected),
        )
        .expect("signed packet");

        let policy = LocationDisclosurePolicy::ObfuscatedSector { sector_id: 707 };

        for rail in [
            LoraTransportRail::PublicMeshtasticMqtt,
            LoraTransportRail::SovereignZeroTrustRelay,
        ] {
            let env =
                EncryptedLoraMeshEnvelope::seal(&identity, &aead_key, &packet, 1, rail, &policy)
                    .expect("seal succeeds");

            // Privacy verification: outer serialized JSON must never leak raw lat/lon
            let outer_json = serde_json::to_string(&env).expect("serialize");
            assert!(
                !outer_json.contains("41.881832") && !outer_json.contains("-87.623177"),
                "raw coordinates leaked into outer wire envelope"
            );
            assert!(matches!(
                env.public_location,
                PublicLocationDisclosure::ObfuscatedSector { sector_id: 707, .. }
            ));

            let opened = env.verify_and_open(&aead_key).expect("open succeeds");
            assert_eq!(opened.lat_lon, (raw_lat, raw_lon));
            assert_eq!(opened.vehicle_id, "kuroshio-field-pi-01");
        }
    }

    #[test]
    fn test_lora_gate_anti_replay_and_tamper_rejection() {
        let identity = PearlEnclaveIdentity::generate_ephemeral();
        let aead_key = test_aead_key();
        let mut gate = LoraMeshSecurityGate::new(aead_key);
        let policy = LocationDisclosurePolicy::PrivateVaultOnly;

        let pkt1 = VehicleSentryPacket::create_signed(
            &identity,
            "kuroshio-field-pi-01",
            12.5,
            false,
            (35.6762, 139.6503),
            0.0,
            None,
        )
        .unwrap();
        let env1 = EncryptedLoraMeshEnvelope::seal(
            &identity,
            &aead_key,
            &pkt1,
            10,
            LoraTransportRail::PublicMeshtasticMqtt,
            &policy,
        )
        .unwrap();

        let rec1 = gate
            .ingest_envelope(
                env1.clone(),
                Some("!a1b2c3d4".to_string()),
                Some(-98),
                Some(7.5),
            )
            .expect("initial packet accepted");
        assert_eq!(rec1.packet_nonce, 10);
        assert!(matches!(
            rec1.public_location,
            PublicLocationDisclosure::Hidden
        ));

        // 1. Replay same nonce (10) -> rejected
        assert!(gate
            .ingest_envelope(env1.clone(), None, None, None)
            .is_err());

        // 2. Replay older nonce (9) -> rejected
        let env_old = EncryptedLoraMeshEnvelope::seal(
            &identity,
            &aead_key,
            &pkt1,
            9,
            LoraTransportRail::PublicMeshtasticMqtt,
            &policy,
        )
        .unwrap();
        assert!(gate.ingest_envelope(env_old, None, None, None).is_err());

        // 3. Header/AAD/Ciphertext tamper on public MQTT -> rejected
        let env2 = EncryptedLoraMeshEnvelope::seal(
            &identity,
            &aead_key,
            &pkt1,
            11,
            LoraTransportRail::PublicMeshtasticMqtt,
            &policy,
        )
        .unwrap();

        let mut tampered_nonce = env2.clone();
        tampered_nonce.packet_nonce = 12;
        assert!(gate
            .ingest_envelope(tampered_nonce, None, None, None)
            .is_err());

        let mut tampered_ts = env2.clone();
        tampered_ts.timestamp_epoch_sec += 1;
        assert!(gate.ingest_envelope(tampered_ts, None, None, None).is_err());

        let mut tampered_ct = env2.clone();
        let flip = if tampered_ct.ciphertext_hex.starts_with('0') {
            '1'
        } else {
            '0'
        };
        tampered_ct
            .ciphertext_hex
            .replace_range(0..1, &flip.to_string());
        assert!(gate.ingest_envelope(tampered_ct, None, None, None).is_err());

        assert_eq!(gate.records.len(), 1);
        assert_eq!(gate.rejected_count, 5);
    }
}
