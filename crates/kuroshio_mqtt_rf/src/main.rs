use kuroshio_mqtt_rf::*;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Compact 915MHz LoRa RF Emergency Broadcast Packet (Wire representation)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoraSentryPacket {
    pub vehicle_did: String,
    pub state: String,
    pub trigger: String,
    pub timestamp_epoch_sec: u64,
    pub latitude: f64,
    pub longitude: f64,
    pub altitude_meters: f64,
    pub solar_usb_voltage: f32,
    pub packet_nonce: u32,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(|s| s.as_str()).unwrap_or("broker");

    match mode {
        "broker" => {
            let port = args
                .get(2)
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(1883);
            let bind_addr: SocketAddr = format!("0.0.0.0:{}", port).parse()?;
            let (broker, mut rx) = MqttBroker::new();

            // Background RF Antenna Listener
            tokio::spawn(async move {
                let rf = RfAntennaTransceiver::new("/dev/spidev0.0", 915.0);
                println!("[*] RF Antenna Listener subscribed to MQTT bus (kuroshio/rf/#, atlantis/siren/#)...");
                while let Ok(msg) = rx.recv().await {
                    if msg.topic.starts_with("kuroshio/rf")
                        || msg.topic.starts_with("atlantis/siren")
                    {
                        println!("\n⚡ [RF TRIGGER CAPTURED VIA MQTT]");
                        println!("   Topic   : {}", msg.topic);
                        println!("   Payload : {} bytes", msg.payload.len());
                        if let Ok(text) = std::str::from_utf8(&msg.payload) {
                            println!("   Content : {}", text);
                        }
                        let _ = rf.transmit_carrier_pulse(&msg.payload);
                    }
                }
            });

            broker.run_server(bind_addr).await?;
        }
        "publish" => {
            let broker_host = args.get(2).map(|s| s.as_str()).unwrap_or("127.0.0.1:1883");
            let topic = args
                .get(3)
                .map(|s| s.as_str())
                .unwrap_or("kuroshio/rf/transmit");
            println!(">> Connecting to MQTT Broker at {}...", broker_host);

            let mut stream = TcpStream::connect(broker_host).await?;

            // 1. Send CONNECT
            let connect_pkt = encode_connect("kuroshio-agent-sebastian");
            stream.write_all(&connect_pkt).await?;

            // Read CONNACK
            let mut connack_buf = [0u8; 4];
            stream.read_exact(&mut connack_buf).await?;
            if connack_buf[0] != (MQTT_PACKET_CONNACK << 4) {
                return Err("Failed to connect to MQTT broker".into());
            }
            println!("✓ MQTT Connected. Handshake successful.");

            // 2. Synthesize a 915MHz LoRa Emergency Sentry Packet (TR7N7T7 SPEC)
            let packet = LoraSentryPacket {
                vehicle_did: "did:atlantis:node:sebastian-screen-pi".to_string(),
                state: "TamperWarning".to_string(),
                trigger: "ManualPanicButton".to_string(),
                timestamp_epoch_sec: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
                latitude: 37.7749,
                longitude: -122.4194,
                altitude_meters: 15.0,
                solar_usb_voltage: 5.08,
                packet_nonce: 777,
            };

            let payload = serde_json::to_vec(&packet)?;
            println!(
                ">> Publishing {} bytes to topic `{}`...",
                payload.len(),
                topic
            );

            // 3. Send PUBLISH
            let pub_pkt = encode_publish(topic, &payload);
            stream.write_all(&pub_pkt).await?;
            println!("✓ MQTT PUBLISH sent to RF Antenna topic successfully.");

            // Flush and sleep briefly
            tokio::time::sleep(tokio::time::Duration::from_millis(500)).await;
        }
        _ => {
            println!("Usage: kuroshio_mqtt_rf [broker [PORT] | publish [BROKER_ADDR] [TOPIC]]");
        }
    }

    Ok(())
}
