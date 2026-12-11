# Atlantis Node (Tier 3 Epipelagic & Abyssal Node Core)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/Neptune537/atlantis-node)](https://github.com/Neptune537/atlantis-node/releases)
[![Build Status](https://img.shields.io/github/actions/workflow/status/Neptune537/atlantis-node/release-aarch64.yml?branch=master)](https://github.com/Neptune537/atlantis-node/actions)
[![Target: aarch64-unknown-linux-musl](https://img.shields.io/badge/target-aarch64--musl-brightgreen.svg)]()

Production-grade, sovereign node core for the **Kuroshio Gyre** decentralized ecosystem. Designed for bare-metal execution on Raspberry Pi 4/5, SBCs, and 64-bit ARM edge nodes, Atlantis couples **Token-2022 double-entry accounting**, **OpenRaft distributed consensus**, **Zero-Knowledge HTLC geofencing**, and a live terminal dashboard (**Ratatui TUI**).

---

## ⚡ 1-Line Quickstart (Raspberry Pi / SBCs / Linux ARM64)

Install and start the complete Atlantis systemd daemon and node core in one line:

```bash
curl -sSL https://raw.githubusercontent.com/Neptune537/atlantis-node/master/scripts/install.sh | sudo bash
```

### For Merchant / POS Store Nodes:
```bash
curl -sSL https://raw.githubusercontent.com/Neptune537/atlantis-node/master/scripts/provision_store_node.sh | sudo bash
```

---

## 🏛️ System Architecture

```
                                  [ Kuroshio Mesh / P2P Transport ]
                                                 │
                                                 ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│ ATLANTIS NODE (Tier 3 Sovereign Edge Hub)                                              │
│                                                                                        │
│  [ crates/home_node ]                                                                  │
│   • Actix-Web / Axum REST & WebSocket Gateways                                         │
│   • Google OAuth OpenID JWKS DID Binding (Entropy-enforced verification)               │
│   • Ratatui Real-Time TUI Dashboard (Raft peers, ledger telemetry, mesh activity)      │
│                                                                                        │
│  [ crates/tide_ledger ]                                                                │
│   • Zero-Sum Double-Entry Ledger (Invariable balanced journals, non-negative checks)   │
│   • OpenRaft v0.9 Consensus Integration with state-machine snapshotting                │
│                                                                                        │
│  [ crates/kuroshio_mesh ]                                                              │
│   • Zero-Knowledge Geofence Bounties (Groth16 transcript witness checks)               │
│   • Noise-authenticated peer-to-peer transport                                         │
│                                                                                        │
│  [ crates/olympus & atlantis_protocol ]                                                │
│   • High-entropy secure enclave key derivation (PearlEnclaveIdentity)                  │
│   • Cryptographic DID issuance and cross-crate protocol wire types                     │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 📦 Workspace Crates

| Crate | Path | Responsibility |
| :--- | :--- | :--- |
| **`home_node`** | [`crates/home_node`](crates/home_node) | Primary binary service, REST endpoints, Ratatui TUI, and hardware watchdog integration. |
| **`tide_ledger`** | [`crates/tide_ledger`](crates/tide_ledger) | Sovereign double-entry bookkeeping engine and OpenRaft consensus cluster state machine. |
| **`kuroshio_mesh`**| [`crates/kuroshio_mesh`](crates/kuroshio_mesh)| P2P mesh transport, HTLC time-locks, and Groth16 zero-knowledge location proofs. |
| **`kuroshio_mesh_bridge`**| [`atlantis_pi_services`](crates/atlantis_pi_services/src/kuroshio_mesh_bridge.rs)| WireGuard/userspace-compatible `kuroshio0` overlay (`10.77.0.0/24`, Olympus hub); config gen + tunnel health fence (OFF-167). |
| **`atlantis_protocol`** | [`crates/atlantis_protocol`](crates/atlantis_protocol) | Canonical protocol schemas, wire envelopes, and cryptographic DID bindings. |
| **`olympus`** | [`crates/olympus`](crates/olympus) | Root authority keystone, Pearl Enclave salt derivation, and anchor verification. |
| **`solana_programs`** | [`crates/solana_programs`](crates/solana_programs) | On-chain Anchor / Token-2022 smart contract programs for Solana settlement. |
| **`ai_gate`** | [`crates/ai_gate`](crates/ai_gate) | Subsurface LLM gateway, `AiModelRevolver` cylinder, and Gemini 4 fallback bridge. |
| **`atlantis_pi_services`** | [`crates/atlantis_pi_services`](crates/atlantis_pi_services) | Pure Rust edge binaries: `ai_revolver_gateway` (`:8084`), `codex_studio` (`:5050`), `siren_radio_broadcaster` (`:8082`), `cinema_media_service` (`:8085`). |

### Cluster Key Vault & SBIR Compliance Audit Agent (`home_node`)
- **Encrypted Key Vault (`network_vault.rs` + `vault_autosync.rs`)**: Stores Gemini, OpenAI, Groq, OpenRouter, Cloudflare API keys, and Wi-Fi PSKs (`provider: "wifi"`, key `wifi_profile:<ssid>`) encrypted at rest in `cluster_vault.enc.json` (`ChaCha20-Poly1305`, mode `0600`), with masked listing (`GET /api/vault/keys`), key creation/deletion (`POST /api/vault/keys`, `DELETE /api/vault/keys/:key_name`), loopback + token-gated Wi-Fi profile read (`GET /api/vault/wifi-profiles`), and cluster-token-gated (`X-Atlantis-Vault-Token`) LAN export/import/peer-sync (`/api/vault/export`, `/api/vault/import`, `/api/vault/sync-peer`). Background autosync (`ATLANTIS_VAULT_SYNC_PEERS`, `ATLANTIS_VAULT_AUTOSYNC_SECS`) pushes vault bundles to reachable LAN/mesh peers and writes secret-free digests (`vault_peer_digest.json`) for kuroshio-memory-band peer-table convergence.
- **Reconnect home network (`reconnect_home_network.rs`, OFF-168)**: Loopback + vault-token action for `kuroshio-actuator` / levi / gigpet — inspect link health, pull vault Wi-Fi profiles, plan/apply `nmcli` + bounce existing `kuroshio0` mesh (`POST /api/network/reconnect-home`, `POST /api/actuator/reconnect-home-network`). Default `dry_run: true`; raw PSKs never logged or returned in reports. Does not reinvent the OFF-167 mesh bridge.
- **Bluetooth vault fallback (`bluetooth_vault_fallback.rs` + `kuroshio_pi_link`, OFF-169)**: Trusted MAC allowlist in vault (`provider: "bluetooth"`, key `bt_trusted_mac:<MAC>`) with `bt_trusted_macs.json` sidecar; `kuroshio-pair-v1` Ed25519 challenge-response enrollment; ChaCha20-Poly1305 vault deltas (Wi-Fi + mesh endpoints) over BlueZ when IP is partitioned (`MockBlueZ` / `bluetoothctl` fallback; prefer `bluer` on Pi). Applies received Wi-Fi via mockable nmcli when home Wi-Fi is lost — never logs PSKs. Live Pi radio verify deferred.
- **SBIR Compliance Audit Agent (`sbir_audit_agent.rs`)**: Evaluates NIST SP 800-171 Rev2, CMMC Level 2, and AFWERX/NavalX SBIR Phase I readiness (`GET /api/audit/sbir`, `POST /api/audit/sbir/run`) using deterministic control checks plus optional structured `gemini-4-carbon` Interactions API v1 (or OpenAI `gpt-4o`) analysis, strictly excluding raw secret values.
- **AI Revolver & Codex Studio (`:8084`, `:5050`)**: Support **Google Gemini 4** (`gemini-4-hydrogen`, `gemini-4-argon`, `gemini-4-carbon`, `gemini-3.5-flash-lite`) via `POST https://generativelanguage.googleapis.com/v1/interactions` (`x-goog-api-key`), OpenAI (`gpt-4o`, `o3-mini`), multimodal image/PDF inputs, and live SSE streaming.

---

## Economy design

For gameplay currencies, CYAN, Google-linked wallets, and the club treasury rollout, see the [CYAN economy proposal](CYAN_ECONOMY_PROPOSAL.md). It distinguishes the models in this checkout from deployed financial features.

## 🛠️ Building From Source

### Prerequisites
- Rust 1.80+ (`stable`)
- `cross` (if cross-compiling for ARM/aarch64)

```bash
# Clone the repository
git clone https://github.com/Neptune537/atlantis-node.git
cd atlantis-node

# Run full test suite across workspace crates
cargo test --workspace

# Build optimized binary
cargo build --release -p home_node
```

### Cross-Compiling for aarch64 (Raspberry Pi 4 / 5):
```bash
cross build --target aarch64-unknown-linux-musl --release -p home_node
```

---

## 🔐 Security & Hardening

Atlantis enforces strict production-level cryptographic standards:
- **Zero-Sum Ledger Integrity:** All credit/debit transaction pairs must balance to exactly zero within integer micro-units.
- **ZK Geofence Proofs:** Groth16 zero-knowledge proofs enforce cryptographic transcript binding to prevent GPS spoofing and replay attacks.
- **Entropy Enclave Derivation:** Master seeds and authority keys are derived with high-entropy salt and secure environment variables, never hardcoded strings.
- **Strict JWT Verification:** OAuth claims strictly parse 3-part signed tokens with signature entropy guarantees.

---

## 📄 License
MIT © Kuroshio Gyre Ecosystem
