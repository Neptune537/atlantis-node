//! # Atlantis Automated Gemini SBIR / Federal Compliance Audit Agent
//!
//! Evaluates NIST SP 800-171, CMMC Level 2, and AFWERX/NavalX SBIR Phase I
//! readiness across the live `ClubHomeNode`, `NetworkKeyVault`, `TideLedgerEngine`,
//! and sealed node attestation manifests.
//!
//! Security Invariant: NEVER includes raw API keys or secrets in any prompt,
//! snapshot, or persisted audit artifact.

use crate::network_vault::{NetworkKeyVault, VaultSecuritySummary};
use crate::ClubHomeNode;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;
use std::process::Stdio;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComplianceControlCheck {
    pub control_id: String,
    pub framework: String,
    pub title: String,
    pub status: String, // "PASS", "WARN", "FAIL"
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SbirAuditInputSnapshot {
    pub node_id: String,
    pub timestamp_epoch: u64,
    pub ledger_balanced: bool,
    pub ledger_account_count: usize,
    pub active_escrow_locked: f64,
    pub raft_peer_count: usize,
    pub dtn_wan_online: bool,
    pub dtn_spooled_count: usize,
    pub vault_encrypted_at_rest: bool,
    pub vault_cipher: String,
    pub vault_token_protected: bool,
    pub vault_key_count: usize,
    pub vault_providers: Vec<String>,
    pub nist_attestation_present: bool,
    pub nist_goose_airgap_passed: bool,
    pub nist_subnet_policy: String,
    pub nist_binary_count: usize,
    pub deterministic_controls: Vec<ComplianceControlCheck>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SbirComplianceAuditReport {
    pub audit_id: String,
    pub generated_at_epoch: u64,
    pub node_id: String,
    pub engine_used: String,
    pub overall_score: u8,
    pub readiness_tier: String,
    pub executive_summary: String,
    pub deterministic_controls: Vec<ComplianceControlCheck>,
    pub ai_findings: Vec<String>,
    pub remediation_actions: Vec<String>,
    pub sbir_afwerx_navalx_alignment: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct RunSbirAuditRequest {
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub offline_only: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
struct AiAuditPayload {
    overall_score: u8,
    readiness_tier: String,
    executive_summary: String,
    ai_findings: Vec<String>,
    remediation_actions: Vec<String>,
    sbir_afwerx_navalx_alignment: String,
}

fn default_attestation_path() -> String {
    std::env::var("ATLANTIS_ATTESTATION_PATH")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            "/home/zero/projects/Kuroshio Gyre/dist_sealed_node/config/nist_800_171_attestation.json"
                .to_string()
        })
}

pub fn build_audit_snapshot(
    node: &ClubHomeNode,
    vault: &NetworkKeyVault,
) -> SbirAuditInputSnapshot {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let (ledger_balanced, active_escrow_locked) = match node.ledger.verify_audit_invariants() {
        Ok(report) => (report.invariants_passed, report.active_escrow_locked),
        Err(_) => (false, 0.0),
    };
    let ledger_account_count = node.ledger.balances.len();
    let raft_peer_count = node.consensus.peers.len();
    let dtn_wan_online = node.dtn_store.is_wan_online;
    let dtn_spooled_count = node.dtn_store.buffered_count();

    let vault_summary: VaultSecuritySummary = vault.vault_security_summary();

    let att_path = default_attestation_path();
    let mut nist_attestation_present = false;
    let mut nist_goose_airgap_passed = false;
    let mut nist_subnet_policy = "unverified".to_string();
    let mut nist_binary_count = 0usize;

    if Path::new(&att_path).exists() {
        if let Ok(raw) = std::fs::read_to_string(&att_path) {
            if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                nist_attestation_present = true;
                nist_goose_airgap_passed =
                    v["goose_airgap_audit_passed"].as_bool().unwrap_or(false);
                nist_subnet_policy = v["subnet_isolation_policy"]
                    .as_str()
                    .unwrap_or("unverified")
                    .to_string();
                nist_binary_count = v["staged_binary_count"].as_u64().unwrap_or(0) as usize;
            }
        }
    }

    let subnet_isolated =
        nist_subnet_policy.contains("127.0.0.1") && nist_subnet_policy.contains("10.0.0.0/24");

    let deterministic_controls = vec![
        ComplianceControlCheck {
            control_id: "NIST-800-171-3.13.16".to_string(),
            framework: "NIST SP 800-171 Rev2".to_string(),
            title: "Protect Confidentiality of CUI & Credentials at Rest".to_string(),
            status: if vault_summary.encrypted_at_rest
                && vault_summary.cipher == "ChaCha20-Poly1305"
            {
                "PASS".to_string()
            } else {
                "FAIL".to_string()
            },
            evidence: format!(
                "NetworkKeyVault encrypted={} cipher={} stored_keys={}",
                vault_summary.encrypted_at_rest,
                vault_summary.cipher,
                vault_summary.stored_key_count
            ),
        },
        ComplianceControlCheck {
            control_id: "NIST-800-171-3.5.1".to_string(),
            framework: "NIST SP 800-171 Rev2".to_string(),
            title: "Identify System Users, Processes & Cluster Services".to_string(),
            status: if vault_summary.cluster_token_protected {
                "PASS".to_string()
            } else {
                "FAIL".to_string()
            },
            evidence: format!(
                "Vault export/import gated by cluster token={}; node_id={}",
                vault_summary.cluster_token_protected, node.consensus.node_id
            ),
        },
        ComplianceControlCheck {
            control_id: "NIST-800-171-3.13.1".to_string(),
            framework: "NIST SP 800-171 Rev2".to_string(),
            title: "Monitor, Control, and Protect Communications at System Boundaries".to_string(),
            status: if nist_attestation_present && subnet_isolated {
                "PASS".to_string()
            } else if nist_attestation_present {
                "WARN".to_string()
            } else {
                "WARN".to_string()
            },
            evidence: format!(
                "attestation_present={} subnet_policy={}",
                nist_attestation_present, nist_subnet_policy
            ),
        },
        ComplianceControlCheck {
            control_id: "CMMC-L2-SI.L2-3.14.1".to_string(),
            framework: "CMMC Level 2".to_string(),
            title: "Flaw Remediation & Zero-GC Goose Air-Gap Binary Integrity".to_string(),
            status: if nist_attestation_present && nist_goose_airgap_passed && nist_binary_count > 0
            {
                "PASS".to_string()
            } else {
                "WARN".to_string()
            },
            evidence: format!(
                "goose_airgap_audit_passed={} staged_binaries={}",
                nist_goose_airgap_passed, nist_binary_count
            ),
        },
        ComplianceControlCheck {
            control_id: "ATLANTIS-LEDGER-01".to_string(),
            framework: "Atlantis Zero-Sum Protocol".to_string(),
            title: "Double-Entry Accounting & Escrow Balance Invariant".to_string(),
            status: if ledger_balanced {
                "PASS".to_string()
            } else {
                "FAIL".to_string()
            },
            evidence: format!(
                "invariants_passed={} accounts={} escrow_locked={:.2}",
                ledger_balanced, ledger_account_count, active_escrow_locked
            ),
        },
        ComplianceControlCheck {
            control_id: "SBIR-DDIL-01".to_string(),
            framework: "AFWERX / NavalX DDIL Resilience".to_string(),
            title: "Disconnected / Degraded / Intermittent / Limited Mesh Readiness".to_string(),
            status: if raft_peer_count > 0 || dtn_wan_online {
                "PASS".to_string()
            } else {
                "WARN".to_string()
            },
            evidence: format!(
                "raft_peers={} dtn_wan_online={} dtn_spooled_bundles={}",
                raft_peer_count, dtn_wan_online, dtn_spooled_count
            ),
        },
    ];

    SbirAuditInputSnapshot {
        node_id: node.consensus.node_id.clone(),
        timestamp_epoch: now,
        ledger_balanced,
        ledger_account_count,
        active_escrow_locked,
        raft_peer_count,
        dtn_wan_online,
        dtn_spooled_count,
        vault_encrypted_at_rest: vault_summary.encrypted_at_rest,
        vault_cipher: vault_summary.cipher,
        vault_token_protected: vault_summary.cluster_token_protected,
        vault_key_count: vault_summary.stored_key_count,
        vault_providers: vault_summary.stored_providers,
        nist_attestation_present,
        nist_goose_airgap_passed,
        nist_subnet_policy,
        nist_binary_count,
        deterministic_controls,
    }
}

pub fn build_deterministic_report(snapshot: &SbirAuditInputSnapshot) -> SbirComplianceAuditReport {
    let total = snapshot.deterministic_controls.len().max(1);
    let mut points: u32 = 0;
    let mut findings = Vec::new();
    let mut actions = Vec::new();

    for c in &snapshot.deterministic_controls {
        match c.status.as_str() {
            "PASS" => points += 100,
            "WARN" => {
                points += 50;
                findings.push(format!("[{}] {}: {}", c.control_id, c.title, c.evidence));
            }
            _ => {
                findings.push(format!(
                    "[FAIL:{}] {}: {}",
                    c.control_id, c.title, c.evidence
                ));
            }
        }
    }

    let overall_score = (points / total as u32).min(100) as u8;
    let has_fail = snapshot
        .deterministic_controls
        .iter()
        .any(|c| c.status == "FAIL");

    let readiness_tier = if has_fail || overall_score < 60 {
        "CRITICAL_GAPS".to_string()
    } else if overall_score >= 85 {
        "PHASE_I_READY".to_string()
    } else {
        "REMEDIATION_REQUIRED".to_string()
    };

    if !snapshot.nist_attestation_present || !snapshot.nist_goose_airgap_passed {
        actions.push(
            "Run scripts/production_node_prep.sh to regenerate dist_sealed_node/config/nist_800_171_attestation.json and verify airgap_audit.goose."
                .to_string(),
        );
    }
    if snapshot.raft_peer_count == 0 {
        actions.push(
            "Register OpenRaft consensus peers via ATLANTIS_PEERS for multi-node DDIL quorum failover."
                .to_string(),
        );
    }
    if actions.is_empty() {
        actions.push(
            "Maintain periodic production_node_prep.sh SHA-256 attestations and quarterly DDIL partition drills."
                .to_string(),
        );
    }

    if findings.is_empty() {
        findings.push(
            "All deterministic NIST SP 800-171, CMMC Level 2, and Atlantis protocol checks passed."
                .to_string(),
        );
    }

    SbirComplianceAuditReport {
        audit_id: format!("sbir-audit-{}", Uuid::new_v4()),
        generated_at_epoch: snapshot.timestamp_epoch,
        node_id: snapshot.node_id.clone(),
        engine_used: "deterministic-airgap-local".to_string(),
        overall_score,
        readiness_tier,
        executive_summary: format!(
            "Local air-gapped compliance evaluation for node '{}' scored {}/100 across {} controls (ChaCha20-Poly1305 vault active, zero-sum ledger={}).",
            snapshot.node_id,
            overall_score,
            snapshot.deterministic_controls.len(),
            snapshot.ledger_balanced
        ),
        deterministic_controls: snapshot.deterministic_controls.clone(),
        ai_findings: findings,
        remediation_actions: actions,
        sbir_afwerx_navalx_alignment: "Supports AFWERX / NavalX SBIR Phase I Open Topic requirements for low-SWaP, ChaCha20-Poly1305 sealed edge nodes with DDIL store-and-forward resilience."
            .to_string(),
    }
}

/// Parses a Gemini Interactions API v1 JSON response (`steps` array) into the structured `AiAuditPayload`.
pub fn parse_gemini_interactions_audit_json(
    raw_response: &str,
) -> Result<SbirComplianceAuditReportSeed, String> {
    let v: Value =
        serde_json::from_str(raw_response).map_err(|e| format!("Invalid JSON: {}", e))?;
    let mut text_parts = Vec::new();
    if let Some(steps) = v["steps"].as_array() {
        for step in steps {
            if step["type"].as_str() == Some("model_output") {
                if let Some(contents) = step["content"].as_array() {
                    for part in contents {
                        if part["type"].as_str() == Some("text") {
                            if let Some(t) = part["text"].as_str() {
                                text_parts.push(t);
                            }
                        }
                    }
                }
            }
        }
    }
    let joined = text_parts.join("");
    let cleaned = joined
        .trim()
        .trim_start_matches("```json")
        .trim_start_matches("```")
        .trim_end_matches("```")
        .trim();
    let parsed: AiAuditPayload = serde_json::from_str(cleaned)
        .map_err(|e| format!("Failed parsing AI audit JSON: {}", e))?;

    Ok(SbirComplianceAuditReportSeed {
        overall_score: parsed.overall_score.min(100),
        readiness_tier: parsed.readiness_tier,
        executive_summary: parsed.executive_summary,
        ai_findings: parsed.ai_findings,
        remediation_actions: parsed.remediation_actions,
        sbir_afwerx_navalx_alignment: parsed.sbir_afwerx_navalx_alignment,
    })
}

#[derive(Debug, Clone)]
pub struct SbirComplianceAuditReportSeed {
    pub overall_score: u8,
    pub readiness_tier: String,
    pub executive_summary: String,
    pub ai_findings: Vec<String>,
    pub remediation_actions: Vec<String>,
    pub sbir_afwerx_navalx_alignment: String,
}

async fn post_json_curl(
    url: &str,
    headers: &[(&str, String)],
    body: &Value,
) -> Result<(u16, String), String> {
    let mut cmd = Command::new("curl");
    cmd.arg("-sS")
        .arg("--max-time")
        .arg("25")
        .arg("-X")
        .arg("POST")
        .arg("-w")
        .arg("\n%{http_code}")
        .arg("-H")
        .arg("Content-Type: application/json");

    for (k, v) in headers {
        cmd.arg("-H").arg(format!("{}: {}", k, v));
    }

    cmd.arg("--data-binary")
        .arg("@-")
        .arg(url)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(body.to_string().as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        drop(stdin);
    }
    let output = child.wait_with_output().await.map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
    }
    let raw = String::from_utf8_lossy(&output.stdout);
    let mut parts = raw.rsplitn(2, '\n');
    let code = parts
        .next()
        .unwrap_or("0")
        .trim()
        .parse::<u16>()
        .unwrap_or(0);
    let resp_body = parts.next().unwrap_or("").to_string();
    Ok((code, resp_body))
}

fn resolve_api_key(env_var: &str, vault: &NetworkKeyVault) -> Option<String> {
    if let Ok(v) = std::env::var(env_var) {
        if !v.trim().is_empty() {
            return Some(v.trim().to_string());
        }
    }
    vault.get_key(env_var)
}

fn normalize_gemini_model(model: &str) -> String {
    let m = model.trim();
    if m.starts_with("gemini-2.") || m.starts_with("gemini-1.") {
        "gemini-4-carbon".to_string()
    } else if m.is_empty() {
        "gemini-4-carbon".to_string()
    } else {
        m.to_string()
    }
}

pub async fn run_sbir_audit(
    snapshot: SbirAuditInputSnapshot,
    vault: &NetworkKeyVault,
    model_opt: Option<String>,
    offline_only: bool,
) -> SbirComplianceAuditReport {
    let report = run_sbir_audit_inner(&snapshot, vault, model_opt, offline_only).await;
    persist_audit_report(vault.data_dir(), &report);
    report
}

async fn run_sbir_audit_inner(
    snapshot: &SbirAuditInputSnapshot,
    vault: &NetworkKeyVault,
    model_opt: Option<String>,
    offline_only: bool,
) -> SbirComplianceAuditReport {
    if offline_only {
        return build_deterministic_report(snapshot);
    }

    let requested_model = model_opt
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "gemini-4-carbon".to_string());
    let snapshot_json = serde_json::to_string_pretty(snapshot).unwrap_or_default();

    let system_instruction = "You are the Atlantis Federal Compliance & SBIR Phase I (AFWERX/NavalX) Lead Auditor. \
        Analyze the provided non-secret node telemetry snapshot against NIST SP 800-171 Rev2, CMMC Level 2, and DoD DDIL resilience criteria. \
        Return ONLY valid JSON matching the requested schema.";

    // 1. Try Gemini Interactions API v1 unless an OpenAI model was explicitly requested
    if !requested_model.starts_with("gpt-")
        && !requested_model.starts_with("o1")
        && !requested_model.starts_with("o3")
    {
        if let Some(gemini_key) = resolve_api_key("GEMINI_API_KEY", vault) {
            let model = normalize_gemini_model(&requested_model);
            let body = json!({
                "model": model,
                "system_instruction": system_instruction,
                "input": format!("Evaluate this Atlantis node compliance snapshot:\n{}", snapshot_json),
                "generation_config": {
                    "max_output_tokens": 2048,
                    "thinking_level": "medium"
                },
                "response_format": {
                    "type": "text",
                    "mime_type": "application/json",
                    "schema": {
                        "type": "object",
                        "properties": {
                            "overall_score": { "type": "integer" },
                            "readiness_tier": { "type": "string" },
                            "executive_summary": { "type": "string" },
                            "ai_findings": { "type": "array", "items": { "type": "string" } },
                            "remediation_actions": { "type": "array", "items": { "type": "string" } },
                            "sbir_afwerx_navalx_alignment": { "type": "string" }
                        },
                        "required": [
                            "overall_score",
                            "readiness_tier",
                            "executive_summary",
                            "ai_findings",
                            "remediation_actions",
                            "sbir_afwerx_navalx_alignment"
                        ]
                    }
                }
            });
            let headers = [("x-goog-api-key", gemini_key)];
            if let Ok((200, raw)) = post_json_curl(
                "https://generativelanguage.googleapis.com/v1/interactions",
                &headers,
                &body,
            )
            .await
            {
                if let Ok(seed) = parse_gemini_interactions_audit_json(&raw) {
                    return SbirComplianceAuditReport {
                        audit_id: format!("sbir-audit-{}", Uuid::new_v4()),
                        generated_at_epoch: snapshot.timestamp_epoch,
                        node_id: snapshot.node_id.clone(),
                        engine_used: format!("{} (Interactions API v1)", model),
                        overall_score: seed.overall_score,
                        readiness_tier: seed.readiness_tier,
                        executive_summary: seed.executive_summary,
                        deterministic_controls: snapshot.deterministic_controls.clone(),
                        ai_findings: seed.ai_findings,
                        remediation_actions: seed.remediation_actions,
                        sbir_afwerx_navalx_alignment: seed.sbir_afwerx_navalx_alignment,
                    };
                }
            }
        }
    }

    // 2. Fallback to OpenAI if OPENAI_API_KEY is available
    if let Some(openai_key) = resolve_api_key("OPENAI_API_KEY", vault) {
        let model = if requested_model.starts_with("gpt-") || requested_model.starts_with("o") {
            requested_model
        } else {
            "gpt-4o".to_string()
        };
        let body = json!({
            "model": model,
            "messages": [
                { "role": "system", "content": system_instruction },
                { "role": "user", "content": format!("Evaluate this Atlantis node compliance snapshot and respond with JSON keys overall_score, readiness_tier, executive_summary, ai_findings, remediation_actions, sbir_afwerx_navalx_alignment:\n{}", snapshot_json) }
            ],
            "response_format": { "type": "json_object" },
            "max_tokens": 2048
        });
        let headers = [("Authorization", format!("Bearer {}", openai_key))];
        if let Ok((200, raw)) = post_json_curl(
            "https://api.openai.com/v1/chat/completions",
            &headers,
            &body,
        )
        .await
        {
            if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                if let Some(content) = v["choices"][0]["message"]["content"].as_str() {
                    if let Ok(parsed) = serde_json::from_str::<AiAuditPayload>(content) {
                        return SbirComplianceAuditReport {
                            audit_id: format!("sbir-audit-{}", Uuid::new_v4()),
                            generated_at_epoch: snapshot.timestamp_epoch,
                            node_id: snapshot.node_id.clone(),
                            engine_used: format!("openai ({})", model),
                            overall_score: parsed.overall_score.min(100),
                            readiness_tier: parsed.readiness_tier,
                            executive_summary: parsed.executive_summary,
                            deterministic_controls: snapshot.deterministic_controls.clone(),
                            ai_findings: parsed.ai_findings,
                            remediation_actions: parsed.remediation_actions,
                            sbir_afwerx_navalx_alignment: parsed.sbir_afwerx_navalx_alignment,
                        };
                    }
                }
            }
        }
    }

    // 3. Deterministic air-gapped local fallback
    build_deterministic_report(snapshot)
}

pub fn persist_audit_report(data_dir: &str, report: &SbirComplianceAuditReport) {
    let path = Path::new(data_dir).join("last_sbir_audit.json");
    if let Ok(bytes) = serde_json::to_vec_pretty(report) {
        let _ = std::fs::write(path, bytes);
    }
}

pub fn load_cached_audit_report(data_dir: &str) -> Option<SbirComplianceAuditReport> {
    let path = Path::new(data_dir).join("last_sbir_audit.json");
    let bytes = std::fs::read(path).ok()?;
    serde_json::from_slice::<SbirComplianceAuditReport>(&bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network_vault::SetKeyRequest;

    #[test]
    fn test_deterministic_sbir_audit_scoring_and_zero_secret_leak() {
        let dir = std::env::temp_dir().join(format!("sbir_audit_test_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let dir_str = dir.to_string_lossy().to_string();

        let vault = NetworkKeyVault::new(&dir_str, "audit-node-01");
        let secret_gemini = "AIzaSyULTRASECRETKEY999988887777";
        let secret_openai = "sk-proj-ULTRASECRETKEY11112222";
        vault
            .set_key(SetKeyRequest {
                provider: "gemini".to_string(),
                key_name: "GEMINI_API_KEY".to_string(),
                api_key: secret_gemini.to_string(),
                description: None,
            })
            .unwrap();
        vault
            .set_key(SetKeyRequest {
                provider: "openai".to_string(),
                key_name: "OPENAI_API_KEY".to_string(),
                api_key: secret_openai.to_string(),
                description: None,
            })
            .unwrap();

        let node = ClubHomeNode::new("audit-node-01", 0.02);
        let snapshot = build_audit_snapshot(&node, &vault);
        let serialized = serde_json::to_string(&snapshot).unwrap();

        // Zero-secret-leak invariant: raw keys must NEVER appear in snapshot or report
        assert!(!serialized.contains(secret_gemini));
        assert!(!serialized.contains(secret_openai));
        assert!(snapshot.vault_encrypted_at_rest);
        assert_eq!(snapshot.vault_cipher, "ChaCha20-Poly1305");
        assert_eq!(snapshot.deterministic_controls.len(), 6);

        let report = build_deterministic_report(&snapshot);
        assert_eq!(report.engine_used, "deterministic-airgap-local");
        assert!(report.overall_score > 0);
        let report_json = serde_json::to_string(&report).unwrap();
        assert!(!report_json.contains(secret_gemini));
        assert!(!report_json.contains(secret_openai));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_parse_gemini_interactions_steps_json_report() {
        let sample_response = r#"{
            "id": "v1_test_interaction",
            "model": "gemini-4-carbon",
            "status": "completed",
            "steps": [
                { "type": "thought", "summary": "Evaluating NIST controls." },
                {
                    "type": "model_output",
                    "content": [
                        {
                            "type": "text",
                            "text": "{\"overall_score\":94,\"readiness_tier\":\"PHASE_I_READY\",\"executive_summary\":\"Node complies with NIST 800-171 and CMMC L2.\",\"ai_findings\":[\"ChaCha20-Poly1305 vault verified.\"],\"remediation_actions\":[\"Schedule quarterly DDIL test.\"],\"sbir_afwerx_navalx_alignment\":\"Strong AFWERX/NavalX Phase I readiness.\"}"
                        }
                    ]
                }
            ]
        }"#;

        let seed = parse_gemini_interactions_audit_json(sample_response)
            .expect("must parse Gemini Interactions API steps response");
        assert_eq!(seed.overall_score, 94);
        assert_eq!(seed.readiness_tier, "PHASE_I_READY");
        assert_eq!(seed.ai_findings.len(), 1);
        assert_eq!(seed.remediation_actions.len(), 1);
    }
}
