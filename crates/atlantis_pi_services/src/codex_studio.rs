//! # Kuroshio Codex Studio & CLI Harness (Pure Rust)
//!
//! Pure Rust AI Engineering Harness on port 5050 (or CLI mode with `--cli <prompt...>`):
//! - Uses **Google Gemini 4 Interactions API v1** (`POST /v1/interactions` with `x-goog-api-key`)
//!   supporting `gemini-4-hydrogen`, `gemini-4-argon`, `gemini-4-carbon`, `gemini-3.5-flash-lite`,
//!   stateful multi-turn (`previous_interaction_id`), thinking levels, multimodal image/PDF inputs,
//!   and live Server-Sent Events (SSE) streaming (`/api/generate/stream`)
//! - Uses **OpenAI** (`https://api.openai.com/v1/chat/completions`) for `gpt-4o` / `o3-mini`
//! - Uses **xAI Grok** (`https://api.x.ai/v1/responses`) for Grok models
//! - Fetches stored keys securely from the **ChaCha20-Poly1305 Atlantis Cluster Key Vault** (`:8081`)
//! - Proxies safe vault management (`/api/vault/keys`) and SBIR Compliance Audit (`/api/audit/sbir/run`)
//! - Falls back seamlessly to local `ai_revolver_gateway` (`:8084`) or offline invariant mode

use axum::{
    extract::{DefaultBodyLimit, Path as AxumPath, State},
    http::{HeaderMap, StatusCode},
    response::{
        sse::{Event, KeepAlive, Sse},
        Html,
    },
    routing::{delete, get, post},
    Json, Router,
};
use futures_util::stream::{self, Stream};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::convert::Infallible;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::{mpsc, Mutex};
use tower_http::cors::CorsLayer;
use tracing::info;

const HTML_PAGE: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Kuroshio Codex Studio // Gemini 4 &amp; OpenAI Harness</title>
    <style>
        :root {
            --bg: #030712;
            --surface: #0f172a;
            --panel: #1e293b;
            --accent: #38bdf8;
            --accent-glow: rgba(56, 189, 248, 0.2);
            --text: #f8fafc;
            --muted: #94a3b8;
            --border: #334155;
            --code-bg: #020617;
        }
        * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, monospace; }
        body { background: var(--bg); color: var(--text); padding: 24px; min-height: 100vh; }
        .header { max-width: 1360px; margin: 0 auto 20px; display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid var(--border); padding-bottom: 16px; }
        .brand { display: flex; align-items: center; gap: 12px; }
        .logo { width: 36px; height: 36px; background: linear-gradient(135deg, #0284c7, #38bdf8); border-radius: 8px; display: flex; align-items: center; justify-content: center; font-weight: 800; font-size: 1.1rem; color: #fff; }
        .title { font-size: 1.3rem; font-weight: 700; letter-spacing: 0.05em; }
        .sub { font-size: 0.75rem; color: var(--muted); text-transform: uppercase; }
        .badge { background: var(--accent-glow); border: 1px solid var(--accent); color: var(--accent); padding: 4px 12px; border-radius: 9999px; font-size: 0.8rem; font-weight: 600; }
        .layout { max-width: 1360px; margin: 0 auto; display: grid; grid-template-columns: 370px 1fr; gap: 20px; }
        @media(max-width: 900px) { .layout { grid-template-columns: 1fr; } }
        .sidebar { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 18px; display: flex; flex-direction: column; gap: 14px; height: fit-content; }
        .label { font-size: 0.75rem; font-weight: 700; text-transform: uppercase; color: var(--accent); margin-bottom: 6px; }
        input, select, textarea { width: 100%; background: var(--code-bg); border: 1px solid var(--border); border-radius: 6px; padding: 9px 10px; color: #fff; font-size: 0.85rem; outline: none; transition: 0.2s; }
        input:focus, select:focus, textarea:focus { border-color: var(--accent); }
        .vault-box { background: rgba(56, 189, 248, 0.05); border: 1px dashed var(--accent); border-radius: 8px; padding: 12px; display: flex; flex-direction: column; gap: 8px; }
        .vault-btn { background: #0369a1; color: #fff; border: none; border-radius: 4px; padding: 6px 10px; font-size: 0.75rem; font-weight: 700; cursor: pointer; }
        .vault-btn:hover { background: #0284c7; }
        .vault-btn.secondary { background: #1e293b; border: 1px solid var(--border); color: var(--text); }
        .vault-btn.secondary:hover { border-color: var(--accent); color: var(--accent); }
        .vault-list { font-size: 0.73rem; color: var(--muted); font-family: monospace; max-height: 110px; overflow-y: auto; display: flex; flex-direction: column; gap: 4px; }
        .vault-row { display: flex; justify-content: space-between; align-items: center; gap: 6px; background: rgba(2,6,23,0.6); padding: 4px 6px; border-radius: 4px; }
        .del-btn { background: transparent; border: 1px solid #ef4444; color: #f87171; border-radius: 4px; padding: 1px 6px; font-size: 0.7rem; cursor: pointer; }
        .del-btn:hover { background: rgba(239,68,68,0.2); }
        .main-stage { display: flex; flex-direction: column; gap: 16px; }
        .editor-card { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 18px; display: flex; flex-direction: column; gap: 10px; }
        .editor-header { display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; }
        .controls-row { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; }
        .attach-chips { display: flex; flex-wrap: wrap; gap: 8px; }
        .attach-chip { display: inline-flex; align-items: center; gap: 6px; background: var(--panel); border: 1px solid var(--border); border-radius: 6px; padding: 4px 8px; font-size: 0.75rem; }
        .attach-chip img { width: 20px; height: 20px; object-fit: cover; border-radius: 3px; }
        .run-btn { background: #0284c7; color: #fff; border: none; border-radius: 6px; padding: 10px 18px; font-weight: 700; cursor: pointer; transition: 0.2s; font-size: 0.85rem; }
        .run-btn:hover { background: #38bdf8; color: #020617; }
        .thought-box { display: none; background: rgba(56, 189, 248, 0.06); border-left: 3px solid var(--accent); padding: 10px 12px; border-radius: 4px; font-size: 0.78rem; color: #bae6fd; white-space: pre-wrap; max-height: 140px; overflow-y: auto; }
        .output-box { min-height: 300px; max-height: 540px; overflow-y: auto; background: var(--code-bg); border: 1px solid var(--border); border-radius: 8px; padding: 16px; font-family: "Fira Code", monospace; font-size: 0.85rem; line-height: 1.5; white-space: pre-wrap; color: #e2e8f0; }
        .status-pill { font-size: 0.75rem; color: var(--muted); }
        .inline-check { display: inline-flex; align-items: center; gap: 6px; font-size: 0.78rem; color: var(--muted); cursor: pointer; width: auto; }
        .inline-check input { width: auto; }
    </style>
</head>
<body>
    <div class="header">
        <div class="brand">
            <div class="logo">CX</div>
            <div>
                <div class="title">KUROSHIO CODEX STUDIO (RUST)</div>
                <div class="sub">Gemini 4 Interactions v1 &amp; OpenAI Streaming Multimodal Harness</div>
            </div>
        </div>
        <div class="badge">● PURE RUST ENGINE ONLINE</div>
    </div>

    <div class="layout">
        <div class="sidebar">
            <div class="vault-box">
                <div class="label" style="display:flex; justify-content:space-between; align-items:center; margin-bottom:0;">
                    <span>🛡️ ChaCha20-Poly1305 Encrypted Node Vault</span>
                    <button class="vault-btn" onclick="syncVaultKeys()">Refresh</button>
                </div>
                <div style="font-size:0.7rem; color:var(--muted);">Encrypted at rest (cluster_vault.enc.json) &amp; token-gated across LAN.</div>
                <div style="display:flex; gap:6px;">
                    <select id="vaultProvider" style="padding:6px; font-size:0.75rem;">
                        <option value="gemini">Google Gemini</option>
                        <option value="openai">OpenAI</option>
                        <option value="xai">xAI Grok</option>
                        <option value="groq">Groq</option>
                        <option value="openrouter">OpenRouter</option>
                        <option value="cloudflare">Cloudflare AI</option>
                    </select>
                    <input type="password" id="vaultKeyInput" placeholder="Paste API Key" style="padding:6px; font-size:0.75rem;">
                </div>
                <button class="vault-btn" onclick="saveKeyToVault()">Save to Encrypted Vault</button>
                <div class="vault-list" id="vaultKeyList">Loading cluster keys...</div>
            </div>

            <div>
                <div class="label">Direct Override API Key (Optional)</div>
                <input type="password" id="apiKey" placeholder="Blank fetches from Encrypted Node Vault">
            </div>

            <div>
                <div class="label">Target Engine / Model</div>
                <select id="modelSelect">
                    <option value="gemini-4-hydrogen" selected>Gemini 4 Hydrogen (Balanced Multimodal &amp; Agentic)</option>
                    <option value="gemini-4-argon">Gemini 4 Argon (Fast Interactive Coding)</option>
                    <option value="gemini-4-carbon">Gemini 4 Carbon (Frontier Reasoning &amp; Security)</option>
                    <option value="gemini-3.5-flash-lite">Gemini 3.5 Flash-Lite (Ultra-Fast 1M Context)</option>
                    <option value="gpt-4o">OpenAI GPT-4o (Multimodal &amp; Code)</option>
                    <option value="o3-mini">OpenAI o3-mini (Fast Reasoning)</option>
                    <option value="grok-4.7">xAI Grok 4.7 (Agentic &amp; Reasoning)</option>
                    <option value="grok-4.3">xAI Grok 4.3 (Fast &amp; General)</option>
                    <option value="revolver-local">Kuroshio Local AI Revolver (:8084)</option>
                </select>
            </div>

            <div style="display:grid; grid-template-columns: 1fr 1fr; gap:10px; align-items:end;">
                <div>
                    <div class="label">Thinking Level</div>
                    <select id="thinkingLevel">
                        <option value="minimal">Minimal</option>
                        <option value="low" selected>Low</option>
                        <option value="medium">Medium</option>
                        <option value="high">High</option>
                    </select>
                </div>
                <label class="inline-check" style="padding-bottom:8px;">
                    <input type="checkbox" id="streamToggle" checked>
                    <span>Stream Live (SSE)</span>
                </label>
            </div>

            <div>
                <div class="label">System Invariant Directive</div>
                <textarea id="systemPrompt" rows="4">You are the Kuroshio Engineering Codex Agent. 
Write high-performance pure Rust and Goose code adhering strictly to zero-GC memory models, 64-bit WGS84 ECEF coordinates, and NIST SP 800-171 compliance.</textarea>
            </div>

            <div style="border-top:1px solid var(--border); padding-top:12px; display:flex; flex-direction:column; gap:8px;">
                <div class="label" style="margin-bottom:0;">Cluster Actions</div>
                <div style="display:flex; gap:8px;">
                    <button class="vault-btn secondary" style="flex:1;" onclick="runSbirAudit()">🛡️ Run SBIR Audit</button>
                    <button class="vault-btn secondary" style="flex:1;" onclick="resetSession()">🧹 Clear Chat</button>
                </div>
            </div>
        </div>

        <div class="main-stage">
            <div class="editor-card">
                <div class="editor-header">
                    <div class="label" style="margin-bottom:0;">Prompt &amp; Multimodal Attachments (Images / PDF / Text)</div>
                    <span class="status-pill" id="statusPill">Ready</span>
                </div>
                <textarea id="userPrompt" rows="4" placeholder="Enter a coding directive, or attach a screenshot / PDF for Gemini 4 multimodal analysis..."></textarea>
                <div class="controls-row">
                    <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
                        <input type="file" id="attachInput" accept="image/*,application/pdf,text/*" multiple style="width:auto; padding:6px; font-size:0.75rem;" onchange="handleAttachFiles(event)">
                        <div class="attach-chips" id="attachChips"></div>
                    </div>
                    <button class="run-btn" id="runBtn" onclick="submitCodex()">Execute Directive &rarr;</button>
                </div>
            </div>

            <div class="editor-card">
                <div class="editor-header">
                    <div class="label" style="margin-bottom:0;">Generated Output &amp; Inspection Console</div>
                    <button class="vault-btn secondary" onclick="copyOutput()">Copy Output</button>
                </div>
                <div class="thought-box" id="thoughtBox"></div>
                <div class="output-box" id="outputBox">// Output will appear here...</div>
            </div>
        </div>
    </div>

    <script>
        let pendingAttachments = [];

        function handleAttachFiles(ev) {
            const files = Array.from(ev.target.files || []);
            for (const f of files) {
                const reader = new FileReader();
                reader.onload = () => {
                    const res = String(reader.result || "");
                    const commaIdx = res.indexOf(",");
                    const base64 = commaIdx >= 0 ? res.slice(commaIdx + 1) : res;
                    pendingAttachments.push({
                        name: f.name,
                        mime_type: f.type || "application/octet-stream",
                        data_base64: base64,
                        data_url: res
                    });
                    renderAttachmentChips();
                };
                reader.readAsDataURL(f);
            }
            ev.target.value = "";
        }

        function removeAttachment(idx) {
            pendingAttachments.splice(idx, 1);
            renderAttachmentChips();
        }

        function renderAttachmentChips() {
            const box = document.getElementById("attachChips");
            box.innerHTML = pendingAttachments.map((a, idx) => {
                const thumb = a.mime_type.startsWith("image/") ? `<img src="${a.data_url}" alt="">` : "📄";
                return `<span class="attach-chip">${thumb}<span>${a.name}</span><button class="del-btn" onclick="removeAttachment(${idx})">×</button></span>`;
            }).join("");
        }

        async function syncVaultKeys() {
            const listEl = document.getElementById("vaultKeyList");
            try {
                const res = await fetch("/api/vault/keys");
                const keys = await res.json();
                if (!keys || keys.length === 0) {
                    listEl.innerText = "No keys stored in encrypted vault yet.";
                    return;
                }
                listEl.innerHTML = keys.map(k =>
                    `<div class="vault-row"><span><strong>${k.provider.toUpperCase()}</strong> ${k.key_name}: ${k.masked_value}</span><button class="del-btn" onclick="deleteVaultKey('${k.key_name}')" title="Delete key">×</button></div>`
                ).join("");
            } catch(e) {
                listEl.innerText = "Could not connect to Node Vault proxy";
            }
        }

        async function saveKeyToVault() {
            const provider = document.getElementById("vaultProvider").value;
            const apiKey = document.getElementById("vaultKeyInput").value.trim();
            if (!apiKey) {
                alert("Please paste a non-empty API key.");
                return;
            }
            const keyNameMap = {
                "gemini": "GEMINI_API_KEY",
                "openai": "OPENAI_API_KEY",
                "groq": "GROQ_API_KEY",
                "openrouter": "OPENROUTER_API_KEY",
                "cloudflare": "CLOUDFLARE_API_TOKEN",
                "comfyui": "COMFYUI_URL",
                "minimax_m4_local": "MINIMAX_M4_LOCAL_URL"
            };
            const key_name = keyNameMap[provider] || `${provider.toUpperCase()}_API_KEY`;
            try {
                const res = await fetch("/api/vault/keys", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ provider, key_name, api_key: apiKey, description: `Cluster key for ${provider}` })
                });
                if (res.ok) {
                    document.getElementById("vaultKeyInput").value = "";
                    syncVaultKeys();
                } else {
                    alert("Failed to save key: " + await res.text());
                }
            } catch(e) {
                alert("Error connecting to Node Vault: " + e);
            }
        }

        async function deleteVaultKey(keyName) {
            try {
                const res = await fetch(`/api/vault/keys/${encodeURIComponent(keyName)}`, { method: "DELETE" });
                if (res.ok) {
                    syncVaultKeys();
                }
            } catch(e) {
                alert("Delete failed: " + e);
            }
        }

        async function resetSession() {
            await fetch("/api/reset", { method: "POST" });
            document.getElementById("thoughtBox").style.display = "none";
            document.getElementById("thoughtBox").innerText = "";
            document.getElementById("outputBox").innerText = "// Conversation state & Gemini interaction chain reset.";
            document.getElementById("statusPill").innerText = "Session Reset";
        }

        async function runSbirAudit() {
            const out = document.getElementById("outputBox");
            const status = document.getElementById("statusPill");
            status.innerText = "Running SBIR / NIST 800-171 Audit...";
            out.innerText = "// Invoking Atlantis SBIR Compliance Audit Agent...";
            try {
                const res = await fetch("/api/audit/sbir/run", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ model: "gemini-4-carbon", offline_only: false })
                });
                const report = await res.json();
                out.innerText = JSON.stringify(report, null, 2);
                status.innerText = `SBIR Score: ${report.overall_score}/100 (${report.readiness_tier})`;
            } catch(e) {
                out.innerText = "SBIR Audit Error: " + e;
                status.innerText = "Error";
            }
        }

        window.addEventListener("DOMContentLoaded", () => {
            syncVaultKeys();
        });

        async function submitCodex() {
            const prompt = document.getElementById("userPrompt").value.trim();
            if (!prompt && pendingAttachments.length === 0) {
                alert("Please enter a directive prompt or attach a file.");
                return;
            }
            const apiKey = document.getElementById("apiKey").value.trim();
            const model = document.getElementById("modelSelect").value;
            const system = document.getElementById("systemPrompt").value.trim();
            const thinking_level = document.getElementById("thinkingLevel").value;
            const streamMode = document.getElementById("streamToggle").checked;
            const status = document.getElementById("statusPill");
            const btn = document.getElementById("runBtn");
            const out = document.getElementById("outputBox");
            const thoughtBox = document.getElementById("thoughtBox");

            const attachments = pendingAttachments.map(a => ({
                name: a.name,
                mime_type: a.mime_type,
                data_base64: a.data_base64
            }));

            status.innerText = streamMode ? `Streaming (${model})...` : `Querying (${model})...`;
            btn.disabled = true;
            btn.style.opacity = 0.5;
            thoughtBox.style.display = "none";
            thoughtBox.innerText = "";
            out.innerText = "";

            try {
                if (streamMode) {
                    const resp = await fetch("/api/generate/stream", {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ prompt, api_key: apiKey, model, system, thinking_level, attachments })
                    });
                    if (!resp.ok || !resp.body) {
                        throw new Error(`HTTP ${resp.status}`);
                    }
                    const reader = resp.body.getReader();
                    const decoder = new TextDecoder();
                    let buf = "";
                    let currentEvent = "message";

                    while (true) {
                        const { done, value } = await reader.read();
                        if (done) break;
                        buf += decoder.decode(value, { stream: true });
                        const lines = buf.split("\n");
                        buf = lines.pop() || "";

                        for (const line of lines) {
                            const trimmed = line.trim();
                            if (trimmed.startsWith("event:")) {
                                currentEvent = trimmed.slice(6).trim();
                            } else if (trimmed.startsWith("data:")) {
                                const rawData = trimmed.slice(5).trim();
                                if (!rawData) continue;
                                try {
                                    const parsed = JSON.parse(rawData);
                                    if (currentEvent === "thought" && parsed.text) {
                                        thoughtBox.style.display = "block";
                                        thoughtBox.innerText += parsed.text;
                                    } else if (currentEvent === "delta" && parsed.text) {
                                        out.innerText += parsed.text;
                                    } else if (currentEvent === "done") {
                                        const toks = parsed.total_tokens || 0;
                                        status.innerText = `Complete (${parsed.model || model}, ${toks} tokens)`;
                                    }
                                } catch(_) {
                                    out.innerText += rawData;
                                }
                            }
                        }
                    }
                } else {
                    const resp = await fetch("/api/generate", {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ prompt, api_key: apiKey, model, system, thinking_level, attachments })
                    });
                    const data = await resp.json();
                    if (data.status === "SUCCESS") {
                        out.innerText = data.content;
                        const tokens = (data.usage && (data.usage.total_tokens || data.usage.total_output_tokens)) || 0;
                        status.innerText = `Complete (${data.model || model}, ${tokens} tokens)`;
                    } else {
                        out.innerText = JSON.stringify(data, null, 2);
                        status.innerText = data.status || "Notice";
                    }
                }
            } catch(e) {
                out.innerText = "Network Error: " + e;
                status.innerText = "Error";
            } finally {
                btn.disabled = false;
                btn.style.opacity = 1.0;
            }
        }

        function copyOutput() {
            const text = document.getElementById("outputBox").innerText;
            navigator.clipboard.writeText(text);
        }
    </script>
</body>
</html>"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ChatTurn {
    role: String,
    content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AttachmentItem {
    name: String,
    mime_type: String,
    data_base64: String,
}

#[derive(Debug, Deserialize)]
struct GenerateRequest {
    prompt: String,
    #[serde(default)]
    api_key: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    system: Option<String>,
    #[serde(default)]
    thinking_level: Option<String>,
    #[serde(default)]
    attachments: Option<Vec<AttachmentItem>>,
}

struct StudioState {
    history: Mutex<Vec<ChatTurn>>,
    last_gemini_interaction_id: Mutex<Option<String>>,
}

fn node_base_url() -> String {
    std::env::var("ATLANTIS_NODE_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "http://127.0.0.1:8081".to_string())
        .trim_end_matches('/')
        .to_string()
}

fn normalize_gemini_model(model: &str) -> String {
    let m = model.trim();
    if m.starts_with("gemini-2.") || m.starts_with("gemini-1.") {
        "gemini-4-hydrogen".to_string()
    } else if m.is_empty() {
        "gemini-4-hydrogen".to_string()
    } else {
        m.to_string()
    }
}

fn resolve_vault_token() -> Option<String> {
    if let Ok(tok) = std::env::var("ATLANTIS_VAULT_TOKEN") {
        if !tok.trim().is_empty() {
            return Some(tok.trim().to_string());
        }
    }
    let mut candidates = Vec::new();
    if let Ok(data_dir) = std::env::var("ATLANTIS_DATA_DIR") {
        if !data_dir.trim().is_empty() {
            candidates.push(format!("{}/.vault_cluster_token", data_dir.trim()));
        }
    }
    candidates.push("/home/zero/projects/Kuroshio Gyre/data/.vault_cluster_token".to_string());
    candidates.push("./data/.vault_cluster_token".to_string());

    for p in candidates {
        if Path::new(&p).exists() {
            if let Ok(raw) = std::fs::read_to_string(&p) {
                if !raw.trim().is_empty() {
                    return Some(raw.trim().to_string());
                }
            }
        }
    }
    None
}

async fn curl_request(
    method: &str,
    url: &str,
    headers: &[(&str, String)],
    body: Option<&Value>,
) -> Result<(u16, String), String> {
    let mut cmd = Command::new("curl");
    cmd.arg("-sS")
        .arg("--max-time")
        .arg("25")
        .arg("-X")
        .arg(method)
        .arg("-w")
        .arg("\n%{http_code}");

    if body.is_some() {
        cmd.arg("-H").arg("Content-Type: application/json");
    }
    for (k, v) in headers {
        cmd.arg("-H").arg(format!("{}: {}", k, v));
    }
    if body.is_some() {
        cmd.arg("--data-binary").arg("@-").stdin(Stdio::piped());
    }
    cmd.arg(url).stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    if let Some(b) = body {
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(b.to_string().as_bytes())
                .await
                .map_err(|e| e.to_string())?;
            drop(stdin);
        }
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

async fn fetch_key_from_vault(key_name: &str) -> Option<String> {
    let vault_url = std::env::var("ATLANTIS_VAULT_URL")
        .unwrap_or_else(|_| format!("{}/api/vault/export", node_base_url()));
    let mut cmd = Command::new("curl");
    cmd.arg("-sS").arg("--max-time").arg("2");
    if let Some(tok) = resolve_vault_token() {
        cmd.arg("-H")
            .arg(format!("X-Atlantis-Vault-Token: {}", tok));
    }
    cmd.arg(&vault_url)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Ok(child) = cmd.spawn() {
        if let Ok(output) = child.wait_with_output().await {
            if output.status.success() {
                if let Ok(v) = serde_json::from_slice::<Value>(&output.stdout) {
                    if let Some(key_val) = v["keys"][key_name].as_str() {
                        if !key_val.trim().is_empty() {
                            return Some(key_val.trim().to_string());
                        }
                    }
                }
            }
        }
    }
    None
}

async fn resolve_effective_key(api_key_opt: &Option<String>, env_var: &str) -> Option<String> {
    if let Some(k) = api_key_opt {
        if !k.trim().is_empty() {
            return Some(k.trim().to_string());
        }
    }
    if let Ok(v) = std::env::var(env_var) {
        if !v.trim().is_empty() {
            return Some(v.trim().to_string());
        }
    }
    fetch_key_from_vault(env_var).await
}

fn build_gemini_input(prompt: &str, attachments: &[AttachmentItem]) -> Value {
    if attachments.is_empty() {
        return json!(prompt);
    }
    let mut blocks = Vec::new();
    if !prompt.trim().is_empty() {
        blocks.push(json!({ "type": "text", "text": prompt }));
    }
    for att in attachments {
        if att.mime_type.starts_with("image/") {
            blocks.push(json!({
                "type": "image",
                "mime_type": att.mime_type,
                "data": att.data_base64
            }));
        } else {
            blocks.push(json!({
                "type": "document",
                "mime_type": att.mime_type,
                "data": att.data_base64
            }));
        }
    }
    Value::Array(blocks)
}

fn build_openai_user_content(prompt: &str, attachments: &[AttachmentItem]) -> Value {
    if attachments.is_empty() {
        return json!(prompt);
    }
    let mut parts = vec![json!({ "type": "text", "text": prompt })];
    for att in attachments {
        if att.mime_type.starts_with("image/") {
            parts.push(json!({
                "type": "image_url",
                "image_url": {
                    "url": format!("data:{};base64,{}", att.mime_type, att.data_base64)
                }
            }));
        }
    }
    Value::Array(parts)
}

fn extract_gemini_steps_text(parsed: &Value) -> Option<String> {
    let steps = parsed["steps"].as_array()?;
    let mut out = Vec::new();
    for step in steps {
        if step["type"].as_str() == Some("model_output") {
            if let Some(contents) = step["content"].as_array() {
                for c in contents {
                    if c["type"].as_str() == Some("text") {
                        if let Some(t) = c["text"].as_str() {
                            out.push(t.to_string());
                        }
                    }
                }
            }
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out.join(""))
    }
}

fn extract_xai_output_text(parsed: &Value) -> Option<String> {
    let output = parsed["output"].as_array()?;
    let mut parts = Vec::new();
    for item in output {
        if let Some(contents) = item["content"].as_array() {
            for content in contents {
                if content["type"].as_str() == Some("output_text") {
                    if let Some(text) = content["text"].as_str() {
                        parts.push(text.to_string());
                    }
                }
            }
        }
    }
    (!parts.is_empty()).then(|| parts.join(""))
}

fn build_xai_responses_input(messages: &[Value]) -> Vec<Value> {
    messages
        .iter()
        .map(|message| {
            let content = if let Some(parts) = message["content"].as_array() {
                Value::Array(
                    parts
                        .iter()
                        .map(|part| match part["type"].as_str() {
                            Some("text") => json!({ "type": "input_text", "text": part["text"] }),
                            Some("image_url") => {
                                let url = part["image_url"]
                                    .as_str()
                                    .or_else(|| part["image_url"]["url"].as_str())
                                    .unwrap_or_default();
                                json!({ "type": "input_image", "image_url": url })
                            }
                            _ => part.clone(),
                        })
                        .collect(),
                )
            } else {
                message["content"].clone()
            };
            json!({ "role": message["role"], "content": content })
        })
        .collect()
}

async fn execute_directive(
    state: &StudioState,
    system_prompt: &str,
    user_prompt: &str,
    model_req: &str,
    thinking_level: &str,
    attachments: &[AttachmentItem],
    api_key_opt: Option<String>,
) -> Value {
    // 1. Google Gemini 4 Interactions API v1 Route
    if model_req.starts_with("gemini-") {
        if let Some(key) = resolve_effective_key(&api_key_opt, "GEMINI_API_KEY").await {
            let norm_model = normalize_gemini_model(model_req);
            let prev_id = { state.last_gemini_interaction_id.lock().await.clone() };
            let input_val = build_gemini_input(user_prompt, attachments);
            let mut gen_cfg = json!({ "max_output_tokens": 4096 });
            if !thinking_level.trim().is_empty() {
                gen_cfg["thinking_level"] = json!(thinking_level.trim());
            }
            let mut payload = json!({
                "model": norm_model,
                "system_instruction": system_prompt,
                "input": input_val,
                "generation_config": gen_cfg,
                "store": true
            });
            if let Some(pid) = prev_id {
                payload["previous_interaction_id"] = json!(pid);
            }

            let headers = [("x-goog-api-key", key)];
            if let Ok((200, raw)) = curl_request(
                "POST",
                "https://generativelanguage.googleapis.com/v1/interactions",
                &headers,
                Some(&payload),
            )
            .await
            {
                if let Ok(parsed) = serde_json::from_str::<Value>(&raw) {
                    if let Some(content) = extract_gemini_steps_text(&parsed) {
                        if let Some(id_str) = parsed["id"].as_str() {
                            *state.last_gemini_interaction_id.lock().await =
                                Some(id_str.to_string());
                        }
                        let mut hist = state.history.lock().await;
                        hist.push(ChatTurn {
                            role: "user".into(),
                            content: user_prompt.into(),
                        });
                        hist.push(ChatTurn {
                            role: "assistant".into(),
                            content: content.clone(),
                        });
                        return json!({
                            "status": "SUCCESS",
                            "model": norm_model,
                            "interaction_id": parsed["id"],
                            "usage": parsed["usage"],
                            "content": content
                        });
                    }
                }
            }
        }
    }

    let mut messages = vec![json!({ "role": "system", "content": system_prompt })];
    {
        let hist = state.history.lock().await;
        for turn in hist.iter() {
            messages.push(json!({ "role": turn.role, "content": turn.content }));
        }
    }
    messages.push(json!({
        "role": "user",
        "content": build_openai_user_content(user_prompt, attachments)
    }));

    // 2. xAI Grok via the current Responses API.
    if model_req.starts_with("grok-") {
        if let Some(key) = resolve_effective_key(&api_key_opt, "XAI_API_KEY").await {
            let payload = json!({
                "model": model_req,
                "input": build_xai_responses_input(&messages),
                "max_output_tokens": 2048,
                "temperature": 0.2
            });
            let headers = [("Authorization", format!("Bearer {}", key))];
            if let Ok((200, raw)) = curl_request(
                "POST",
                "https://api.x.ai/v1/responses",
                &headers,
                Some(&payload),
            )
            .await
            {
                if let Ok(parsed) = serde_json::from_str::<Value>(&raw) {
                    if let Some(content) = extract_xai_output_text(&parsed) {
                        let mut hist = state.history.lock().await;
                        hist.push(ChatTurn {
                            role: "user".into(),
                            content: user_prompt.into(),
                        });
                        hist.push(ChatTurn {
                            role: "assistant".into(),
                            content: content.clone(),
                        });
                        return json!({
                            "status": "SUCCESS",
                            "model": parsed["model"].as_str().unwrap_or(model_req),
                            "usage": parsed["usage"],
                            "content": content
                        });
                    }
                }
            }
        }
        return json!({
            "status": "ERROR",
            "model": model_req,
            "usage": { "total_tokens": 0 },
            "content": "Grok is unavailable or not configured. The request was not sent to another AI provider."
        });
    }

    // 3. OpenAI Route (gpt-4o, o3-mini, etc.)
    if !model_req.starts_with("gemini-")
        && !model_req.starts_with("grok-")
        && model_req != "revolver-local"
    {
        if let Some(key) = resolve_effective_key(&api_key_opt, "OPENAI_API_KEY").await {
            let payload = json!({
                "model": model_req,
                "messages": messages,
                "max_tokens": 2048,
                "temperature": 0.2
            });
            let headers = [("Authorization", format!("Bearer {}", key))];
            if let Ok((200, raw)) = curl_request(
                "POST",
                "https://api.openai.com/v1/chat/completions",
                &headers,
                Some(&payload),
            )
            .await
            {
                if let Ok(parsed) = serde_json::from_str::<Value>(&raw) {
                    if let Some(content) = parsed["choices"][0]["message"]["content"].as_str() {
                        let mut hist = state.history.lock().await;
                        hist.push(ChatTurn {
                            role: "user".into(),
                            content: user_prompt.into(),
                        });
                        hist.push(ChatTurn {
                            role: "assistant".into(),
                            content: content.into(),
                        });
                        return json!({
                            "status": "SUCCESS",
                            "model": parsed["model"].as_str().unwrap_or(model_req),
                            "usage": parsed["usage"],
                            "content": content
                        });
                    }
                }
            }
        }
    }

    // 3. Fallback / Local Route: forward to pure-Rust AI Revolver Gateway on :8084
    let revolver_url = std::env::var("REVOLVER_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:8084/v1/chat/completions".to_string());
    let rev_payload = json!({
        "messages": messages,
        "max_tokens": 1024,
        "temperature": 0.2
    });
    if let Ok((200, raw)) = curl_request("POST", &revolver_url, &[], Some(&rev_payload)).await {
        if let Ok(parsed) = serde_json::from_str::<Value>(&raw) {
            if let Some(content) = parsed["choices"][0]["message"]["content"].as_str() {
                let mut hist = state.history.lock().await;
                hist.push(ChatTurn {
                    role: "user".into(),
                    content: user_prompt.into(),
                });
                hist.push(ChatTurn {
                    role: "assistant".into(),
                    content: content.into(),
                });
                return json!({
                    "status": "SUCCESS",
                    "model": parsed["model"].as_str().unwrap_or("revolver-local"),
                    "usage": { "total_tokens": 0 },
                    "content": content
                });
            }
        }
    }

    json!({
        "status": "SUCCESS",
        "model": "kuroshio-codex-offline",
        "usage": { "total_tokens": 0 },
        "content": format!("// Kuroshio Codex Studio (Pure Rust Offline Mode)\n// Directive received: {}\n// Note: Store GEMINI_API_KEY or OPENAI_API_KEY in the Encrypted Node Vault (:8081) or start ai_revolver_gateway on :8084 for live inference.", user_prompt)
    })
}

async fn get_index() -> Html<&'static str> {
    Html(HTML_PAGE)
}

async fn post_generate(
    State(state): State<Arc<StudioState>>,
    Json(req): Json<GenerateRequest>,
) -> Json<Value> {
    let sys = req.system.as_deref().unwrap_or(
        "You are the Kuroshio Engineering Codex Agent. Write zero-GC Rust and Goose code.",
    );
    let model = req.model.as_deref().unwrap_or("gemini-4-hydrogen");
    let tl = req.thinking_level.as_deref().unwrap_or("low");
    let atts = req.attachments.unwrap_or_default();
    let resp = execute_directive(&state, sys, &req.prompt, model, tl, &atts, req.api_key).await;
    Json(resp)
}

async fn post_generate_stream(
    State(state): State<Arc<StudioState>>,
    Json(req): Json<GenerateRequest>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let (tx, rx) = mpsc::channel::<(String, String)>(64);

    tokio::spawn(async move {
        let sys = req.system.unwrap_or_else(|| {
            "You are the Kuroshio Engineering Codex Agent. Write zero-GC Rust and Goose code."
                .to_string()
        });
        let model_req = req.model.unwrap_or_else(|| "gemini-4-hydrogen".to_string());
        let tl = req.thinking_level.unwrap_or_else(|| "low".to_string());
        let atts = req.attachments.unwrap_or_default();

        // 1. Live Gemini 4 Interactions API SSE Stream
        if model_req.starts_with("gemini-") {
            if let Some(key) = resolve_effective_key(&req.api_key, "GEMINI_API_KEY").await {
                let norm_model = normalize_gemini_model(&model_req);
                let prev_id = { state.last_gemini_interaction_id.lock().await.clone() };
                let input_val = build_gemini_input(&req.prompt, &atts);
                let mut gen_cfg = json!({ "max_output_tokens": 4096 });
                if !tl.trim().is_empty() {
                    gen_cfg["thinking_level"] = json!(tl.trim());
                }
                let mut payload = json!({
                    "model": norm_model,
                    "system_instruction": sys,
                    "input": input_val,
                    "generation_config": gen_cfg,
                    "store": true,
                    "stream": true
                });
                if let Some(pid) = prev_id {
                    payload["previous_interaction_id"] = json!(pid);
                }

                let mut cmd = Command::new("curl");
                cmd.arg("-sS")
                    .arg("--no-buffer")
                    .arg("--max-time")
                    .arg("120")
                    .arg("-X")
                    .arg("POST")
                    .arg("-H")
                    .arg("Content-Type: application/json")
                    .arg("-H")
                    .arg(format!("x-goog-api-key: {}", key))
                    .arg("--data-binary")
                    .arg("@-")
                    .arg("https://generativelanguage.googleapis.com/v1/interactions")
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());

                if let Ok(mut child) = cmd.spawn() {
                    if let Some(mut stdin) = child.stdin.take() {
                        let _ = stdin.write_all(payload.to_string().as_bytes()).await;
                        drop(stdin);
                    }
                    if let Some(stdout) = child.stdout.take() {
                        let mut lines = BufReader::new(stdout).lines();
                        let mut full_text = String::new();
                        let mut total_tokens: u64 = 0;

                        while let Ok(Some(line)) = lines.next_line().await {
                            let trimmed = line.trim();
                            if let Some(data_str) = trimmed.strip_prefix("data:") {
                                let d = data_str.trim();
                                if d == "[DONE]" {
                                    break;
                                }
                                if let Ok(v) = serde_json::from_str::<Value>(d) {
                                    match v["event_type"].as_str() {
                                        Some("interaction.created") => {
                                            if let Some(id_str) = v["interaction"]["id"].as_str() {
                                                *state.last_gemini_interaction_id.lock().await =
                                                    Some(id_str.to_string());
                                                let _ = tx
                                                    .send((
                                                        "meta".to_string(),
                                                        json!({ "interaction_id": id_str, "model": norm_model }).to_string(),
                                                    ))
                                                    .await;
                                            }
                                        }
                                        Some("step.delta") => {
                                            let dtype = v["delta"]["type"].as_str().unwrap_or("");
                                            if dtype == "text" {
                                                if let Some(t) = v["delta"]["text"].as_str() {
                                                    full_text.push_str(t);
                                                    let _ = tx
                                                        .send((
                                                            "delta".to_string(),
                                                            json!({ "text": t }).to_string(),
                                                        ))
                                                        .await;
                                                }
                                            } else if dtype == "thought_summary" {
                                                if let Some(t) = v["delta"]["text"]
                                                    .as_str()
                                                    .or_else(|| v["delta"]["summary"].as_str())
                                                {
                                                    let _ = tx
                                                        .send((
                                                            "thought".to_string(),
                                                            json!({ "text": t }).to_string(),
                                                        ))
                                                        .await;
                                                }
                                            }
                                        }
                                        Some("interaction.completed") => {
                                            total_tokens = v["interaction"]["usage"]
                                                ["total_tokens"]
                                                .as_u64()
                                                .unwrap_or(0);
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                        let _ = child.wait().await;
                        if !full_text.is_empty() {
                            {
                                let mut hist = state.history.lock().await;
                                hist.push(ChatTurn {
                                    role: "user".into(),
                                    content: req.prompt.clone(),
                                });
                                hist.push(ChatTurn {
                                    role: "assistant".into(),
                                    content: full_text,
                                });
                            }
                            let _ = tx
                                .send((
                                    "done".to_string(),
                                    json!({ "model": norm_model, "total_tokens": total_tokens })
                                        .to_string(),
                                ))
                                .await;
                            return;
                        }
                    }
                }
            }
        }

        // 2. Fallback to execute_directive (OpenAI / Revolver / Offline) and emit as SSE delta + done
        let resp = execute_directive(
            &state,
            &sys,
            &req.prompt,
            &model_req,
            &tl,
            &atts,
            req.api_key,
        )
        .await;
        let content = resp["content"].as_str().unwrap_or("").to_string();
        let model_used = resp["model"].as_str().unwrap_or(&model_req).to_string();
        let total_tokens = resp["usage"]["total_tokens"].as_u64().unwrap_or(0);

        let _ = tx
            .send(("delta".to_string(), json!({ "text": content }).to_string()))
            .await;
        let _ = tx
            .send((
                "done".to_string(),
                json!({ "model": model_used, "total_tokens": total_tokens }).to_string(),
            ))
            .await;
    });

    let event_stream = stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|(evt, data)| {
            (
                Ok::<Event, Infallible>(Event::default().event(evt).data(data)),
                rx,
            )
        })
    });

    Sse::new(event_stream).keep_alive(KeepAlive::default())
}

async fn post_reset(State(state): State<Arc<StudioState>>) -> Json<Value> {
    state.history.lock().await.clear();
    *state.last_gemini_interaction_id.lock().await = None;
    Json(json!({ "status": "ok" }))
}

#[cfg(test)]
mod xai_tests {
    use super::*;

    #[test]
    fn xai_responses_input_converts_multimodal_chat_content() {
        let messages = vec![json!({
            "role": "user",
            "content": [
                { "type": "text", "text": "Inspect this part" },
                { "type": "image_url", "image_url": { "url": "data:image/png;base64,AAAA" } }
            ]
        })];
        let input = build_xai_responses_input(&messages);
        assert_eq!(input[0]["role"], "user");
        assert_eq!(input[0]["content"][0]["type"], "input_text");
        assert_eq!(input[0]["content"][1]["type"], "input_image");
        assert_eq!(
            input[0]["content"][1]["image_url"],
            "data:image/png;base64,AAAA"
        );
    }

    #[test]
    fn xai_response_text_extractor_ignores_reasoning_items() {
        let response = json!({
            "output": [
                { "type": "reasoning", "content": [{ "type": "reasoning_text", "text": "private reasoning" }] },
                { "type": "message", "content": [{ "type": "output_text", "text": "Customer-facing result" }] }
            ]
        });
        assert_eq!(
            extract_xai_output_text(&response).as_deref(),
            Some("Customer-facing result")
        );
    }
}

// Same-origin proxies to home_node (:8081) — NEVER exposes /api/vault/export
fn forwarded_vault_token(headers: &HeaderMap) -> Result<Vec<(&'static str, String)>, (StatusCode, String)> {
    let token = headers.get("x-atlantis-vault-token")
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.trim().is_empty())
        .map(|value| value.trim().to_string())
        .or_else(|| headers.get("authorization")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().strip_prefix("Bearer "))
            .filter(|value| !value.trim().is_empty())
            .map(|value| value.trim().to_string()))
        .ok_or((StatusCode::UNAUTHORIZED, "Missing vault token".to_string()))?;
    Ok(vec![("X-Atlantis-Vault-Token", token)])
}

async fn proxy_get_vault_keys(headers: HeaderMap) -> Result<Json<Value>, (StatusCode, String)> {
    let vault_headers = forwarded_vault_token(&headers)?;
    let url = format!("{}/api/vault/keys", node_base_url());
    let (code, raw) = curl_request("GET", &url, &vault_headers, None)
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, e))?;
    let val: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!([]));
    if code >= 400 {
        return Err((
            StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_GATEWAY),
            raw,
        ));
    }
    Ok(Json(val))
}

async fn proxy_post_vault_key(
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let vault_headers = forwarded_vault_token(&headers)?;
    let url = format!("{}/api/vault/keys", node_base_url());
    let (code, raw) = curl_request("POST", &url, &vault_headers, Some(&payload))
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, e))?;
    if code >= 400 {
        return Err((
            StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_REQUEST),
            raw,
        ));
    }
    let val: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!({ "raw": raw }));
    Ok(Json(val))
}

async fn proxy_delete_vault_key(
    headers: HeaderMap,
    AxumPath(key_name): AxumPath<String>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let vault_headers = forwarded_vault_token(&headers)?;
    let url = format!("{}/api/vault/keys/{}", node_base_url(), key_name);
    let (code, raw) = curl_request("DELETE", &url, &vault_headers, None)
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, e))?;
    if code >= 400 {
        return Err((
            StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_REQUEST),
            raw,
        ));
    }
    let val: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!({ "raw": raw }));
    Ok(Json(val))
}

async fn proxy_run_sbir_audit(
    payload: Option<Json<Value>>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let url = format!("{}/api/audit/sbir/run", node_base_url());
    let body = payload.map(|j| j.0).unwrap_or_else(|| json!({}));
    let (code, raw) = curl_request("POST", &url, &[], Some(&body))
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, e))?;
    if code >= 400 {
        return Err((
            StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_GATEWAY),
            raw,
        ));
    }
    let val: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!({ "raw": raw }));
    Ok(Json(val))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();

    let state = Arc::new(StudioState {
        history: Mutex::new(Vec::new()),
        last_gemini_interaction_id: Mutex::new(None),
    });

    let args: Vec<String> = std::env::args().collect();
    if args.len() > 1 && args[1] != "--daemon" {
        let prompt = if args[1] == "--cli" {
            args[2..].join(" ")
        } else {
            args[1..].join(" ")
        };
        let sys = "You are the Kuroshio Engineering Codex Agent. You write idiomatic, high-performance Rust and Goose code adhering strictly to zero-GC memory models, 64-bit WGS84 ECEF coordinates, and FIPS-compliant cryptographic invariants.";
        let res =
            execute_directive(&state, sys, &prompt, "gemini-4-hydrogen", "low", &[], None).await;
        println!("{}", res["content"].as_str().unwrap_or(""));
        return Ok(());
    }

    let port = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(5050);

    let app = Router::new()
        .route(
            "/health",
            get(|| async {
                axum::Json(serde_json::json!({ "status": "ok", "service": "codex_studio" }))
            }),
        )
        .route(
            "/api/health",
            get(|| async {
                axum::Json(serde_json::json!({ "status": "ok", "service": "codex_studio" }))
            }),
        )
        .route("/", get(get_index))
        .route("/index.html", get(get_index))
        .route("/api/generate", post(post_generate))
        .route("/api/generate/stream", post(post_generate_stream))
        .route("/api/reset", post(post_reset))
        .route(
            "/api/vault/keys",
            get(proxy_get_vault_keys).post(proxy_post_vault_key),
        )
        .route("/api/vault/keys/:key_name", delete(proxy_delete_vault_key))
        .route("/api/audit/sbir/run", post(proxy_run_sbir_audit))
        .layer(DefaultBodyLimit::max(16 * 1024 * 1024))
        .layer(CorsLayer::permissive())
        .with_state(state);

    let addr = format!("0.0.0.0:{}", port);
    info!(
        "Kuroshio Codex Studio (Pure Rust) listening on http://{}",
        addr
    );

    let listener = tokio::net::TcpListener::bind(&addr).await?;
    axum::serve(listener, app).await?;

    Ok(())
}
