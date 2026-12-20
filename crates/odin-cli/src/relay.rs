use crate::daemon::DaemonEngine;
use anyhow::{Context, Result};
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use odin_core::policy::{LinkedDevice, RelayConfig};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::Message;
use tracing::{info, warn};

const PROTOCOL_VERSION: &str = "2024-11-05";

#[derive(Debug, Deserialize)]
pub struct PairInitResponse {
    pub device_id: String,
    pub pairing_code: String,
    pub expires_in: u64,
    pub pair_url: String,
    pub mcp_url: String,
}

/// Calls `POST <relay_url>/api/pair/init` to mint a 2-minute single-use pairing code.
pub async fn init_pairing(relay_url: &str, device_id: &str, device_token: &str) -> Result<PairInitResponse> {
    let base = relay_url.trim_end_matches('/');
    let endpoint = format!("{base}/api/pair/init");
    let token_hash = odin_core::sha256_hex(device_token);

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()?;

    let resp = client
        .post(&endpoint)
        .json(&json!({
            "device_id": device_id,
            "device_token_hash": token_hash
        }))
        .send()
        .await
        .with_context(|| format!("failed contacting Odin relay at {endpoint}"))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        anyhow::bail!("relay returned {status}: {body}");
    }

    resp.json::<PairInitResponse>()
        .await
        .context("invalid JSON response from Odin relay")
}

#[derive(Debug, Deserialize)]
struct PairClaimResponse {
    approved: Option<bool>,
    client_id: Option<String>,
    client_token: Option<String>,
    mcp_url: Option<String>,
    error: Option<String>,
}

/// Claims a 2-minute pairing code generated on another Odin machine (`odin pair`),
/// waiting up to 95s while the remote user clicks "Approve Pairing" on that machine.
pub async fn claim_pairing(
    relay_url: &str,
    pairing_code: &str,
    local_client_name: &str,
    alias: &str,
) -> Result<LinkedDevice> {
    let base = relay_url.trim_end_matches('/');
    let endpoint = format!("{base}/api/pair/claim");

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(95))
        .build()?;

    let resp = client
        .post(&endpoint)
        .json(&json!({
            "pairing_code": pairing_code.trim().to_uppercase(),
            "client_name": local_client_name,
        }))
        .send()
        .await
        .with_context(|| format!("failed contacting Odin relay at {endpoint}"))?;

    let status = resp.status();
    let parsed: PairClaimResponse = resp
        .json()
        .await
        .context("invalid JSON response from Odin relay during pairing claim")?;

    if !status.is_success() || parsed.approved != Some(true) {
        anyhow::bail!(
            "{}",
            parsed
                .error
                .unwrap_or_else(|| format!("Pairing rejected (HTTP {status})"))
        );
    }

    Ok(LinkedDevice {
        name: alias.to_string(),
        mcp_url: parsed.mcp_url.context("relay omitted mcp_url")?,
        client_id: parsed.client_id.context("relay omitted client_id")?,
        client_token: parsed.client_token.context("relay omitted client_token")?,
        linked_at: Utc::now(),
    })
}

/// Forwards an MCP `tools/call` securely over HTTPS to a linked remote Odin machine.
/// The remote machine enforces its own Focused Folder, Leases, Vault, Auto-Undo & Ask-First cards.
pub async fn forward_tool_to_linked_device(
    device: &LinkedDevice,
    tool: &str,
    mut arguments: Value,
) -> Result<(String, bool)> {
    // Strip `device` before forwarding to prevent routing loops
    if let Some(map) = arguments.as_object_mut() {
        map.remove("device");
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(125))
        .build()?;

    let rpc_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": tool,
            "arguments": arguments
        }
    });

    let resp = client
        .post(&device.mcp_url)
        .bearer_auth(&device.client_token)
        .json(&rpc_body)
        .send()
        .await
        .with_context(|| format!("failed reaching linked device '{}' at {}", device.name, device.mcp_url))?;

    let status = resp.status();
    let body: Value = resp
        .json()
        .await
        .with_context(|| format!("invalid JSON response from linked device '{}'", device.name))?;

    if !status.is_success() {
        let msg = body
            .get("error")
            .and_then(|e| e.get("message").or(Some(e)))
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| format!("linked device '{}' returned HTTP {status}", device.name));
        return Ok((format!("[device: {}] {msg}", device.name), true));
    }

    if let Some(err) = body.get("error") {
        let msg = err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("remote MCP error");
        return Ok((format!("[device: {}] {msg}", device.name), true));
    }

    let is_error = body
        .get("result")
        .and_then(|r| r.get("isError"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let text = body
        .get("result")
        .and_then(|r| r.get("content"))
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|item| item.get("text"))
        .and_then(Value::as_str)
        .unwrap_or("(empty response)")
        .to_string();

    Ok((format!("[device: {}]\n{text}", device.name), is_error))
}

/// Notifies the Cloudflare relay to immediately delete a revoked paired client (or all clients).
pub async fn notify_relay_revoke(config: &RelayConfig, client_id: Option<&str>) {
    let base = config.relay_url.trim_end_matches('/');
    let endpoint = format!("{base}/api/client/revoke");
    let Ok(client) = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
    else {
        return;
    };

    let _ = client
        .post(&endpoint)
        .bearer_auth(&config.device_token)
        .json(&json!({
            "device_id": config.device_id,
            "client_id": client_id
        }))
        .send()
        .await;
}

/// Background outbound-only TLS WebSocket loop running inside `odin daemon`.
/// Automatically connects whenever `state.relay` is configured and reconnects cleanly
/// after sleep/wake or network drops.
pub async fn run_relay_loop(
    engine: Arc<DaemonEngine>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) {
    let mut backoff_secs = 2u64;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        let Some(cfg) = engine.relay_config().await else {
            engine.set_relay_connected(false);
            tokio::select! {
                _ = engine.relay_notify.notified() => {
                    backoff_secs = 2;
                    continue;
                }
                _ = shutdown_rx.changed() => break,
            }
        };

        match connect_and_pump(engine.clone(), &cfg, &mut shutdown_rx).await {
            Ok(()) => {
                backoff_secs = 2;
            }
            Err(e) => {
                warn!("Odin relay connection dropped: {e}; retrying in {backoff_secs}s");
                engine.set_relay_connected(false);
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
                    _ = engine.relay_notify.notified() => {
                        backoff_secs = 2;
                        continue;
                    }
                    _ = shutdown_rx.changed() => break,
                }
                backoff_secs = (backoff_secs * 2).min(30);
            }
        }
    }

    engine.set_relay_connected(false);
}

fn to_ws_url(relay_url: &str, device_id: &str) -> Result<String> {
    let trimmed = relay_url.trim_end_matches('/');
    let ws_base = if let Some(rest) = trimmed.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        format!("ws://{rest}")
    } else if trimmed.starts_with("wss://") || trimmed.starts_with("ws://") {
        trimmed.to_string()
    } else {
        format!("wss://{trimmed}")
    };
    Ok(format!("{ws_base}/ws/device?device_id={device_id}"))
}

async fn connect_and_pump(
    engine: Arc<DaemonEngine>,
    cfg: &RelayConfig,
    shutdown_rx: &mut tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let ws_url = to_ws_url(&cfg.relay_url, &cfg.device_id)?;
    let mut request = ws_url.into_client_request()?;
    let auth_val = HeaderValue::from_str(&format!("Bearer {}", cfg.device_token))?;
    request.headers_mut().insert("Authorization", auth_val);

    let (ws_stream, _) = tokio_tungstenite::connect_async(request)
        .await
        .with_context(|| format!("WebSocket connect failed to {}", cfg.relay_url))?;

    info!("Connected outbound to Odin relay {}", cfg.relay_url);
    engine.set_relay_connected(true);

    let (mut ws_write, mut ws_read) = ws_stream.split();
    let (out_tx, mut out_rx) = mpsc::channel::<String>(64);

    // Outbound writer + keepalive ping task
    let writer_task = tokio::spawn(async move {
        let mut ping_interval = tokio::time::interval(Duration::from_secs(25));
        loop {
            tokio::select! {
                Some(msg) = out_rx.recv() => {
                    if ws_write.send(Message::Text(msg.into())).await.is_err() {
                        break;
                    }
                }
                _ = ping_interval.tick() => {
                    if ws_write.send(Message::Text(r#"{"type":"ping"}"#.into())).await.is_err() {
                        break;
                    }
                }
                else => break,
            }
        }
    });

    loop {
        tokio::select! {
            frame = ws_read.next() => {
                match frame {
                    Some(Ok(Message::Text(text))) => {
                        let eng = engine.clone();
                        let tx = out_tx.clone();
                        tokio::spawn(async move {
                            handle_relay_frame(eng, text.to_string(), tx).await;
                        });
                    }
                    Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Close(_))) | None => {
                        break;
                    }
                    Some(Err(e)) => {
                        writer_task.abort();
                        return Err(e.into());
                    }
                    _ => {}
                }
            }
            _ = engine.relay_notify.notified() => {
                // Relay configuration changed; reconnect cleanly
                break;
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
        }
    }

    writer_task.abort();
    engine.set_relay_connected(false);
    Ok(())
}

async fn handle_relay_frame(engine: Arc<DaemonEngine>, text: String, out_tx: mpsc::Sender<String>) {
    let Ok(msg) = serde_json::from_str::<Value>(&text) else {
        return;
    };
    let msg_type = msg.get("type").and_then(Value::as_str).unwrap_or("");
    let req_id = msg.get("req_id").and_then(Value::as_str).unwrap_or("").to_string();

    match msg_type {
        "pong" => {}

        "pair_request" => {
            let pairing_code = msg
                .get("pairing_code")
                .and_then(Value::as_str)
                .unwrap_or("UNKNOWN");
            let client_name = msg
                .get("client_name")
                .and_then(Value::as_str)
                .unwrap_or("Remote AI Client");

            let reply = match engine.approve_remote_pairing(client_name, pairing_code).await {
                Ok((client_id, client_token, token_hash)) => json!({
                    "type": "pair_response",
                    "req_id": req_id,
                    "approved": true,
                    "client_id": client_id,
                    "client_token": client_token,
                    "token_hash": token_hash,
                }),
                Err(reason) => json!({
                    "type": "pair_response",
                    "req_id": req_id,
                    "approved": false,
                    "reason": reason,
                }),
            };
            let _ = out_tx.send(reply.to_string()).await;
        }

        "mcp_request" => {
            let client_id = msg.get("client_id").and_then(Value::as_str).unwrap_or("");
            let token_hash = msg.get("token_hash").and_then(Value::as_str).unwrap_or("");
            let rpc = msg.get("rpc").cloned().unwrap_or(Value::Null);
            let rpc_id = rpc.get("id").cloned().unwrap_or(Value::Null);

            // Local zero-trust verification: even if relay forwarded a call, revoked devices are blocked immediately
            if !engine.verify_paired_client(client_id, token_hash).await {
                let err_resp = json!({
                    "type": "mcp_response",
                    "req_id": req_id,
                    "rpc_response": {
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "error": {
                            "code": -32001,
                            "message": "Client pairing was revoked on Odin desktop"
                        }
                    }
                });
                let _ = out_tx.send(err_resp.to_string()).await;
                return;
            }

            let rpc_response = dispatch_remote_mcp(&engine, rpc).await;
            let reply = json!({
                "type": "mcp_response",
                "req_id": req_id,
                "rpc_response": rpc_response,
            });
            let _ = out_tx.send(reply.to_string()).await;
        }

        "remote_command" => {
            let client_id = msg.get("client_id").and_then(Value::as_str).unwrap_or("");
            let token_hash = msg.get("token_hash").and_then(Value::as_str).unwrap_or("");

            if !engine.verify_paired_client(client_id, token_hash).await {
                let reply = json!({
                    "type": "remote_response",
                    "req_id": req_id,
                    "payload": {
                        "ok": false,
                        "revoked": true,
                        "error": "This phone remote was unpaired on your computer."
                    }
                });
                let _ = out_tx.send(reply.to_string()).await;
                return;
            }

            let command = msg.get("command").cloned().unwrap_or_else(|| json!({}));
            let payload = dispatch_remote_control(&engine, command).await;
            let reply = json!({
                "type": "remote_response",
                "req_id": req_id,
                "payload": payload,
            });
            let _ = out_tx.send(reply.to_string()).await;
        }

        _ => {}
    }
}

async fn dispatch_remote_control(engine: &DaemonEngine, command: Value) -> Value {
    let action = command.get("action").and_then(Value::as_str).unwrap_or("state");
    match action {
        "state" => match engine.status().await {
            Ok(status) => {
                let now = Utc::now();
                let pending = engine.pending_approvals().await;
                let leases: Vec<Value> = status
                    .state
                    .leases
                    .iter()
                    .map(|l| {
                        json!({
                            "id": l.id,
                            "path": l.path_scope.display().to_string(),
                            "scope": l.scope.label(),
                            "remaining": l.remaining_label(now),
                        })
                    })
                    .collect();
                let activity: Vec<Value> = status
                    .recent_activity
                    .iter()
                    .take(15)
                    .map(|a| {
                        json!({
                            "timestamp": a.timestamp.to_rfc3339(),
                            "tool": a.tool,
                            "outcome": a.outcome,
                            "target": a.target,
                            "detail": a.detail,
                        })
                    })
                    .collect();
                let snapshots: Vec<Value> = status
                    .recent_snapshots
                    .iter()
                    .take(8)
                    .map(|s| {
                        json!({
                            "id": s.id,
                            "action": s.action,
                            "path": s.path.display().to_string(),
                            "created_at": s.timestamp.to_rfc3339(),
                        })
                    })
                    .collect();
                json!({
                    "ok": true,
                    "version": status.version,
                    "paused": status.state.paused,
                    "focused_folder": status.state.focused_folder.map(|p| p.display().to_string()),
                    "leases": leases,
                    "pending_approvals": pending,
                    "recent_activity": activity,
                    "recent_snapshots": snapshots,
                    "linked_devices": status.state.linked_devices.iter().map(|d| d.name.clone()).collect::<Vec<_>>(),
                })
            }
            Err(e) => json!({ "ok": false, "error": e.to_string() }),
        },

        "decide" => {
            let request_id = command
                .get("request_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            let kind = command
                .get("decision")
                .and_then(Value::as_str)
                .unwrap_or("deny");
            let reason = command
                .get("reason")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());

            let pending_req = engine
                .pending_approvals()
                .await
                .into_iter()
                .find(|r| r.request_id == request_id);

            let Some(req) = pending_req else {
                return json!({
                    "ok": false,
                    "error": "Request already completed or expired."
                });
            };

            let suggested_scope = match req.action {
                odin_core::policy::ActionKind::Read
                | odin_core::policy::ActionKind::List
                | odin_core::policy::ActionKind::Search
                | odin_core::policy::ActionKind::Pair => odin_core::policy::LeaseScope::ReadOnly,
                odin_core::policy::ActionKind::Write | odin_core::policy::ActionKind::Edit => {
                    odin_core::policy::LeaseScope::ReadWrite
                }
                odin_core::policy::ActionKind::Delete => odin_core::policy::LeaseScope::FullNoShell,
                odin_core::policy::ActionKind::Shell => odin_core::policy::LeaseScope::ShellOnly,
            };

            let decision = match kind {
                "allow_once" => odin_core::ipc::ApprovalDecision::AllowOnce,
                "allow_redacted" => odin_core::ipc::ApprovalDecision::AllowRedactedOnce,
                "lease_15m" => odin_core::ipc::ApprovalDecision::AllowLease {
                    minutes: 15,
                    scope: suggested_scope,
                    folder: Some(req.suggested_folder.clone()),
                },
                "lease_60m" => odin_core::ipc::ApprovalDecision::AllowLease {
                    minutes: 60,
                    scope: suggested_scope,
                    folder: Some(req.suggested_folder.clone()),
                },
                "focus_folder" => odin_core::ipc::ApprovalDecision::FocusFolder {
                    path: req.suggested_folder.clone(),
                },
                _ => odin_core::ipc::ApprovalDecision::Deny {
                    reason: Some(reason.unwrap_or_else(|| "Denied from Phone Remote".to_string())),
                },
            };

            if engine.submit_approval_decision(request_id, decision).await {
                json!({ "ok": true, "message": "Decision sent" })
            } else {
                json!({ "ok": false, "error": "Request already completed or expired." })
            }
        }

        "pause" => match engine.set_paused(true).await {
            Ok(()) => json!({ "ok": true, "paused": true }),
            Err(e) => json!({ "ok": false, "error": e.to_string() }),
        },

        "resume" => match engine.set_paused(false).await {
            Ok(()) => json!({ "ok": true, "paused": false }),
            Err(e) => json!({ "ok": false, "error": e.to_string() }),
        },

        "revoke_all" => match engine.revoke_all().await {
            Ok(()) => json!({ "ok": true, "message": "All leases and focus cleared" }),
            Err(e) => json!({ "ok": false, "error": e.to_string() }),
        },

        "undo" => {
            let id = command.get("id").and_then(Value::as_str);
            match engine.undo_snapshot(id).await {
                Ok(rec) => json!({
                    "ok": true,
                    "message": format!("Restored {}", rec.path.display()),
                    "id": rec.id
                }),
                Err(e) => json!({ "ok": false, "error": e.to_string() }),
            }
        }

        other => json!({ "ok": false, "error": format!("Unknown remote action: {other}") }),
    }
}

async fn dispatch_remote_mcp(engine: &DaemonEngine, rpc: Value) -> Value {
    let id = rpc.get("id").cloned().unwrap_or(Value::Null);
    let method = rpc.get("method").and_then(Value::as_str).unwrap_or("");
    let params = rpc.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": { "tools": { "listChanged": false } },
                "serverInfo": {
                    "name": "odin",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "instructions": "Odin protects the user's device with a Focused Folder, Time-Based Leases, Vault protection, Secret Leak Shield, Auto-Undo Snapshots, and Ask-First floating cards. Call `odin_status` first."
            }
        }),
        "ping" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {}
        }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "tools": odin_mcp::tool_definitions() }
        }),
        "tools/call" => {
            let tool = params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let arguments = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            let (content, is_error) = engine.execute_tool_remote(&tool, arguments).await;
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [{ "type": "text", "text": content }],
                    "isError": is_error
                }
            })
        }
        other => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32601,
                "message": format!("Method not found: {other}")
            }
        }),
    }
}
