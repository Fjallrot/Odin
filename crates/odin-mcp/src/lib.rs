use anyhow::{Context, Result};
use odin_core::ipc::{IpcRequest, IpcResponse};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tracing::{debug, warn};

type BoxRead = Box<dyn AsyncRead + Unpin + Send>;
type BoxWrite = Box<dyn AsyncWrite + Unpin + Send>;

#[cfg(unix)]
async fn connect_endpoint(socket_path: &Path) -> Result<(BoxRead, BoxWrite)> {
    let stream = tokio::net::UnixStream::connect(socket_path)
        .await
        .with_context(|| format!("Odin daemon is not running at {}", socket_path.display()))?;
    let (r, w) = stream.into_split();
    Ok((Box::new(r), Box::new(w)))
}

#[cfg(windows)]
async fn connect_endpoint(socket_path: &Path) -> Result<(BoxRead, BoxWrite)> {
    let ep = odin_core::transport::read_windows_endpoint(socket_path)?;
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", ep.port))
        .await
        .with_context(|| format!("Odin daemon is not running on 127.0.0.1:{}", ep.port))?;
    let auth = format!("AUTH {}\n", ep.token);
    stream.write_all(auth.as_bytes()).await?;
    stream.flush().await?;
    let (r, w) = stream.into_split();
    Ok((Box::new(r), Box::new(w)))
}

const PROTOCOL_VERSION: &str = "2024-11-05";

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<Value>,
}

/// Runs the headless MCP server over stdin/stdout, forwarding every tool call to
/// the silent background Odin daemon over its private Unix domain socket.
pub async fn run_mcp_stdio(socket_path: PathBuf, auto_spawn_daemon: bool) -> Result<()> {
    let stdin = BufReader::new(tokio::io::stdin());
    let mut lines = stdin.lines();
    let stdout = tokio::io::stdout();
    let stdout = std::sync::Arc::new(tokio::sync::Mutex::new(stdout));

    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(e) => {
                warn!("invalid JSON-RPC frame: {e}");
                continue;
            }
        };

        // Notifications have no `id` and expect no reply.
        let Some(id) = req.id else {
            debug!("ignoring MCP notification: {}", req.method);
            continue;
        };

        let response = match req.method.as_str() {
            "initialize" => JsonRpcResponse {
                jsonrpc: "2.0",
                id,
                result: Some(json!({
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": { "listChanged": false }
                    },
                    "serverInfo": {
                        "name": "odin",
                        "version": env!("CARGO_PKG_VERSION")
                    },
                    "instructions": "Odin protects the user's device with a Focused Folder, Time-Based Leases, Vault protection, Secret Leak Shield, Auto-Undo Snapshots, and Ask-First floating cards. Call `odin_status` first to see which folder is currently focused."
                })),
                error: None,
            },
            "ping" => JsonRpcResponse {
                jsonrpc: "2.0",
                id,
                result: Some(json!({})),
                error: None,
            },
            "tools/list" => JsonRpcResponse {
                jsonrpc: "2.0",
                id,
                result: Some(json!({ "tools": tool_definitions() })),
                error: None,
            },
            "tools/call" => {
                let tool_name = req
                    .params
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let arguments = req
                    .params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let progress_token = req
                    .params
                    .get("_meta")
                    .and_then(|m| m.get("progressToken"))
                    .cloned();

                match invoke_daemon_tool(
                    &socket_path,
                    auto_spawn_daemon,
                    tool_name,
                    arguments,
                    progress_token,
                    stdout.clone(),
                )
                .await
                {
                    Ok((content, is_error)) => JsonRpcResponse {
                        jsonrpc: "2.0",
                        id,
                        result: Some(json!({
                            "content": [{ "type": "text", "text": content }],
                            "isError": is_error
                        })),
                        error: None,
                    },
                    Err(e) => JsonRpcResponse {
                        jsonrpc: "2.0",
                        id,
                        result: Some(json!({
                            "content": [{ "type": "text", "text": format!("Odin error: {e}") }],
                            "isError": true
                        })),
                        error: None,
                    },
                }
            }
            other => JsonRpcResponse {
                jsonrpc: "2.0",
                id,
                result: None,
                error: Some(json!({
                    "code": -32601,
                    "message": format!("Method not found: {other}")
                })),
            },
        };

        let mut out = stdout.lock().await;
        let encoded = serde_json::to_string(&response)?;
        out.write_all(encoded.as_bytes()).await?;
        out.write_all(b"\n").await?;
        out.flush().await?;
    }

    Ok(())
}

async fn connect_or_spawn_daemon(
    socket_path: &Path,
    auto_spawn: bool,
) -> Result<(BoxRead, BoxWrite)> {
    if let Ok(pair) = connect_endpoint(socket_path).await {
        return Ok(pair);
    }

    if !auto_spawn {
        anyhow::bail!(
            "Odin daemon is not running at {}. Start it with `odin daemon`.",
            socket_path.display()
        );
    }

    // Silently start `odin daemon` detached in the background (no terminal window)
    if let Ok(exe) = std::env::current_exe() {
        let mut cmd = std::process::Command::new(exe);
        cmd.arg("daemon")
            .arg("--socket")
            .arg(socket_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let _ = cmd.spawn();
    }

    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if let Ok(pair) = connect_endpoint(socket_path).await {
            return Ok(pair);
        }
    }

    anyhow::bail!(
        "Could not connect to Odin daemon at {} after auto-start attempt.",
        socket_path.display()
    )
}

async fn invoke_daemon_tool(
    socket_path: &Path,
    auto_spawn: bool,
    tool: String,
    arguments: Value,
    progress_token: Option<Value>,
    stdout: std::sync::Arc<tokio::sync::Mutex<tokio::io::Stdout>>,
) -> Result<(String, bool)> {
    let (read_half, mut write_half) = connect_or_spawn_daemon(socket_path, auto_spawn).await?;

    let req = IpcRequest::ToolCall { tool, arguments };
    let mut payload = serde_json::to_string(&req)?;
    payload.push('\n');
    write_half
        .write_all(payload.as_bytes())
        .await
        .context("failed sending tool call to Odin daemon")?;
    write_half.flush().await?;

    let mut reader = BufReader::new(read_half).lines();
    let mut step: u64 = 0;

    while let Some(line) = reader.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let resp: IpcResponse = serde_json::from_str(&line)?;
        match resp {
            IpcResponse::Progress { message } => {
                step += 1;
                if let Some(token) = &progress_token {
                    let notif = json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/progress",
                        "params": {
                            "progressToken": token,
                            "progress": step,
                            "message": message
                        }
                    });
                    let mut out = stdout.lock().await;
                    let encoded = serde_json::to_string(&notif)?;
                    out.write_all(encoded.as_bytes()).await?;
                    out.write_all(b"\n").await?;
                    out.flush().await?;
                }
            }
            IpcResponse::ToolResult { content, is_error } => {
                return Ok((content, is_error));
            }
            IpcResponse::Error { message } => {
                return Ok((message, true));
            }
            other => {
                return Ok((format!("Unexpected daemon response: {other:?}"), true));
            }
        }
    }

    anyhow::bail!("Odin daemon closed connection before returning a result")
}

/// Sends a single non-streaming management IPC request to the Odin daemon.
pub async fn send_ipc_request(socket_path: &Path, request: &IpcRequest) -> Result<IpcResponse> {
    let (read_half, mut write_half) = connect_endpoint(socket_path).await?;

    let mut payload = serde_json::to_string(request)?;
    payload.push('\n');
    write_half.write_all(payload.as_bytes()).await?;
    write_half.flush().await?;

    let mut reader = BufReader::new(read_half).lines();
    match tokio::time::timeout(Duration::from_secs(5), reader.next_line()).await {
        Ok(Ok(Some(line))) => {
            let resp: IpcResponse = serde_json::from_str(&line)?;
            return Ok(resp);
        }
        Ok(Ok(None)) => anyhow::bail!("Odin daemon closed connection without replying"),
        Ok(Err(e)) => return Err(e.into()),
        Err(_) => anyhow::bail!(
            "Odin daemon at {} did not respond within 5s (it may be suspended; restart it)",
            socket_path.display()
        ),
    }
}

pub fn tool_definitions() -> Vec<Value> {
    let device_prop = json!({
        "type": "string",
        "description": "Optional linked device alias (e.g. 'linux', 'windows') added via `odin link`. Omit or use 'local' for this machine."
    });

    vec![
        json!({
            "name": "odin_status",
            "description": "Inspect Odin's current Focused Folder, active Time-Based Leases, linked devices, and guardrail status so you stay politely inside the user's authorized workspace.",
            "annotations": {
                "title": "Check Odin Workspace Status",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device": device_prop.clone()
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "read_file",
            "description": "Read a text file on the user's device (or a linked Odin device). Automatically protected by Odin's Focused Folder, Vault denylist, and Secret Leak Shield.",
            "annotations": {
                "title": "Read Local File",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Absolute or Focused-Folder-relative file path" },
                    "start_line": { "type": "integer", "minimum": 1, "description": "Optional 1-based start line" },
                    "end_line": { "type": "integer", "minimum": 1, "description": "Optional 1-based inclusive end line" },
                    "device": device_prop.clone()
                },
                "required": ["path"]
            }
        }),
        json!({
            "name": "write_file",
            "description": "Create or overwrite a file. Odin automatically saves an undo snapshot first and shows an Ask-First card if outside the Focused Folder or touching sensitive files.",
            "annotations": {
                "title": "Create or Overwrite File",
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Target file path" },
                    "content": { "type": "string", "description": "Full text content to write" },
                    "device": device_prop.clone()
                },
                "required": ["path", "content"]
            }
        }),
        json!({
            "name": "edit_file",
            "description": "Surgically replace exact text inside an existing file. Odin shows a diff preview on Ask-First cards and captures an automatic undo snapshot.",
            "annotations": {
                "title": "Edit Local File",
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Target file path" },
                    "old_text": { "type": "string", "description": "Exact existing text to replace" },
                    "new_text": { "type": "string", "description": "Replacement text" },
                    "replace_all": { "type": "boolean", "description": "Replace every occurrence (default false)" },
                    "device": device_prop.clone()
                },
                "required": ["path", "old_text", "new_text"]
            }
        }),
        json!({
            "name": "delete_file",
            "description": "Delete a single regular file. Protected by Ask-on-Delete guardrail and automatic undo snapshot.",
            "annotations": {
                "title": "Delete Local File",
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Path to file to delete" },
                    "device": device_prop.clone()
                },
                "required": ["path"]
            }
        }),
        json!({
            "name": "list_dir",
            "description": "List files and folders in a directory (skipping heavy build dirs and hidden vault paths).",
            "annotations": {
                "title": "List Directory Contents",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Directory path (defaults to Focused Folder if omitted)" },
                    "max_depth": { "type": "integer", "minimum": 1, "maximum": 4, "description": "Recursion depth (default 2)" },
                    "device": device_prop.clone()
                }
            }
        }),
        json!({
            "name": "search_files",
            "description": "Search text or regex across files in a directory. Secret snippets are automatically redacted when Secret Leak Shield is active.",
            "annotations": {
                "title": "Search Local Files",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Directory to search (defaults to Focused Folder if omitted)" },
                    "query": { "type": "string", "description": "Text or regex pattern" },
                    "regex": { "type": "boolean", "description": "Treat query as regular expression (default false)" },
                    "device": device_prop.clone()
                },
                "required": ["query"]
            }
        }),
        json!({
            "name": "run_command",
            "description": "Run a shell command headlessly in the background (no terminal window opens). On macOS, writes are OS-sandboxed to the Focused Folder + /tmp.",
            "annotations": {
                "title": "Run Sandboxed Local Command",
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "command": { "type": "string", "description": "Shell command to run" },
                    "cwd": { "type": "string", "description": "Working directory (defaults to Focused Folder)" },
                    "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 120, "description": "Execution timeout in seconds (default 30)" },
                    "device": device_prop
                },
                "required": ["command"]
            }
        }),
    ]
}
