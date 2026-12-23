mod daemon;
mod local_pair;
mod relay;
mod tray;

use anyhow::{Context, Result};
use chrono::Utc;
use clap::{Parser, Subcommand, ValueEnum};
use daemon::DaemonEngine;
use odin_core::ipc::{IpcRequest, IpcResponse};
use odin_core::policy::LeaseScope;
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "odin",
    version,
    about = "Odin — Silent AI desktop guardian with Focused Folders, Time-Based Leases, and Floating Ask-First Cards"
)]
struct Cli {
    /// Override the Unix domain socket path (or set ODIN_SOCKET)
    #[arg(long, global = true)]
    socket: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Copy, Clone, ValueEnum)]
enum CliScope {
    ReadOnly,
    ReadWrite,
    FullNoShell,
    ShellOnly,
    All,
}

impl From<CliScope> for LeaseScope {
    fn from(s: CliScope) -> Self {
        match s {
            CliScope::ReadOnly => LeaseScope::ReadOnly,
            CliScope::ReadWrite => LeaseScope::ReadWrite,
            CliScope::FullNoShell => LeaseScope::FullNoShell,
            CliScope::ShellOnly => LeaseScope::ShellOnly,
            CliScope::All => LeaseScope::All,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Run Odin silently in the background (with menu bar icon unless --headless)
    Daemon {
        /// Run without the menu bar tray icon (for servers or automated testing)
        #[arg(long)]
        headless: bool,
        /// Disable spawning floating card popups (useful for automated tests)
        #[arg(long)]
        no_cards: bool,
    },
    /// Run the headless MCP JSON-RPC stdio bridge (configure your AI client to run `odin mcp`)
    Mcp {
        /// Do not auto-start the background daemon if it isn't running
        #[arg(long)]
        no_auto_spawn: bool,
    },
    /// Launch a compact floating Odin card (Ask-First, Pairing QR, or Link Computer)
    Card {
        /// Pending approval request ID
        #[arg(long)]
        request_id: Option<String>,
        /// Show a live preview of the floating Ask-First card without connecting to a daemon
        #[arg(long)]
        demo: bool,
        /// Display a floating Pairing Key & QR card for this code
        #[arg(long)]
        pair_code: Option<String>,
        /// Pairing URL encoded into the QR code
        #[arg(long)]
        pair_url: Option<String>,
        /// Pairing key lifetime in seconds
        #[arg(long, default_value_t = 120)]
        expires_in: u64,
        /// Display the floating "Link Another Computer" card
        #[arg(long)]
        link: bool,
        /// Cloudflare Worker relay base URL (used with --link)
        #[arg(long, default_value = "https://odin-relay.fjallrot.com")]
        relay: String,
    },
    /// Focus Odin on a single folder (gives AI full access inside that folder only)
    Focus { path: PathBuf },
    /// Clear the current Focused Folder
    Unfocus,
    /// Grant a Time-Based Lease on a folder or file
    Lease {
        path: PathBuf,
        #[arg(short, long, default_value_t = 15)]
        minutes: i64,
        #[arg(short, long, value_enum, default_value_t = CliScope::ReadWrite)]
        scope: CliScope,
        #[arg(long)]
        command_prefix: Option<String>,
        #[arg(long)]
        note: Option<String>,
    },
    /// Revoke a specific lease by ID, or all leases + focus with --all
    Revoke {
        id: Option<String>,
        #[arg(long)]
        all: bool,
    },
    /// Pause all AI tool calls immediately
    Pause,
    /// Resume AI tool calls
    Resume,
    /// Undo the most recent AI edit/delete (or a specific snapshot ID)
    Undo { id: Option<String> },
    /// Pair a phone, ChatGPT, or another computer safely via your Cloudflare Workers relay
    Pair {
        /// Cloudflare Worker relay base URL
        #[arg(long, default_value = "https://odin-relay.fjallrot.com")]
        relay: String,
        /// Print code & QR and exit immediately instead of waiting to approve in this terminal
        #[arg(long)]
        no_wait: bool,
    },
    /// Link another computer running Odin (Mac <-> Linux <-> Windows) using its pairing code
    Link {
        /// 2-minute ODIN-XXX-YYY pairing code from `odin pair` on the remote computer
        code: String,
        /// Short alias for the remote computer (e.g. "linux", "windows", "office-mac")
        #[arg(short, long)]
        name: String,
        /// Cloudflare Worker relay base URL
        #[arg(long, default_value = "https://odin-relay.fjallrot.com")]
        relay: String,
    },
    /// Remove a linked remote Odin device by alias (or --all)
    Unlink {
        name: Option<String>,
        #[arg(long)]
        all: bool,
    },
    /// List pending Ask-First / Pairing requests (handy on headless Linux servers)
    Pending,
    /// Approve a pending Ask-First or Pairing request from the terminal (omits ID = latest)
    Approve {
        request_id: Option<String>,
    },
    /// Deny a pending Ask-First or Pairing request from the terminal (omits ID = latest)
    Deny {
        request_id: Option<String>,
        #[arg(short, long)]
        reason: Option<String>,
    },
    /// Show paired remote clients, linked devices, and relay connection status
    Devices,
    /// Revoke a paired remote client by ID, or all paired clients with --all
    Unpair {
        id: Option<String>,
        #[arg(long)]
        all: bool,
        /// Also disconnect and forget the configured relay URL
        #[arg(long)]
        disconnect_relay: bool,
    },
    /// Manage custom hard-locked Vault folders (AI can never read or edit these)
    Vault {
        #[command(subcommand)]
        action: VaultCommands,
    },
    /// Show Odin daemon status, Focused Folder, active leases, and recent activity
    Status,
    /// Stop the running background daemon
    Stop,
    /// Install silent login LaunchAgent & configure AI platforms (Antigravity, Claude Desktop, Cursor, Codex)
    Install {
        /// Install the Antigravity plugin bundle (~/.gemini/config/plugins/odin/)
        #[arg(long)]
        antigravity: bool,
        /// Register Odin in Claude Desktop (claude_desktop_config.json)
        #[arg(long)]
        claude: bool,
        /// Register Odin in Cursor (~/.cursor/mcp.json)
        #[arg(long)]
        cursor: bool,
        /// Register Odin in OpenAI Codex (~/.codex/config.toml)
        #[arg(long)]
        codex: bool,
        /// Configure all detected AI platforms automatically
        #[arg(long)]
        all: bool,
    },
}

#[derive(Subcommand)]
enum VaultCommands {
    /// Add a folder or file path to your hard-locked Odin Vault
    Add { path: PathBuf },
    /// Remove a custom folder from your Odin Vault
    Remove { path: PathBuf },
    /// List custom Odin Vault folders
    List,
}

fn main() -> Result<()> {
    // Log strictly to stderr so `odin mcp` stdout stays clean JSON-RPC
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .init();

    let cli = Cli::parse();
    let socket_path = match cli
        .socket
        .or_else(|| std::env::var_os("ODIN_SOCKET").map(PathBuf::from))
    {
        Some(p) => p,
        None => odin_core::default_socket_path()?,
    };

    match cli.command {
        Commands::Card {
            request_id,
            demo,
            pair_code,
            pair_url,
            expires_in,
            link,
            relay,
        } => {
            if demo {
                let decision = odin_card::run_demo_card()?;
                println!("Demo decision: {decision:?}");
                return Ok(());
            }
            if let Some(code) = pair_code {
                let url = pair_url.unwrap_or_else(|| {
                    format!(
                        "{}/pair?code={}",
                        relay.trim_end_matches('/'),
                        code.trim().to_uppercase()
                    )
                });
                odin_card::run_pair_qr_card(&code, &url, expires_in)?;
                return Ok(());
            }
            if link {
                let default_code = read_clipboard_pairing_code();
                let sock = socket_path.clone();
                let relay_base = relay.clone();
                odin_card::run_link_device_card(default_code, move |code, alias| {
                    let alias = alias.trim().to_string();
                    if alias.is_empty() || alias.eq_ignore_ascii_case("local") {
                        anyhow::bail!("Device name must not be empty or 'local'");
                    }
                    let host_label = std::env::var("USER")
                        .map(|u| format!("Odin on {u}'s machine"))
                        .unwrap_or_else(|_| "Odin Linked Device".to_string());
                    let rt = tokio::runtime::Runtime::new()?;
                    rt.block_on(async {
                        let linked =
                            relay::claim_pairing(&relay_base, &code, &host_label, &alias).await?;
                        let resp = odin_mcp::send_ipc_request(
                            &sock,
                            &IpcRequest::LinkDevice { device: linked },
                        )
                        .await?;
                        if let IpcResponse::Error { message } = resp {
                            anyhow::bail!(message);
                        }
                        Ok(format!(
                            "Linked '{alias}'! AI can now target device \"{alias}\"."
                        ))
                    })
                })?;
                return Ok(());
            }
            let req_id = request_id.context(
                "--request-id is required unless --demo, --pair-code, or --link is set",
            )?;
            odin_card::run_floating_card(&socket_path, &req_id)?;
            return Ok(());
        }

        Commands::Daemon { headless, no_cards } => {
            let spawn_cards = !no_cards && !headless;
            let engine = DaemonEngine::new(socket_path, spawn_cards)?;

            if headless {
                let rt = tokio::runtime::Runtime::new()?;
                rt.block_on(engine.serve())?;
            } else {
                let rt = tokio::runtime::Runtime::new()?;
                let handle = rt.handle().clone();
                let bg_engine = engine.clone();
                let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<Result<()>>();
                let server_task = rt.spawn(async move {
                    if let Err(e) = bg_engine.serve_with_ready(ready_tx).await {
                        tracing::error!("Odin daemon server exited: {e}");
                    }
                });

                // Wait until socket bind succeeds (or abort before showing a duplicate tray icon!)
                rt.block_on(ready_rx)
                    .context("daemon server task terminated before startup")??;

                // macOS AppKit / winit menu bar must run on the main thread
                let tray_res = tray::run_tray_loop(engine.clone(), handle);
                engine.request_shutdown();
                let _ = rt.block_on(server_task);
                tray_res?;
            }
            return Ok(());
        }

        _ => {}
    }

    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async move {
        match cli.command {
            Commands::Mcp { no_auto_spawn } => {
                odin_mcp::run_mcp_stdio(socket_path, !no_auto_spawn).await?;
            }
            Commands::Focus { path } => {
                let abs = if path.is_absolute() {
                    path
                } else {
                    std::env::current_dir()?.join(path)
                };
                print_response(
                    odin_mcp::send_ipc_request(&socket_path, &IpcRequest::SetFocus { path: abs })
                        .await?,
                );
            }
            Commands::Unfocus => {
                print_response(
                    odin_mcp::send_ipc_request(&socket_path, &IpcRequest::ClearFocus).await?,
                );
            }
            Commands::Lease {
                path,
                minutes,
                scope,
                command_prefix,
                note,
            } => {
                let abs = if path.is_absolute() {
                    path
                } else {
                    std::env::current_dir()?.join(path)
                };
                print_response(
                    odin_mcp::send_ipc_request(
                        &socket_path,
                        &IpcRequest::AddLease {
                            path: abs,
                            scope: scope.into(),
                            minutes,
                            command_prefix,
                            note,
                        },
                    )
                    .await?,
                );
            }
            Commands::Revoke { id, all } => {
                let req = if all {
                    IpcRequest::RevokeAll
                } else if let Some(id) = id {
                    IpcRequest::RevokeLease { id }
                } else {
                    anyhow::bail!("Provide a lease ID or --all");
                };
                print_response(odin_mcp::send_ipc_request(&socket_path, &req).await?);
            }
            Commands::Pause => {
                print_response(
                    odin_mcp::send_ipc_request(&socket_path, &IpcRequest::SetPaused { paused: true })
                        .await?,
                );
            }
            Commands::Resume => {
                print_response(
                    odin_mcp::send_ipc_request(
                        &socket_path,
                        &IpcRequest::SetPaused { paused: false },
                    )
                    .await?,
                );
            }
            Commands::Undo { id } => {
                print_response(
                    odin_mcp::send_ipc_request(&socket_path, &IpcRequest::UndoSnapshot { id })
                        .await?,
                );
            }
            Commands::Pair { relay, no_wait } => {
                run_pair_cli(&socket_path, &relay, !no_wait).await?;
            }
            Commands::Link { code, name, relay } => {
                let alias = name.trim().to_string();
                if alias.is_empty() || alias.eq_ignore_ascii_case("local") {
                    anyhow::bail!("Device alias must not be empty or 'local'");
                }
                let host_label = std::env::var("USER")
                    .map(|u| format!("Odin on {u}'s machine"))
                    .unwrap_or_else(|_| "Odin Linked Device".to_string());
                println!("Requesting link to remote device '{alias}' (approve on the remote machine)…");
                let linked = relay::claim_pairing(&relay, &code, &host_label, &alias).await?;
                print_response(
                    odin_mcp::send_ipc_request(&socket_path, &IpcRequest::LinkDevice { device: linked })
                        .await?,
                );
                println!(
                    "AI tools on this machine can now pass `device: \"{alias}\"` to access it safely."
                );
            }
            Commands::Unlink { name, all } => {
                let req = if all {
                    IpcRequest::UnlinkDevice { name: None }
                } else if let Some(n) = name {
                    IpcRequest::UnlinkDevice { name: Some(n) }
                } else {
                    anyhow::bail!("Provide a device alias or --all");
                };
                print_response(odin_mcp::send_ipc_request(&socket_path, &req).await?);
            }
            Commands::Pending => {
                let resp = odin_mcp::send_ipc_request(&socket_path, &IpcRequest::ListPendingApprovals).await?;
                if let IpcResponse::PendingList { requests } = resp {
                    if requests.is_empty() {
                        println!("No pending Ask-First or Pairing requests.");
                    } else {
                        for r in requests {
                            println!(
                                "[{}] ({}) {} — {} ({})",
                                r.request_id,
                                r.risk.label(),
                                r.action.label(),
                                r.reason,
                                r.target_path.display()
                            );
                        }
                        println!("\nApprove with: odin approve <id>   |   Deny with: odin deny <id>");
                    }
                } else {
                    print_response(resp);
                }
            }
            Commands::Approve { request_id } => {
                let target_id = resolve_pending_id(&socket_path, request_id).await?;
                print_response(
                    odin_mcp::send_ipc_request(
                        &socket_path,
                        &IpcRequest::SubmitDecision {
                            request_id: target_id,
                            decision: odin_core::ipc::ApprovalDecision::AllowOnce,
                        },
                    )
                    .await?,
                );
            }
            Commands::Deny { request_id, reason } => {
                let target_id = resolve_pending_id(&socket_path, request_id).await?;
                print_response(
                    odin_mcp::send_ipc_request(
                        &socket_path,
                        &IpcRequest::SubmitDecision {
                            request_id: target_id,
                            decision: odin_core::ipc::ApprovalDecision::Deny { reason },
                        },
                    )
                    .await?,
                );
            }
            Commands::Devices => {
                let resp = odin_mcp::send_ipc_request(&socket_path, &IpcRequest::GetStatus).await?;
                if let IpcResponse::Status { status } = resp {
                    match &status.state.relay {
                        Some(r) => {
                            println!(
                                "Relay: {} ({})",
                                r.relay_url,
                                if status.relay_connected {
                                    "CONNECTED"
                                } else {
                                    "DISCONNECTED"
                                }
                            );
                            println!("Device ID: {}", r.device_id);
                            println!(
                                "MCP URL: {}/mcp/{}",
                                r.relay_url.trim_end_matches('/'),
                                r.device_id
                            );
                        }
                        None => println!("Relay: Not configured (run `odin pair`)"),
                    }
                    println!("Paired Inbound Clients ({}):", status.state.paired_clients.len());
                    for c in &status.state.paired_clients {
                        println!(
                            "  [{}] {} — paired {}",
                            c.id,
                            c.name,
                            c.created_at.format("%Y-%m-%d %H:%M UTC")
                        );
                    }
                    println!("Linked Outbound Devices ({}):", status.state.linked_devices.len());
                    for d in &status.state.linked_devices {
                        println!(
                            "  [{}] {} — linked {}",
                            d.name,
                            d.mcp_url,
                            d.linked_at.format("%Y-%m-%d %H:%M UTC")
                        );
                    }
                } else {
                    print_response(resp);
                }
            }
            Commands::Unpair {
                id,
                all,
                disconnect_relay,
            } => {
                let has_id = id.is_some();
                if all || has_id {
                    let target = if all { None } else { id };
                    print_response(
                        odin_mcp::send_ipc_request(
                            &socket_path,
                            &IpcRequest::UnpairClient { id: target },
                        )
                        .await?,
                    );
                }
                if disconnect_relay {
                    print_response(
                        odin_mcp::send_ipc_request(&socket_path, &IpcRequest::DisconnectRelay)
                            .await?,
                    );
                }
                if !all && !has_id && !disconnect_relay {
                    anyhow::bail!("Provide a client ID, --all, or --disconnect-relay");
                }
            }
            Commands::Vault { action } => match action {
                VaultCommands::Add { path } => {
                    let abs = if path.is_absolute() {
                        path
                    } else {
                        std::env::current_dir()?.join(path)
                    };
                    print_response(
                        odin_mcp::send_ipc_request(&socket_path, &IpcRequest::AddVaultPath { path: abs })
                            .await?,
                    );
                }
                VaultCommands::Remove { path } => {
                    let abs = if path.is_absolute() {
                        path
                    } else {
                        std::env::current_dir()?.join(path)
                    };
                    print_response(
                        odin_mcp::send_ipc_request(
                            &socket_path,
                            &IpcRequest::RemoveVaultPath { path: abs },
                        )
                        .await?,
                    );
                }
                VaultCommands::List => {
                    let resp =
                        odin_mcp::send_ipc_request(&socket_path, &IpcRequest::GetStatus).await?;
                    if let IpcResponse::Status { status } = resp {
                        println!("Built-in Vault: ~/.ssh, ~/.aws, ~/.gnupg, Keychains, browser profiles, /System");
                        println!(
                            "Custom Vault Folders ({}):",
                            status.state.custom_vault_paths.len()
                        );
                        if status.state.custom_vault_paths.is_empty() {
                            println!("  (none — add one with `odin vault add <folder>`)");
                        } else {
                            for p in &status.state.custom_vault_paths {
                                println!("  - {}", p.display());
                            }
                        }
                    } else {
                        print_response(resp);
                    }
                }
            },
            Commands::Status => {
                let resp = odin_mcp::send_ipc_request(&socket_path, &IpcRequest::GetStatus).await?;
                print_response(resp);
            }
            Commands::Stop => {
                print_response(
                    odin_mcp::send_ipc_request(&socket_path, &IpcRequest::Shutdown).await?,
                );
            }
            Commands::Install {
                antigravity,
                claude,
                cursor,
                codex,
                all,
            } => {
                install_odin(antigravity, claude, cursor, codex, all)?;
            }
            Commands::Daemon { .. } | Commands::Card { .. } => unreachable!(),
        }
        Ok(())
    })
}

fn print_response(resp: IpcResponse) {
    match resp {
        IpcResponse::Ok { message } => println!("{message}"),
        IpcResponse::Error { message } => eprintln!("Error: {message}"),
        IpcResponse::LeaseAdded { lease } => {
            println!(
                "Granted lease [{}]: {} ({}) until {}",
                lease.id,
                lease.path_scope.display(),
                lease.scope.label(),
                lease.expires_at.format("%H:%M:%S UTC")
            );
        }
        IpcResponse::UndoCompleted { record } => {
            println!(
                "Undid {} on {} (snapshot {})",
                record.action,
                record.path.display(),
                record.id
            );
        }
        IpcResponse::Status { status } => {
            let now = Utc::now();
            println!(
                "Odin v{} (pid {}) — {}",
                status.version,
                status.pid,
                if status.state.paused {
                    "PAUSED"
                } else {
                    "WATCHING"
                }
            );
            println!(
                "Focused Folder: {}",
                status
                    .state
                    .focused_folder
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "None".to_string())
            );
            println!("Pending Ask-First Cards: {}", status.pending_approvals);
            if let Some(r) = &status.state.relay {
                println!(
                    "Relay: {} ({}, {} paired client(s))",
                    r.relay_url,
                    if status.relay_connected {
                        "CONNECTED"
                    } else {
                        "OFFLINE"
                    },
                    status.state.paired_clients.len()
                );
            }
            println!("Active Leases ({}):", status.state.leases.len());
            for l in &status.state.leases {
                println!(
                    "  [{}] {} — {} ({})",
                    l.id,
                    l.path_scope.display(),
                    l.scope.label(),
                    l.remaining_label(now)
                );
            }
            if !status.recent_activity.is_empty() {
                println!("Recent Activity:");
                for act in status.recent_activity.iter().take(6) {
                    println!(
                        "  {} [{}] {} {} — {}",
                        act.timestamp.format("%H:%M:%S"),
                        act.outcome,
                        act.tool,
                        act.target,
                        act.detail
                    );
                }
            }
        }
        other => println!("{other:?}"),
    }
}

async fn resolve_pending_id(
    socket_path: &std::path::Path,
    explicit: Option<String>,
) -> Result<String> {
    if let Some(id) = explicit {
        return Ok(id);
    }
    let resp = odin_mcp::send_ipc_request(socket_path, &IpcRequest::ListPendingApprovals).await?;
    if let IpcResponse::PendingList { requests } = resp {
        if let Some(first) = requests.into_iter().next() {
            return Ok(first.request_id);
        }
    }
    anyhow::bail!("No pending Ask-First or Pairing requests.");
}

async fn run_pair_cli(socket_path: &std::path::Path, relay_url: &str, wait_interactive: bool) -> Result<()> {
    let normalized = relay_url.trim_end_matches('/').to_string();

    // Reuse existing device_id/device_token if already configured for the same relay
    let (existing, initial_paired_count) =
        match odin_mcp::send_ipc_request(socket_path, &IpcRequest::GetStatus).await? {
            IpcResponse::Status { status } => (status.state.relay, status.state.paired_clients.len()),
            other => anyhow::bail!("unexpected daemon response: {other:?}"),
        };

    let cfg = match existing {
        Some(r) if r.relay_url.trim_end_matches('/') == normalized => r,
        _ => odin_core::policy::RelayConfig {
            relay_url: normalized.clone(),
            device_id: uuid::Uuid::new_v4().simple().to_string()[..16].to_string(),
            device_token: odin_core::generate_bearer_token(),
        },
    };

    // Register with the Cloudflare Worker relay & mint a 2-minute one-time pairing code
    let init = relay::init_pairing(&cfg.relay_url, &cfg.device_id, &cfg.device_token).await?;

    // Tell the background Odin daemon to connect outbound immediately
    let resp = odin_mcp::send_ipc_request(
        socket_path,
        &IpcRequest::ConfigureRelay { config: cfg },
    )
    .await?;
    if let IpcResponse::Error { message } = resp {
        anyhow::bail!("daemon failed to configure relay: {message}");
    }

    let qr_secret = odin_core::crypto::generate_qr_secret()?;
    let _ = odin_mcp::send_ipc_request(
        socket_path,
        &IpcRequest::RegisterPairingSecret {
            pairing_code: init.pairing_code.clone(),
            secret: qr_secret.clone(),
        },
    )
    .await;

    // Wait briefly so the daemon's outbound relay WebSocket is live before user scans
    for _ in 0..16 {
        if let Ok(IpcResponse::Status { status }) =
            odin_mcp::send_ipc_request(socket_path, &IpcRequest::GetStatus).await
        {
            if status.relay_connected {
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }

    let base_url = if init.pair_url.contains("code=") {
        init.pair_url.clone()
    } else if init.pair_url.contains('?') {
        format!("{}&code={}", init.pair_url, init.pairing_code)
    } else {
        format!("{}?code={}", init.pair_url, init.pairing_code)
    };
    let full_pair_url = format!("{base_url}#s={qr_secret}");

    let pretty_code = if init.pairing_code.len() == 6
        && init.pairing_code.chars().all(|c| c.is_ascii_digit())
    {
        format!("{} {}", &init.pairing_code[..3], &init.pairing_code[3..])
    } else {
        init.pairing_code.clone()
    };

    println!("◉ Odin End-to-End Encrypted Pairing Code (expires in {}s):\n", init.expires_in);
    println!("    {}\n", pretty_code);
    if let Ok(qr) = odin_core::qr::QrCode::encode(full_pair_url.as_bytes()) {
        println!("{}", qr.to_terminal_unicode());
    }
    println!("Scan the QR code with your phone (AES-256-GCM E2EE), or enter {pretty_code} in:");
    println!("  • Odin Menu Bar → Paired Devices → Link Another Computer…");
    println!("  • ChatGPT OAuth ({})", init.mcp_url);

    if !wait_interactive {
        println!("\nDevice ID: {}", init.device_id);
        return Ok(());
    }

    println!("\nWaiting for connection… (press Ctrl+C to cancel)");
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(init.expires_in + 5);
    let norm_code = odin_core::crypto::normalize_code(&init.pairing_code);

    while tokio::time::Instant::now() < deadline {
        if let Ok(IpcResponse::PendingList { requests }) =
            odin_mcp::send_ipc_request(socket_path, &IpcRequest::ListPendingApprovals).await
        {
            if let Some(req) = requests.into_iter().find(|r| {
                r.action == odin_core::policy::ActionKind::Pair
                    && odin_core::crypto::normalize_code(&r.target_path.to_string_lossy())
                        .contains(&norm_code)
            }) {
                use std::io::{self, Write};
                println!("\n◉ Incoming pairing request:");
                println!("  {}", req.reason);
                if let Some(prev) = &req.preview {
                    for line in prev.lines().take(4) {
                        println!("  {line}");
                    }
                }
                print!("\nApprove pairing? [Y/n]: ");
                let _ = io::stdout().flush();

                // Race terminal input against desktop floating-card approval so clicking Approve
                // on macOS/Windows immediately exits cleanly without showing a stale-request error.
                let mut stdin_task = tokio::task::spawn_blocking(|| {
                    let mut line = String::new();
                    let _ = io::stdin().read_line(&mut line);
                    line
                });

                let line = loop {
                    tokio::select! {
                        res = &mut stdin_task => {
                            break Some(res.unwrap_or_default());
                        }
                        _ = tokio::time::sleep(std::time::Duration::from_millis(350)) => {
                            if let Ok(IpcResponse::Status { status }) =
                                odin_mcp::send_ipc_request(socket_path, &IpcRequest::GetStatus).await
                            {
                                if status.state.paired_clients.len() > initial_paired_count {
                                    println!("\n✓ Pairing approved on desktop! Your device is now connected.");
                                    break None;
                                }
                            }
                            if let Ok(IpcResponse::PendingList { requests }) =
                                odin_mcp::send_ipc_request(socket_path, &IpcRequest::ListPendingApprovals).await
                            {
                                if !requests.iter().any(|r| r.request_id == req.request_id) {
                                    println!("\nPairing request was handled on desktop.");
                                    break None;
                                }
                            }
                        }
                    }
                };

                let Some(line) = line else {
                    return Ok(());
                };
                let ans = line.trim().to_ascii_lowercase();
                let approve = ans.is_empty() || ans == "y" || ans == "yes";

                let decision = if approve {
                    odin_core::ipc::ApprovalDecision::AllowOnce
                } else {
                    odin_core::ipc::ApprovalDecision::Deny {
                        reason: Some("Pairing denied in terminal".to_string()),
                    }
                };
                let res = odin_mcp::send_ipc_request(
                    socket_path,
                    &IpcRequest::SubmitDecision {
                        request_id: req.request_id,
                        decision,
                    },
                )
                .await?;
                match res {
                    IpcResponse::DecisionAccepted => {
                        if approve {
                            println!("✓ Pairing approved! Your device is now connected.");
                        } else {
                            println!("✗ Pairing denied.");
                        }
                    }
                    IpcResponse::Error { .. } => {
                        if let Ok(IpcResponse::Status { status }) =
                            odin_mcp::send_ipc_request(socket_path, &IpcRequest::GetStatus).await
                        {
                            if status.state.paired_clients.len() > initial_paired_count {
                                println!("✓ Pairing approved! Your device is now connected.");
                                return Ok(());
                            }
                        }
                        print_response(res);
                    }
                    other => print_response(other),
                }
                return Ok(());
            }
        }

        // If approved via desktop floating card on Mac/Windows, exit cleanly
        if let Ok(IpcResponse::Status { status }) =
            odin_mcp::send_ipc_request(socket_path, &IpcRequest::GetStatus).await
        {
            if status.state.paired_clients.len() > initial_paired_count {
                println!("✓ Pairing approved on desktop!");
                return Ok(());
            }
        }

        tokio::time::sleep(std::time::Duration::from_millis(350)).await;
    }

    println!("Pairing code expired. Run `odin pair` again anytime.");
    Ok(())
}

/// Checks if the user's clipboard already holds an `ODIN-XXX-YYY` pairing key so the
/// "Link Another Computer" card can pre-fill it automatically.
fn read_clipboard_pairing_code() -> Option<String> {
    #[cfg(target_os = "macos")]
    let raw = std::process::Command::new("pbpaste")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());

    #[cfg(target_os = "windows")]
    let raw = {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", "Get-Clipboard"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
    };

    #[cfg(all(unix, not(target_os = "macos")))]
    let raw: Option<String> = None;

    raw.and_then(|s| {
        let cleaned: String = s
            .trim()
            .to_uppercase()
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .collect();
        if cleaned.len() == 6 && cleaned.chars().all(|c| c.is_ascii_digit()) {
            Some(format!("{} {}", &cleaned[..3], &cleaned[3..]))
        } else if cleaned.starts_with("ODIN") && cleaned.len() <= 20 {
            Some(s.trim().to_uppercase())
        } else {
            None
        }
    })
}

const EMBEDDED_LOGO_SVG: &str =
    include_str!("../../../plugin/antigravity/assets/logo.svg");
const EMBEDDED_SKILL_MD: &str =
    include_str!("../../../plugin/antigravity/skills/odin/SKILL.md");
const EMBEDDED_AGENTS_MD: &str =
    include_str!("../../../plugin/antigravity/rules/AGENTS.md");

fn install_odin(
    antigravity: bool,
    claude: bool,
    cursor: bool,
    codex: bool,
    all: bool,
) -> Result<()> {
    let exe = std::env::current_exe().context("unable to resolve odin binary path")?;
    let exe_str = exe.display().to_string();
    let home = dirs::home_dir().context("unable to resolve home directory")?;

    #[cfg(target_os = "macos")]
    {
        let agents_dir = home.join("Library/LaunchAgents");
        std::fs::create_dir_all(&agents_dir)?;
        let plist_path = agents_dir.join("com.odin.daemon.plist");
        let plist = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.odin.daemon</string>
    <key>ProgramArguments</key>
    <array>
        <string>{exe_str}</string>
        <string>daemon</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ProcessType</key>
    <string>Interactive</string>
</dict>
</plist>
"#
        );
        std::fs::write(&plist_path, plist)?;
        println!("✓ Wrote silent macOS LaunchAgent: {}", plist_path.display());
        let _ = std::process::Command::new("launchctl")
            .args(["unload", &plist_path.to_string_lossy()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        let loaded = std::process::Command::new("launchctl")
            .args(["load", "-w", &plist_path.to_string_lossy()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if loaded {
            println!("✓ Started Odin silently in the background (Eye icon in Menu Bar)");
        } else {
            println!("  Start now: launchctl load -w \"{}\"", plist_path.display());
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(appdata) = dirs::config_dir() {
            let startup_dir = appdata.join(r"Microsoft\Windows\Start Menu\Programs\Startup");
            std::fs::create_dir_all(&startup_dir)?;
            let vbs_path = startup_dir.join("Odin.vbs");
            let escaped = exe_str.replace('"', "\"\"");
            let vbs = format!(
                "Set WshShell = CreateObject(\"WScript.Shell\")\r\nWshShell.Run \"\"\"{escaped}\"\" daemon\", 0, False\r\n"
            );
            std::fs::write(&vbs_path, vbs)?;
            println!(
                "✓ Wrote silent Windows Startup launcher: {}",
                vbs_path.display()
            );
            let started = std::process::Command::new("wscript")
                .arg(&vbs_path)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .is_ok();
            if started {
                println!("✓ Started Odin silently in the background (Eye icon in System Tray)");
            } else {
                println!("  Start now (hidden): wscript \"{}\"", vbs_path.display());
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        let headless = std::env::var("DISPLAY").is_err() && std::env::var("WAYLAND_DISPLAY").is_err();
        let mut cmd = std::process::Command::new(&exe);
        cmd.arg("daemon");
        if headless {
            cmd.arg("--headless");
        }
        cmd.stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        if cmd.spawn().is_ok() {
            println!("✓ Started Odin background daemon");
        }
    }

    let mut configured_any = false;

    // 1. Antigravity Plugin (~/.gemini/config/plugins/odin/)
    if antigravity || (all && home.join(".gemini").exists()) {
        let plugin_dir = home.join(".gemini/config/plugins/odin");
        std::fs::create_dir_all(plugin_dir.join("assets"))?;
        std::fs::create_dir_all(plugin_dir.join("skills/odin"))?;
        std::fs::create_dir_all(plugin_dir.join("rules"))?;

        let plugin_json = serde_json::json!({
            "name": "odin",
            "displayName": "Odin",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Silent desktop guardian MCP plugin with Focused Folders, Time-Based Leases, Secret Leak Shield, Auto-Undo, and native Floating Ask-First Cards.",
            "logo": "assets/logo.svg",
            "homepage": "https://odin.fjallrot.com",
            "repository": "https://github.com/Fjallrot/Odin",
            "author": {
                "name": "Fjallrot",
                "url": "https://fjallrot.com"
            },
            "suggestedPrompts": [
                "Check Odin status to see my focused folder and active leases",
                "List the files in my focused folder and summarize the project",
                "Help me refactor the code inside my focused folder safely"
            ]
        });
        let mcp_json = serde_json::json!({
            "mcpServers": {
                "odin": {
                    "command": exe_str,
                    "args": ["mcp"]
                }
            }
        });

        std::fs::write(
            plugin_dir.join("plugin.json"),
            serde_json::to_string_pretty(&plugin_json)?,
        )?;
        std::fs::write(
            plugin_dir.join("mcp_config.json"),
            serde_json::to_string_pretty(&mcp_json)?,
        )?;
        std::fs::write(plugin_dir.join("assets/logo.svg"), EMBEDDED_LOGO_SVG)?;
        std::fs::write(plugin_dir.join("skills/odin/SKILL.md"), EMBEDDED_SKILL_MD)?;
        std::fs::write(plugin_dir.join("rules/AGENTS.md"), EMBEDDED_AGENTS_MD)?;
        println!("✓ Installed Antigravity plugin: {}", plugin_dir.display());
        configured_any = true;
    }

    // 2. Claude Desktop (macOS & Windows)
    #[cfg(target_os = "macos")]
    {
        let claude_dir = home.join("Library/Application Support/Claude");
        if claude || (all && claude_dir.exists()) {
            let cfg_path = claude_dir.join("claude_desktop_config.json");
            upsert_mcp_json(&cfg_path, &exe_str)?;
            println!("✓ Configured Claude Desktop: {}", cfg_path.display());
            configured_any = true;
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(appdata) = dirs::config_dir() {
            let claude_dir = appdata.join("Claude");
            if claude || (all && claude_dir.exists()) {
                let cfg_path = claude_dir.join("claude_desktop_config.json");
                upsert_mcp_json(&cfg_path, &exe_str)?;
                println!("✓ Configured Claude Desktop: {}", cfg_path.display());
                configured_any = true;
            }
        }
    }

    // 3. Cursor (~/.cursor/mcp.json)
    let cursor_dir = home.join(".cursor");
    if cursor || (all && cursor_dir.exists()) {
        let cfg_path = cursor_dir.join("mcp.json");
        upsert_mcp_json(&cfg_path, &exe_str)?;
        println!("✓ Configured Cursor: {}", cfg_path.display());
        configured_any = true;
    }

    // 4. OpenAI Codex (~/.codex/config.toml)
    let codex_dir = home.join(".codex");
    if codex || (all && codex_dir.exists()) {
        std::fs::create_dir_all(&codex_dir)?;
        let cfg_path = codex_dir.join("config.toml");
        let existing = std::fs::read_to_string(&cfg_path).unwrap_or_default();
        if !existing.contains("[mcp_servers.odin]") {
            let toml_cmd = exe_str.replace('\\', "\\\\");
            let block = format!(
                "\n[mcp_servers.odin]\ncommand = \"{toml_cmd}\"\nargs = [\"mcp\"]\n"
            );
            std::fs::write(&cfg_path, format!("{existing}{block}"))?;
        }
        println!("✓ Configured OpenAI Codex: {}", cfg_path.display());
        configured_any = true;
    }

    if !configured_any {
        println!("\nTip: Run with --antigravity, --claude, --cursor, --codex, or --all to auto-configure AI clients.");
        println!("Or add this MCP snippet manually:\n");
        println!(
            r#"{{
  "mcpServers": {{
    "odin": {{
      "command": "{exe_str}",
      "args": ["mcp"]
    }}
  }}
}}"#
        );
    }

    Ok(())
}

fn upsert_mcp_json(path: &std::path::Path, exe_str: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut root: serde_json::Value = if path.exists() {
        let raw = std::fs::read_to_string(path)?;
        serde_json::from_str(&raw).unwrap_or_else(|_| serde_json::json!({}))
    } else {
        serde_json::json!({})
    };

    if !root.is_object() {
        root = serde_json::json!({});
    }
    let obj = root.as_object_mut().unwrap();
    let servers = obj
        .entry("mcpServers")
        .or_insert_with(|| serde_json::json!({}));
    if !servers.is_object() {
        *servers = serde_json::json!({});
    }
    servers.as_object_mut().unwrap().insert(
        "odin".to_string(),
        serde_json::json!({
            "command": exe_str,
            "args": ["mcp"]
        }),
    );

    std::fs::write(path, serde_json::to_string_pretty(&root)?)?;
    Ok(())
}
