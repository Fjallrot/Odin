use anyhow::{Context, Result};
use chrono::Utc;
use odin_core::ipc::{ActivityEntry, ApprovalDecision, DaemonStatus, IpcRequest, IpcResponse};
use odin_core::path_guard::{safe_resolve, VaultStatus, classify_vault};
use odin_core::policy::{
    ActionKind, ApprovalRequest, Guardrails, Lease, LeaseScope, LinkedDevice, PairedClient,
    PolicyDecision, PolicyState, RelayConfig, RiskLevel, evaluate, suggested_folder_for,
};
use odin_core::secrets;
use odin_core::snapshots::SnapshotStore;
use odin_exec::{EditFileArgs, ReadFileArgs, RunCommandArgs, SearchFilesArgs, WriteFileArgs};
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::fs::OpenOptions;
use std::io::Write as IoWrite;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{Mutex, Notify, oneshot, watch};
use tracing::{error, info, warn};
use uuid::Uuid;

const MAX_RECENT_ACTIVITY: usize = 50;
const APPROVAL_TIMEOUT_SECS: u64 = 300;

struct PendingEntry {
    request: ApprovalRequest,
    responder: Option<oneshot::Sender<ApprovalDecision>>,
}

pub struct DaemonEngine {
    pub socket_path: PathBuf,
    pub relay_notify: Arc<Notify>,
    pub state_notify: Arc<Notify>,
    state_file: PathBuf,
    audit_file: PathBuf,
    spawn_cards: bool,
    state: Mutex<PolicyState>,
    snapshots: SnapshotStore,
    pending: Mutex<HashMap<String, PendingEntry>>,
    pairing_secrets: Mutex<HashMap<String, (String, std::time::Instant)>>,
    activity: Mutex<VecDeque<ActivityEntry>>,
    relay_connected: AtomicBool,
    revision: AtomicU64,
    shutdown_tx: watch::Sender<bool>,
}

impl DaemonEngine {
    pub fn new(socket_path: PathBuf, spawn_cards: bool) -> Result<Arc<Self>> {
        let state_file = odin_core::state_path()?;
        let audit_file = odin_core::audit_log_path()?;
        let snapshots = SnapshotStore::open(odin_core::snapshots_dir()?)?;
        let state = PolicyState::load_or_default(&state_file)?;
        let (shutdown_tx, _) = watch::channel(false);

        Ok(Arc::new(Self {
            socket_path,
            relay_notify: Arc::new(Notify::new()),
            state_notify: Arc::new(Notify::new()),
            state_file,
            audit_file,
            spawn_cards,
            state: Mutex::new(state),
            snapshots,
            pending: Mutex::new(HashMap::new()),
            pairing_secrets: Mutex::new(HashMap::new()),
            activity: Mutex::new(VecDeque::with_capacity(MAX_RECENT_ACTIVITY)),
            relay_connected: AtomicBool::new(false),
            revision: AtomicU64::new(1),
            shutdown_tx,
        }))
    }

    pub fn set_relay_connected(&self, connected: bool) {
        let prev = self.relay_connected.swap(connected, Ordering::Relaxed);
        if prev != connected {
            self.bump_revision();
        }
    }

    pub fn is_relay_connected(&self) -> bool {
        self.relay_connected.load(Ordering::Relaxed)
    }

    pub async fn relay_config(&self) -> Option<RelayConfig> {
        self.state.lock().await.relay.clone()
    }

    pub async fn configure_relay(&self, config: RelayConfig) -> Result<()> {
        let mut st = self.state.lock().await;
        let unchanged = st.relay.as_ref().is_some_and(|r| {
            r.relay_url == config.relay_url
                && r.device_id == config.device_id
                && r.device_token == config.device_token
        });
        st.relay = Some(config);
        st.save(&self.state_file)?;
        drop(st);
        if !unchanged || !self.relay_connected.load(Ordering::Relaxed) {
            self.relay_notify.notify_waiters();
        }
        self.bump_revision();
        Ok(())
    }

    pub async fn disconnect_relay(&self) -> Result<()> {
        let mut st = self.state.lock().await;
        st.relay = None;
        st.save(&self.state_file)?;
        drop(st);
        self.set_relay_connected(false);
        self.relay_notify.notify_waiters();
        self.bump_revision();
        Ok(())
    }

    pub async fn add_paired_client(&self, client: PairedClient) -> Result<()> {
        let mut st = self.state.lock().await;
        st.prune_expired();
        st.paired_clients.push(client);
        st.save(&self.state_file)?;
        self.bump_revision();
        Ok(())
    }

    pub async fn unpair_client(&self, id: Option<&str>) -> Result<usize> {
        let (removed, relay_cfg) = {
            let mut st = self.state.lock().await;
            let before = st.paired_clients.len();
            match id {
                Some(target) => st.paired_clients.retain(|c| c.id != target),
                None => st.paired_clients.clear(),
            }
            let removed = before - st.paired_clients.len();
            if removed > 0 {
                st.save(&self.state_file)?;
            }
            (removed, st.relay.clone())
        };
        if let Some(cfg) = relay_cfg {
            crate::relay::notify_relay_revoke(&cfg, id).await;
        }
        if removed > 0 {
            self.bump_revision();
        }
        Ok(removed)
    }

    pub async fn link_device(&self, device: LinkedDevice) -> Result<()> {
        let mut st = self.state.lock().await;
        st.linked_devices
            .retain(|d| !d.name.eq_ignore_ascii_case(&device.name));
        st.linked_devices.push(device);
        st.save(&self.state_file)?;
        self.bump_revision();
        Ok(())
    }

    pub async fn unlink_device(&self, name: Option<&str>) -> Result<usize> {
        let mut st = self.state.lock().await;
        let before = st.linked_devices.len();
        match name {
            Some(target) => st
                .linked_devices
                .retain(|d| !d.name.eq_ignore_ascii_case(target)),
            None => st.linked_devices.clear(),
        }
        let removed = before - st.linked_devices.len();
        if removed > 0 {
            st.save(&self.state_file)?;
            self.bump_revision();
        }
        Ok(removed)
    }

    pub async fn find_linked_device(&self, name: &str) -> Option<LinkedDevice> {
        let st = self.state.lock().await;
        st.linked_devices
            .iter()
            .find(|d| d.name.eq_ignore_ascii_case(name))
            .cloned()
    }

    pub async fn register_pairing_secret(&self, pairing_code: &str, secret: String) {
        let mut map = self.pairing_secrets.lock().await;
        map.retain(|_, (_, ts)| ts.elapsed() < Duration::from_secs(300));
        let key = odin_core::crypto::normalize_code(pairing_code);
        map.insert(key, (secret, std::time::Instant::now()));
    }

    async fn take_pairing_secret(&self, pairing_code: &str) -> Option<String> {
        let mut map = self.pairing_secrets.lock().await;
        map.retain(|_, (_, ts)| ts.elapsed() < Duration::from_secs(300));
        let key = odin_core::crypto::normalize_code(pairing_code);
        map.remove(&key).map(|(s, _)| s)
    }

    /// Authenticates a paired client by `(client_id, token_hash)`.
    /// Returns `None` if invalid, expired, revoked, or paused (unless `allow_when_paused`).
    /// Returns `Some(e2ee_key_b64)` on success.
    pub async fn authenticate_paired_client(
        &self,
        client_id: &str,
        token_hash: &str,
        allow_when_paused: bool,
    ) -> Option<Option<String>> {
        let mut st = self.state.lock().await;
        if st.prune_expired() {
            let _ = st.save(&self.state_file);
            self.bump_revision();
        }
        if st.paused && !allow_when_paused {
            return None;
        }
        st.paired_clients
            .iter()
            .find(|c| c.id == client_id && c.token_hash == token_hash)
            .map(|c| c.e2ee_key_b64.clone())
    }

    /// Triggers an Odin Floating Pairing Confirmation Card on the user's desktop.
    /// Only if the user explicitly clicks "Approve Pairing" is a client token minted and stored.
    pub async fn approve_remote_pairing(
        &self,
        client_name: &str,
        pairing_code: &str,
        peer_pub_b64: Option<&str>,
        use_qr_secret: bool,
    ) -> Result<(String, String, String, Option<String>), String> {
        if self.state.lock().await.paused {
            return Err("Odin is currently paused by the user".to_string());
        }

        // Derive ephemeral ECDH P-256 + HKDF-SHA-256 E2EE key if peer supports E2EE
        let qr_secret = if use_qr_secret {
            self.take_pairing_secret(pairing_code).await
        } else {
            None
        };
        let e2ee_result = match peer_pub_b64 {
            Some(peer_pub) if !peer_pub.trim().is_empty() => {
                let ecdh = odin_core::crypto::EphemeralEcdh::generate()
                    .map_err(|e| format!("E2EE keygen error: {e}"))?;
                let server_pub = ecdh.public_key_b64();
                let (key_b64, fingerprint) = ecdh
                    .derive_key(peer_pub, pairing_code, qr_secret.as_deref())
                    .map_err(|e| format!("E2EE handshake error: {e}"))?;
                Some((key_b64, server_pub, fingerprint))
            }
            _ => None,
        };

        let security_note = match &e2ee_result {
            Some((_, _, fp)) => format!(
                "Security: End-to-End Encrypted (AES-256-GCM)\nSafety code: {fp}"
            ),
            None => "Security: TLS-encrypted (Standard OAuth MCP)".to_string(),
        };

        let req = ApprovalRequest {
            request_id: Uuid::new_v4().to_string()[..8].to_string(),
            action: ActionKind::Pair,
            risk: RiskLevel::High,
            title: format!("Pair remote client: {client_name}"),
            reason: format!("\"{client_name}\" wants to connect to Odin"),
            target_path: PathBuf::from(format!("Pairing code: {pairing_code}")),
            suggested_folder: PathBuf::from(client_name),
            command: None,
            preview: Some(format!(
                "Client: {client_name}\nCode:   {pairing_code}\n{security_note}\n\nPaired devices still obey your Focused Folder,\nVault denylist, Secret Shield & Ask-First cards."
            )),
            allow_redacted_option: false,
            created_at: Utc::now(),
        };

        let mut sink = tokio::io::sink();
        let choice = self
            .request_user_approval(req, &mut sink)
            .await
            .map_err(|e| format!("Pairing card error: {e}"))?;

        match choice {
            ApprovalDecision::AllowOnce => {
                let client_id = Uuid::new_v4().to_string()[..8].to_string();
                let client_token = odin_core::generate_bearer_token();
                let token_hash = odin_core::sha256_hex(&client_token);
                let (e2ee_key_b64, server_pub_b64) = match e2ee_result {
                    Some((k, pub_k, _)) => (Some(k), Some(pub_k)),
                    None => (None, None),
                };
                let client = PairedClient {
                    id: client_id.clone(),
                    name: client_name.to_string(),
                    token_hash: token_hash.clone(),
                    created_at: Utc::now(),
                    expires_at: None,
                    read_only: false,
                    e2ee_key_b64,
                };
                self.add_paired_client(client)
                    .await
                    .map_err(|e| format!("Failed saving paired client: {e}"))?;
                self.record_activity(
                    "odin_pair",
                    ActionKind::Pair,
                    client_name,
                    "paired",
                    &format!("Approved pairing {client_id} (code {pairing_code})"),
                )
                .await;
                Ok((client_id, client_token, token_hash, server_pub_b64))
            }
            ApprovalDecision::Deny { reason } => {
                let msg = reason.unwrap_or_else(|| "Pairing denied by user in Odin".to_string());
                self.record_activity("odin_pair", ActionKind::Pair, client_name, "denied", &msg)
                    .await;
                Err(msg)
            }
            _ => Err("Pairing cancelled".to_string()),
        }
    }

    pub async fn pending_approvals(&self) -> Vec<ApprovalRequest> {
        let mut list: Vec<ApprovalRequest> = self
            .pending
            .lock()
            .await
            .values()
            .map(|e| e.request.clone())
            .collect();
        list.sort_by_key(|r| r.created_at);
        list
    }

    pub async fn submit_approval_decision(
        &self,
        request_id: &str,
        decision: ApprovalDecision,
    ) -> bool {
        let mut pending = self.pending.lock().await;
        let key = if pending.contains_key(request_id) {
            Some(request_id.to_string())
        } else {
            // Also match by 6-digit pairing code if the user typed the pairing code
            let norm = odin_core::crypto::normalize_code(request_id);
            pending
                .iter()
                .find(|(_, e)| {
                    e.request.action == ActionKind::Pair
                        && !norm.is_empty()
                        && odin_core::crypto::normalize_code(&e.request.target_path.to_string_lossy())
                            .contains(&norm)
                })
                .map(|(k, _)| k.clone())
        };
        if let Some(k) = key {
            if let Some(mut entry) = pending.remove(&k) {
                if let Some(tx) = entry.responder.take() {
                    let _ = tx.send(decision);
                }
                drop(pending);
                self.bump_revision();
                return true;
            }
        }
        false
    }

    pub async fn execute_tool_remote(&self, tool: &str, arguments: Value) -> (String, bool) {
        let mut sink = tokio::io::sink();
        self.execute_tool(tool, arguments, &mut sink).await
    }

    pub fn revision(&self) -> u64 {
        self.revision.load(Ordering::Relaxed)
    }

    fn bump_revision(&self) {
        self.revision.fetch_add(1, Ordering::Relaxed);
        self.state_notify.notify_waiters();
    }

    pub fn request_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    pub async fn status(&self) -> Result<DaemonStatus> {
        let mut st = self.state.lock().await;
        if st.prune_expired() {
            let _ = st.save(&self.state_file);
            self.bump_revision();
        }
        let state_clone = st.clone();
        drop(st);

        let pending_approvals = self.pending.lock().await.len();
        let recent_activity: Vec<ActivityEntry> =
            self.activity.lock().await.iter().cloned().collect();
        let recent_snapshots = self.snapshots.list_recent(10).unwrap_or_default();

        Ok(DaemonStatus {
            version: env!("CARGO_PKG_VERSION").to_string(),
            pid: std::process::id(),
            state: state_clone,
            pending_approvals,
            relay_connected: self.relay_connected.load(Ordering::Relaxed),
            recent_activity,
            recent_snapshots,
        })
    }

    pub async fn set_focus(&self, raw_path: PathBuf) -> Result<PathBuf> {
        let resolved = safe_resolve(&raw_path.to_string_lossy(), None)?;
        if !resolved.exists() || !resolved.is_dir() {
            anyhow::bail!("Focus path must be an existing directory: {}", resolved.display());
        }
        if let VaultStatus::HardBlocked(reason) = classify_vault(&resolved) {
            anyhow::bail!("Cannot focus a protected vault directory: {reason}");
        }
        let mut st = self.state.lock().await;
        if st
            .custom_vault_paths
            .iter()
            .any(|v| odin_core::path_guard::is_within(&resolved, v))
        {
            anyhow::bail!(
                "Cannot focus {} because it is inside your Odin Vault",
                resolved.display()
            );
        }
        st.focused_folder = Some(resolved.clone());
        st.save(&self.state_file)?;
        self.bump_revision();
        Ok(resolved)
    }

    pub async fn add_vault_path(&self, raw_path: PathBuf) -> Result<PathBuf> {
        let resolved = safe_resolve(&raw_path.to_string_lossy(), None)?;
        let mut st = self.state.lock().await;
        if !st.custom_vault_paths.iter().any(|p| p == &resolved) {
            st.custom_vault_paths.push(resolved.clone());
        }
        if let Some(focus) = &st.focused_folder {
            if odin_core::path_guard::is_within(focus, &resolved) {
                st.focused_folder = None;
            }
        }
        st.save(&self.state_file)?;
        self.bump_revision();
        Ok(resolved)
    }

    pub async fn remove_vault_path(&self, raw_path: PathBuf) -> Result<bool> {
        let resolved = safe_resolve(&raw_path.to_string_lossy(), None).unwrap_or(raw_path.clone());
        let mut st = self.state.lock().await;
        let before = st.custom_vault_paths.len();
        st.custom_vault_paths
            .retain(|p| p != &resolved && p != &raw_path);
        let removed = st.custom_vault_paths.len() != before;
        if removed {
            st.save(&self.state_file)?;
            self.bump_revision();
        }
        Ok(removed)
    }

    pub async fn clear_focus(&self) -> Result<()> {
        let mut st = self.state.lock().await;
        st.focused_folder = None;
        st.save(&self.state_file)?;
        self.bump_revision();
        Ok(())
    }

    pub async fn add_lease(
        &self,
        raw_path: PathBuf,
        scope: LeaseScope,
        minutes: i64,
        command_prefix: Option<String>,
        note: Option<String>,
    ) -> Result<Lease> {
        let resolved = safe_resolve(&raw_path.to_string_lossy(), None)?;
        if let VaultStatus::HardBlocked(reason) = classify_vault(&resolved) {
            anyhow::bail!("Cannot grant lease on protected vault path: {reason}");
        }
        let lease = Lease::new(resolved, scope, minutes, command_prefix, note);
        let mut st = self.state.lock().await;
        st.prune_expired();
        st.leases.push(lease.clone());
        st.save(&self.state_file)?;
        self.bump_revision();
        Ok(lease)
    }

    pub async fn revoke_lease(&self, id: &str) -> Result<bool> {
        let mut st = self.state.lock().await;
        let before = st.leases.len();
        st.leases.retain(|l| l.id != id);
        let removed = st.leases.len() != before;
        if removed {
            st.save(&self.state_file)?;
            self.bump_revision();
        }
        Ok(removed)
    }

    pub async fn revoke_all(&self) -> Result<()> {
        let mut st = self.state.lock().await;
        st.focused_folder = None;
        st.leases.clear();
        st.save(&self.state_file)?;
        self.bump_revision();
        Ok(())
    }

    pub async fn set_paused(&self, paused: bool) -> Result<()> {
        let mut st = self.state.lock().await;
        st.paused = paused;
        st.save(&self.state_file)?;
        self.bump_revision();
        Ok(())
    }

    pub async fn set_guardrails(&self, guardrails: Guardrails) -> Result<()> {
        let mut st = self.state.lock().await;
        st.guardrails = guardrails;
        st.save(&self.state_file)?;
        self.bump_revision();
        Ok(())
    }

    pub async fn undo_snapshot(&self, id: Option<&str>) -> Result<odin_core::snapshots::SnapshotRecord> {
        let rec = self.snapshots.undo(id)?;
        self.bump_revision();
        Ok(rec)
    }

    async fn record_activity(&self, tool: &str, action: ActionKind, target: &str, outcome: &str, detail: &str) {
        let entry = ActivityEntry {
            timestamp: Utc::now(),
            tool: tool.to_string(),
            action,
            target: target.to_string(),
            outcome: outcome.to_string(),
            detail: detail.to_string(),
        };

        if let Ok(line) = serde_json::to_string(&entry) {
            if let Ok(mut file) = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.audit_file)
            {
                let _ = writeln!(file, "{line}");
                let _ = odin_core::set_private_file_perms(&self.audit_file);
            }
        }

        let mut act = self.activity.lock().await;
        if act.len() >= MAX_RECENT_ACTIVITY {
            act.pop_back();
        }
        act.push_front(entry);
        self.bump_revision();
    }

    /// Runs the Unix socket server + background lease sweeper until shutdown.
    pub async fn serve(self: Arc<Self>) -> Result<()> {
        let (tx, _rx) = oneshot::channel();
        self.serve_with_ready(tx).await
    }

    pub async fn serve_with_ready(
        self: Arc<Self>,
        ready_tx: oneshot::Sender<Result<()>>,
    ) -> Result<()> {
        if let Some(parent) = self.socket_path.parent() {
            if let Err(e) = odin_core::ensure_private_dir(parent) {
                let _ = ready_tx.send(Err(anyhow::anyhow!("{e}")));
                return Err(e);
            }
        }

        // Verify whether an existing socket actually has a responsive live daemon (Ping -> Pong).
        // A suspended (Ctrl+Z) or crashed process can leave a socket that accepts into the kernel
        // backlog without ever responding, so bare `connect()` is not enough.
        if self.socket_path.exists() {
            if is_daemon_responsive(&self.socket_path).await {
                let msg = format!(
                    "Another responsive Odin daemon is already running at {}",
                    self.socket_path.display()
                );
                let _ = ready_tx.send(Err(anyhow::anyhow!("{msg}")));
                anyhow::bail!(msg);
            }
            warn!(
                "Removing stale or unresponsive Odin socket at {}",
                self.socket_path.display()
            );
            let _ = std::fs::remove_file(&self.socket_path);
        }

        #[cfg(unix)]
        let listener = match tokio::net::UnixListener::bind(&self.socket_path)
            .with_context(|| format!("failed to bind Odin socket at {}", self.socket_path.display()))
        {
            Ok(l) => {
                odin_core::set_private_file_perms(&self.socket_path)?;
                info!("Odin daemon listening on {}", self.socket_path.display());
                l
            }
            Err(e) => {
                let _ = ready_tx.send(Err(anyhow::anyhow!("{e}")));
                return Err(e);
            }
        };

        #[cfg(windows)]
        let (listener, session_token) = match tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .context("failed to bind Odin Windows loopback IPC listener")
        {
            Ok(l) => {
                let port = l.local_addr()?.port();
                let token = odin_core::transport::generate_session_token();
                let ep = odin_core::transport::WindowsEndpoint {
                    port,
                    token: token.clone(),
                };
                if let Err(e) = odin_core::transport::write_windows_endpoint(&self.socket_path, &ep)
                {
                    let _ = ready_tx.send(Err(anyhow::anyhow!("{e}")));
                    return Err(e);
                }
                info!(
                    "Odin daemon listening on 127.0.0.1:{port} (endpoint {})",
                    self.socket_path.display()
                );
                (l, token)
            }
            Err(e) => {
                let _ = ready_tx.send(Err(anyhow::anyhow!("{e}")));
                return Err(e);
            }
        };

        let _ = ready_tx.send(Ok(()));

        // Background lease expiration sweeper
        let sweeper = self.clone();
        let mut sweep_rx = self.shutdown_tx.subscribe();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(15));
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        let mut st = sweeper.state.lock().await;
                        if st.prune_expired() {
                            let _ = st.save(&sweeper.state_file);
                            sweeper.bump_revision();
                        }
                    }
                    _ = sweep_rx.changed() => break,
                }
            }
        });

        // Background outbound TLS relay loop (active whenever `odin pair` has configured a relay)
        let relay_engine = self.clone();
        let relay_shutdown = self.shutdown_tx.subscribe();
        tokio::spawn(async move {
            crate::relay::run_relay_loop(relay_engine, relay_shutdown).await;
        });

        // Localhost-only auto-pair helper (127.0.0.1:47391) for zero-typing AI platform OAuth login
        let local_engine = self.clone();
        let local_shutdown = self.shutdown_tx.subscribe();
        tokio::spawn(async move {
            crate::local_pair::run_local_pair_server(local_engine, local_shutdown).await;
        });

        let mut shutdown_rx = self.shutdown_tx.subscribe();
        loop {
            tokio::select! {
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _)) => {
                            let engine = self.clone();
                            #[cfg(unix)]
                            tokio::spawn(async move {
                                let (r, w) = stream.into_split();
                                if let Err(e) = engine.handle_connection(r, w, None).await {
                                    warn!("IPC connection error: {e}");
                                }
                            });
                            #[cfg(windows)]
                            {
                                let tok = session_token.clone();
                                tokio::spawn(async move {
                                    let (r, w) = stream.into_split();
                                    if let Err(e) = engine.handle_connection(r, w, Some(tok)).await {
                                        warn!("IPC connection error: {e}");
                                    }
                                });
                            }
                        }
                        Err(e) => error!("socket accept error: {e}"),
                    }
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }

        let _ = std::fs::remove_file(&self.socket_path);
        info!("Odin daemon shut down cleanly");
        Ok(())
    }

    async fn handle_connection<R, W>(
        self: Arc<Self>,
        read_half: R,
        mut write_half: W,
        expected_token: Option<String>,
    ) -> Result<()>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut reader = BufReader::new(read_half).lines();

        if let Some(expected) = expected_token {
            let Some(auth_line) = reader.next_line().await? else {
                return Ok(());
            };
            let provided = auth_line.trim().strip_prefix("AUTH ").unwrap_or("");
            if provided != expected {
                send_frame(
                    &mut write_half,
                    &IpcResponse::Error {
                        message: "Unauthorized Odin IPC client".to_string(),
                    },
                )
                .await?;
                return Ok(());
            }
        }

        let Some(line) = reader.next_line().await? else {
            return Ok(());
        };
        let req: IpcRequest = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(e) => {
                send_frame(&mut write_half, &IpcResponse::Error {
                    message: format!("invalid IPC request: {e}"),
                })
                .await?;
                return Ok(());
            }
        };

        match req {
            IpcRequest::Ping => {
                send_frame(&mut write_half, &IpcResponse::Pong).await?;
            }
            IpcRequest::GetStatus => {
                match self.status().await {
                    Ok(status) => send_frame(&mut write_half, &IpcResponse::Status { status }).await?,
                    Err(e) => send_frame(&mut write_half, &IpcResponse::Error { message: e.to_string() }).await?,
                }
            }
            IpcRequest::SetFocus { path } => {
                match self.set_focus(path).await {
                    Ok(p) => send_frame(&mut write_half, &IpcResponse::Ok {
                        message: format!("Focused folder set to {}", p.display()),
                    }).await?,
                    Err(e) => send_frame(&mut write_half, &IpcResponse::Error { message: e.to_string() }).await?,
                }
            }
            IpcRequest::ClearFocus => {
                match self.clear_focus().await {
                    Ok(()) => send_frame(&mut write_half, &IpcResponse::Ok {
                        message: "Focused folder cleared".to_string(),
                    }).await?,
                    Err(e) => send_frame(&mut write_half, &IpcResponse::Error { message: e.to_string() }).await?,
                }
            }
            IpcRequest::AddLease { path, scope, minutes, command_prefix, note } => {
                match self.add_lease(path, scope, minutes, command_prefix, note).await {
                    Ok(lease) => send_frame(&mut write_half, &IpcResponse::LeaseAdded { lease }).await?,
                    Err(e) => send_frame(&mut write_half, &IpcResponse::Error { message: e.to_string() }).await?,
                }
            }
            IpcRequest::RevokeLease { id } => {
                match self.revoke_lease(&id).await {
                    Ok(true) => send_frame(&mut write_half, &IpcResponse::Ok {
                        message: format!("Revoked lease {id}"),
                    }).await?,
                    Ok(false) => send_frame(&mut write_half, &IpcResponse::Error {
                        message: format!("Lease '{id}' not found"),
                    }).await?,
                    Err(e) => send_frame(&mut write_half, &IpcResponse::Error { message: e.to_string() }).await?,
                }
            }
            IpcRequest::RevokeAll => {
                match self.revoke_all().await {
                    Ok(()) => send_frame(&mut write_half, &IpcResponse::Ok {
                        message: "Revoked all leases and cleared Focused Folder".to_string(),
                    }).await?,
                    Err(e) => send_frame(&mut write_half, &IpcResponse::Error { message: e.to_string() }).await?,
                }
            }
            IpcRequest::SetPaused { paused } => {
                match self.set_paused(paused).await {
                    Ok(()) => send_frame(&mut write_half, &IpcResponse::Ok {
                        message: if paused { "Odin paused".into() } else { "Odin resumed".into() },
                    }).await?,
                    Err(e) => send_frame(&mut write_half, &IpcResponse::Error { message: e.to_string() }).await?,
                }
            }
            IpcRequest::SetGuardrails { guardrails } => {
                match self.set_guardrails(guardrails).await {
                    Ok(()) => send_frame(&mut write_half, &IpcResponse::Ok {
                        message: "Guardrails updated".to_string(),
                    }).await?,
                    Err(e) => send_frame(&mut write_half, &IpcResponse::Error { message: e.to_string() }).await?,
                }
            }
            IpcRequest::AddVaultPath { path } => {
                match self.add_vault_path(path).await {
                    Ok(p) => send_frame(&mut write_half, &IpcResponse::Ok {
                        message: format!("Added to Odin Vault (hard-blocked): {}", p.display()),
                    }).await?,
                    Err(e) => send_frame(&mut write_half, &IpcResponse::Error { message: e.to_string() }).await?,
                }
            }
            IpcRequest::RemoveVaultPath { path } => {
                match self.remove_vault_path(path).await {
                    Ok(true) => send_frame(&mut write_half, &IpcResponse::Ok {
                        message: "Removed folder from custom Odin Vault".to_string(),
                    }).await?,
                    Ok(false) => send_frame(&mut write_half, &IpcResponse::Error {
                        message: "Path was not in custom Odin Vault".to_string(),
                    }).await?,
                    Err(e) => send_frame(&mut write_half, &IpcResponse::Error { message: e.to_string() }).await?,
                }
            }
            IpcRequest::UndoSnapshot { id } => {
                match self.undo_snapshot(id.as_deref()).await {
                    Ok(record) => send_frame(&mut write_half, &IpcResponse::UndoCompleted { record }).await?,
                    Err(e) => send_frame(&mut write_half, &IpcResponse::Error { message: e.to_string() }).await?,
                }
            }
            IpcRequest::ConfigureRelay { config } => {
                match self.configure_relay(config).await {
                    Ok(()) => send_frame(&mut write_half, &IpcResponse::Ok {
                        message: "Relay configured and connecting".to_string(),
                    }).await?,
                    Err(e) => send_frame(&mut write_half, &IpcResponse::Error { message: e.to_string() }).await?,
                }
            }
            IpcRequest::DisconnectRelay => {
                match self.disconnect_relay().await {
                    Ok(()) => send_frame(&mut write_half, &IpcResponse::Ok {
                        message: "Relay disconnected".to_string(),
                    }).await?,
                    Err(e) => send_frame(&mut write_half, &IpcResponse::Error { message: e.to_string() }).await?,
                }
            }
            IpcRequest::AddPairedClient { client } => {
                match self.add_paired_client(client).await {
                    Ok(()) => send_frame(&mut write_half, &IpcResponse::Ok {
                        message: "Paired client added".to_string(),
                    }).await?,
                    Err(e) => send_frame(&mut write_half, &IpcResponse::Error { message: e.to_string() }).await?,
                }
            }
            IpcRequest::UnpairClient { id } => {
                match self.unpair_client(id.as_deref()).await {
                    Ok(n) => send_frame(&mut write_half, &IpcResponse::Ok {
                        message: format!("Unpaired {n} device(s)"),
                    }).await?,
                    Err(e) => send_frame(&mut write_half, &IpcResponse::Error { message: e.to_string() }).await?,
                }
            }
            IpcRequest::LinkDevice { device } => {
                let alias = device.name.clone();
                match self.link_device(device).await {
                    Ok(()) => send_frame(&mut write_half, &IpcResponse::Ok {
                        message: format!("Linked remote Odin device '{alias}'"),
                    }).await?,
                    Err(e) => send_frame(&mut write_half, &IpcResponse::Error { message: e.to_string() }).await?,
                }
            }
            IpcRequest::UnlinkDevice { name } => {
                match self.unlink_device(name.as_deref()).await {
                    Ok(n) => send_frame(&mut write_half, &IpcResponse::Ok {
                        message: format!("Unlinked {n} device(s)"),
                    }).await?,
                    Err(e) => send_frame(&mut write_half, &IpcResponse::Error { message: e.to_string() }).await?,
                }
            }
            IpcRequest::RegisterPairingSecret { pairing_code, secret } => {
                self.register_pairing_secret(&pairing_code, secret).await;
                send_frame(&mut write_half, &IpcResponse::Ok {
                    message: "Pairing secret registered".to_string(),
                }).await?;
            }
            IpcRequest::ListPendingApprovals => {
                let requests = self.pending_approvals().await;
                send_frame(&mut write_half, &IpcResponse::PendingList { requests }).await?;
            }
            IpcRequest::GetPendingApproval { request_id } => {
                let pending = self.pending.lock().await;
                if let Some(entry) = pending.get(&request_id) {
                    send_frame(
                        &mut write_half,
                        &IpcResponse::PendingApproval {
                            request: entry.request.clone(),
                        },
                    )
                    .await?;
                } else {
                    send_frame(
                        &mut write_half,
                        &IpcResponse::Error {
                            message: format!("Approval request '{request_id}' not found or expired"),
                        },
                    )
                    .await?;
                }
            }
            IpcRequest::SubmitDecision { request_id, decision } => {
                if self.submit_approval_decision(&request_id, decision).await {
                    send_frame(&mut write_half, &IpcResponse::DecisionAccepted).await?;
                } else {
                    send_frame(
                        &mut write_half,
                        &IpcResponse::Error {
                            message: format!("Approval request '{request_id}' already completed or expired"),
                        },
                    )
                    .await?;
                }
            }
            IpcRequest::Shutdown => {
                send_frame(
                    &mut write_half,
                    &IpcResponse::Ok {
                        message: "Odin shutting down".to_string(),
                    },
                )
                .await?;
                self.request_shutdown();
            }
            IpcRequest::ToolCall { tool, arguments } => {
                let (content, is_error) = self
                    .execute_tool(&tool, arguments, &mut write_half)
                    .await;
                send_frame(&mut write_half, &IpcResponse::ToolResult { content, is_error }).await?;
            }
        }

        Ok(())
    }

    async fn request_user_approval<W: AsyncWrite + Unpin>(
        &self,
        approval: ApprovalRequest,
        writer: &mut W,
    ) -> Result<ApprovalDecision> {
        let req_id = approval.request_id.clone();
        let (tx, mut rx) = oneshot::channel();

        let risk_for_sound = approval.risk;
        {
            let mut pending = self.pending.lock().await;
            pending.insert(
                req_id.clone(),
                PendingEntry {
                    request: approval,
                    responder: Some(tx),
                },
            );
        }
        self.bump_revision();

        // Subtle optional OS sound cue when an Ask-First card pops up
        if self.spawn_cards && self.state.lock().await.guardrails.sound_cues {
            play_subtle_cue(risk_for_sound);
        }

        // Spawn the compact floating card process (detached, zero terminal window)
        if self.spawn_cards {
            if let Ok(exe) = std::env::current_exe() {
                let mut cmd = std::process::Command::new(exe);
                cmd.arg("card")
                    .arg("--socket")
                    .arg(&self.socket_path)
                    .arg("--request-id")
                    .arg(&req_id)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                #[cfg(windows)]
                {
                    use std::os::windows::process::CommandExt;
                    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                    cmd.creation_flags(CREATE_NO_WINDOW);
                }
                if let Err(e) = cmd.spawn() {
                    warn!("failed to spawn Odin floating card: {e}");
                }
            }
        }

        let deadline = tokio::time::Instant::now() + Duration::from_secs(APPROVAL_TIMEOUT_SECS);
        let mut heartbeat = tokio::time::interval(Duration::from_secs(4));

        loop {
            tokio::select! {
                res = &mut rx => {
                    return match res {
                        Ok(decision) => Ok(decision),
                        Err(_) => Ok(ApprovalDecision::Deny {
                            reason: Some("Approval channel closed".to_string()),
                        }),
                    };
                }
                _ = heartbeat.tick() => {
                    let _ = send_frame(writer, &IpcResponse::Progress {
                        message: "Waiting for user decision on Odin floating card…".to_string(),
                    }).await;
                }
                _ = tokio::time::sleep_until(deadline) => {
                    self.pending.lock().await.remove(&req_id);
                    self.bump_revision();
                    return Ok(ApprovalDecision::Deny {
                        reason: Some("Timed out waiting for user approval".to_string()),
                    });
                }
            }
        }
    }

    async fn authorize_action<W: AsyncWrite + Unpin>(
        &self,
        tool: &str,
        action: ActionKind,
        resolved_path: &Path,
        command: Option<&str>,
        preview: Option<String>,
        writer: &mut W,
    ) -> Result<(), String> {
        let decision = {
            let mut st = self.state.lock().await;
            if st.prune_expired() {
                let _ = st.save(&self.state_file);
                self.bump_revision();
            }
            evaluate(&st, resolved_path, action, command)
        };

        match decision {
            PolicyDecision::Allow { reason } => {
                self.record_activity(
                    tool,
                    action,
                    &resolved_path.display().to_string(),
                    "allowed",
                    &reason,
                )
                .await;
                Ok(())
            }
            PolicyDecision::Deny { reason } => {
                self.record_activity(
                    tool,
                    action,
                    &resolved_path.display().to_string(),
                    "denied",
                    &reason,
                )
                .await;
                Err(format!("Blocked by Odin: {reason}"))
            }
            PolicyDecision::AskFirst { risk, reason } => {
                let req = ApprovalRequest {
                    request_id: Uuid::new_v4().to_string()[..8].to_string(),
                    action,
                    risk,
                    title: format!("{} — {}", action.label(), resolved_path.display()),
                    reason: reason.clone(),
                    target_path: resolved_path.to_path_buf(),
                    suggested_folder: suggested_folder_for(resolved_path),
                    command: command.map(str::to_string),
                    preview,
                    allow_redacted_option: false,
                    created_at: Utc::now(),
                };

                let user_choice = match self.request_user_approval(req, writer).await {
                    Ok(c) => c,
                    Err(e) => return Err(format!("Odin approval failed: {e}")),
                };

                match user_choice {
                    ApprovalDecision::AllowOnce | ApprovalDecision::AllowRedactedOnce => {
                        self.record_activity(
                            tool,
                            action,
                            &resolved_path.display().to_string(),
                            "approved_once",
                            &reason,
                        )
                        .await;
                        Ok(())
                    }
                    ApprovalDecision::AllowLease {
                        minutes,
                        scope,
                        folder,
                    } => {
                        let scope_path = folder.unwrap_or_else(|| suggested_folder_for(resolved_path));
                        let _ = self
                            .add_lease(scope_path.clone(), scope, minutes, None, Some(reason.clone()))
                            .await;
                        self.record_activity(
                            tool,
                            action,
                            &resolved_path.display().to_string(),
                            &format!("leased_{minutes}m"),
                            &format!("Granted {} on {}", scope.label(), scope_path.display()),
                        )
                        .await;
                        Ok(())
                    }
                    ApprovalDecision::FocusFolder { path } => {
                        let _ = self.set_focus(path.clone()).await;
                        self.record_activity(
                            tool,
                            action,
                            &resolved_path.display().to_string(),
                            "focused_folder",
                            &format!("Focused {}", path.display()),
                        )
                        .await;
                        Ok(())
                    }
                    ApprovalDecision::Deny { reason: user_note } => {
                        let msg = match user_note {
                            Some(note) if !note.trim().is_empty() => {
                                format!("Denied by user in Odin: {note}")
                            }
                            _ => "Denied by user in Odin.".to_string(),
                        };
                        self.record_activity(
                            tool,
                            action,
                            &resolved_path.display().to_string(),
                            "denied_by_user",
                            &msg,
                        )
                        .await;
                        Err(msg)
                    }
                }
            }
        }
    }

    async fn base_dir(&self) -> Option<PathBuf> {
        self.state.lock().await.focused_folder.clone()
    }

    async fn execute_tool<W: AsyncWrite + Unpin>(
        &self,
        tool: &str,
        arguments: Value,
        writer: &mut W,
    ) -> (String, bool) {
        // Multi-device routing (`device: "linux"` etc. linked via `odin link`)
        if let Some(target_device) = arguments
            .get("device")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|d| !d.is_empty() && !d.eq_ignore_ascii_case("local"))
        {
            let Some(peer) = self.find_linked_device(target_device).await else {
                return (
                    format!(
                        "Unknown linked device '{target_device}'. Run `odin devices` to see linked devices or `odin link <CODE> --name {target_device}`."
                    ),
                    true,
                );
            };
            let _ = send_frame(
                writer,
                &IpcResponse::Progress {
                    message: format!("Routing `{tool}` to linked Odin device `{}`…", peer.name),
                },
            )
            .await;
            return match crate::relay::forward_tool_to_linked_device(&peer, tool, arguments).await {
                Ok(res) => res,
                Err(e) => (format!("Linked device '{}' error: {e}", peer.name), true),
            };
        }

        match tool {
            "odin_status" => {
                let Ok(status) = self.status().await else {
                    return ("Failed to read Odin status".to_string(), true);
                };
                let now = Utc::now();
                let focus = status
                    .state
                    .focused_folder
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "None (Ask-First active for all paths)".to_string());
                let leases: Vec<String> = status
                    .state
                    .leases
                    .iter()
                    .map(|l| {
                        format!(
                            "- [{}] {} ({}, {})",
                            l.id,
                            l.path_scope.display(),
                            l.scope.label(),
                            l.remaining_label(now)
                        )
                    })
                    .collect();
                let leases_str = if leases.is_empty() {
                    "None".to_string()
                } else {
                    leases.join("\n")
                };
                let linked: Vec<String> = status
                    .state
                    .linked_devices
                    .iter()
                    .map(|d| format!("- {} ({})", d.name, d.mcp_url))
                    .collect();
                let linked_str = if linked.is_empty() {
                    "None".to_string()
                } else {
                    linked.join("\n")
                };
                let text = format!(
                    "Odin v{}\nStatus: {}\nFocused Folder: {}\nActive Time-Based Leases:\n{}\nLinked Remote Devices (pass `device: \"<name>\"` on any tool):\n{}\nGuardrails: ask_on_delete={}, ask_on_shell={}, ask_on_sensitive_file={}, secret_leak_shield={}, sandbox_shell={}, sound_cues={}",
                    status.version,
                    if status.state.paused { "PAUSED" } else { "ACTIVE" },
                    focus,
                    leases_str,
                    linked_str,
                    status.state.guardrails.ask_on_delete,
                    status.state.guardrails.ask_on_shell,
                    status.state.guardrails.ask_on_sensitive_file,
                    status.state.guardrails.secret_leak_shield,
                    status.state.guardrails.sandbox_shell,
                    status.state.guardrails.sound_cues,
                );
                (text, false)
            }

            "read_file" => {
                let args: ReadFileArgs = match serde_json::from_value(arguments) {
                    Ok(a) => a,
                    Err(e) => return (format!("Invalid arguments for read_file: {e}"), true),
                };
                let base = self.base_dir().await;
                let resolved = match safe_resolve(&args.path, base.as_deref()) {
                    Ok(p) => p,
                    Err(e) => return (format!("Invalid path: {e}"), true),
                };
                if let Err(msg) = self
                    .authorize_action("read_file", ActionKind::Read, &resolved, None, None, writer)
                    .await
                {
                    return (msg, true);
                }
                let content = match odin_exec::read_file(&resolved, args.start_line, args.end_line) {
                    Ok(c) => c,
                    Err(e) => return (format!("read_file error: {e}"), true),
                };

                // Secret Leak Shield!
                let shield_on = self.state.lock().await.guardrails.secret_leak_shield;
                if shield_on {
                    let scan = secrets::scan_and_redact(&content);
                    if !scan.findings.is_empty() {
                        let summary: Vec<String> = scan
                            .findings
                            .iter()
                            .take(6)
                            .map(|f| format!("line {}: {} ({})", f.line, f.kind, f.preview))
                            .collect();
                        let req = ApprovalRequest {
                            request_id: Uuid::new_v4().to_string()[..8].to_string(),
                            action: ActionKind::Read,
                            risk: RiskLevel::High,
                            title: format!("Secret Leak Shield — {}", resolved.display()),
                            reason: format!(
                                "Detected {} secret(s) before sharing with AI",
                                scan.findings.len()
                            ),
                            target_path: resolved.clone(),
                            suggested_folder: suggested_folder_for(&resolved),
                            command: None,
                            preview: Some(summary.join("\n")),
                            allow_redacted_option: true,
                            created_at: Utc::now(),
                        };
                        match self.request_user_approval(req, writer).await {
                            Ok(ApprovalDecision::AllowRedactedOnce) => {
                                self.record_activity(
                                    "read_file",
                                    ActionKind::Read,
                                    &resolved.display().to_string(),
                                    "redacted_secrets",
                                    "Shared with secrets redacted",
                                )
                                .await;
                                return (scan.redacted_text, false);
                            }
                            Ok(ApprovalDecision::AllowOnce) => {
                                return (content, false);
                            }
                            Ok(ApprovalDecision::Deny { reason }) => {
                                let msg = reason.unwrap_or_else(|| {
                                    "Secret Leak Shield: user denied sharing file containing secrets.".to_string()
                                });
                                return (msg, true);
                            }
                            _ => {
                                return (scan.redacted_text, false);
                            }
                        }
                    }
                }

                (content, false)
            }

            "write_file" => {
                let args: WriteFileArgs = match serde_json::from_value(arguments) {
                    Ok(a) => a,
                    Err(e) => return (format!("Invalid arguments for write_file: {e}"), true),
                };
                let base = self.base_dir().await;
                let resolved = match safe_resolve(&args.path, base.as_deref()) {
                    Ok(p) => p,
                    Err(e) => return (format!("Invalid path: {e}"), true),
                };
                let preview = odin_exec::preview_write(&resolved, &args.content);
                if let Err(msg) = self
                    .authorize_action(
                        "write_file",
                        ActionKind::Write,
                        &resolved,
                        None,
                        Some(preview),
                        writer,
                    )
                    .await
                {
                    return (msg, true);
                }
                match odin_exec::write_file(&resolved, &args.content, &self.snapshots) {
                    Ok(msg) => {
                        self.bump_revision();
                        (msg, false)
                    }
                    Err(e) => (format!("write_file error: {e}"), true),
                }
            }

            "edit_file" => {
                let args: EditFileArgs = match serde_json::from_value(arguments) {
                    Ok(a) => a,
                    Err(e) => return (format!("Invalid arguments for edit_file: {e}"), true),
                };
                let base = self.base_dir().await;
                let resolved = match safe_resolve(&args.path, base.as_deref()) {
                    Ok(p) => p,
                    Err(e) => return (format!("Invalid path: {e}"), true),
                };
                let preview = odin_exec::preview_edit(
                    &resolved,
                    &args.old_text,
                    &args.new_text,
                    args.replace_all,
                )
                .ok();
                if let Err(msg) = self
                    .authorize_action(
                        "edit_file",
                        ActionKind::Edit,
                        &resolved,
                        None,
                        preview,
                        writer,
                    )
                    .await
                {
                    return (msg, true);
                }
                match odin_exec::edit_file(
                    &resolved,
                    &args.old_text,
                    &args.new_text,
                    args.replace_all,
                    &self.snapshots,
                ) {
                    Ok(msg) => {
                        self.bump_revision();
                        (msg, false)
                    }
                    Err(e) => (format!("edit_file error: {e}"), true),
                }
            }

            "delete_file" => {
                let raw_path = arguments
                    .get("path")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let base = self.base_dir().await;
                let resolved = match safe_resolve(raw_path, base.as_deref()) {
                    Ok(p) => p,
                    Err(e) => return (format!("Invalid path: {e}"), true),
                };
                if let Err(msg) = self
                    .authorize_action(
                        "delete_file",
                        ActionKind::Delete,
                        &resolved,
                        None,
                        Some(format!("Permanent delete (undo snapshot will be saved):\n- {}", resolved.display())),
                        writer,
                    )
                    .await
                {
                    return (msg, true);
                }
                match odin_exec::delete_file(&resolved, &self.snapshots) {
                    Ok(msg) => {
                        self.bump_revision();
                        (msg, false)
                    }
                    Err(e) => (format!("delete_file error: {e}"), true),
                }
            }

            "list_dir" => {
                let base = self.base_dir().await;
                let raw_path = arguments
                    .get("path")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .or_else(|| base.as_ref().map(|p| p.display().to_string()))
                    .unwrap_or_else(|| ".".to_string());
                let max_depth = arguments
                    .get("max_depth")
                    .and_then(Value::as_u64)
                    .unwrap_or(2) as usize;
                let resolved = match safe_resolve(&raw_path, base.as_deref()) {
                    Ok(p) => p,
                    Err(e) => return (format!("Invalid path: {e}"), true),
                };
                if let Err(msg) = self
                    .authorize_action("list_dir", ActionKind::List, &resolved, None, None, writer)
                    .await
                {
                    return (msg, true);
                }
                match odin_exec::list_dir(&resolved, max_depth) {
                    Ok(out) => (out, false),
                    Err(e) => (format!("list_dir error: {e}"), true),
                }
            }

            "search_files" => {
                let base = self.base_dir().await;
                let mut args_obj = arguments;
                if args_obj.get("path").is_none() {
                    if let Some(b) = &base {
                        if let Some(map) = args_obj.as_object_mut() {
                            map.insert("path".to_string(), Value::String(b.display().to_string()));
                        }
                    }
                }
                let args: SearchFilesArgs = match serde_json::from_value(args_obj) {
                    Ok(a) => a,
                    Err(e) => return (format!("Invalid arguments for search_files: {e}"), true),
                };
                let resolved = match safe_resolve(&args.path, base.as_deref()) {
                    Ok(p) => p,
                    Err(e) => return (format!("Invalid path: {e}"), true),
                };
                if let Err(msg) = self
                    .authorize_action(
                        "search_files",
                        ActionKind::Search,
                        &resolved,
                        None,
                        None,
                        writer,
                    )
                    .await
                {
                    return (msg, true);
                }
                let redact = self.state.lock().await.guardrails.secret_leak_shield;
                match odin_exec::search_files(&resolved, &args.query, args.regex, redact) {
                    Ok(out) => (out, false),
                    Err(e) => (format!("search_files error: {e}"), true),
                }
            }

            "run_command" => {
                let args: RunCommandArgs = match serde_json::from_value(arguments) {
                    Ok(a) => a,
                    Err(e) => return (format!("Invalid arguments for run_command: {e}"), true),
                };
                let base = self.base_dir().await;
                let cwd_raw = args
                    .cwd
                    .or_else(|| base.as_ref().map(|p| p.display().to_string()))
                    .unwrap_or_else(|| ".".to_string());
                let resolved_cwd = match safe_resolve(&cwd_raw, base.as_deref()) {
                    Ok(p) => p,
                    Err(e) => return (format!("Invalid cwd: {e}"), true),
                };
                if !resolved_cwd.is_dir() {
                    return (
                        format!("cwd is not an existing directory: {}", resolved_cwd.display()),
                        true,
                    );
                }

                if let Err(msg) = self
                    .authorize_action(
                        "run_command",
                        ActionKind::Shell,
                        &resolved_cwd,
                        Some(&args.command),
                        None,
                        writer,
                    )
                    .await
                {
                    return (msg, true);
                }

                let (use_sandbox, writable_root) = {
                    let st = self.state.lock().await;
                    let root = st
                        .focused_folder
                        .clone()
                        .unwrap_or_else(|| resolved_cwd.clone());
                    (st.guardrails.sandbox_shell, root)
                };

                match odin_exec::run_headless_command(
                    &args.command,
                    &resolved_cwd,
                    &writable_root,
                    args.timeout_secs.unwrap_or(30),
                    use_sandbox,
                )
                .await
                {
                    Ok(output) => {
                        let failed = output.exit_code != 0 || output.timed_out;
                        (output.format_for_mcp(), failed)
                    }
                    Err(e) => (format!("run_command error: {e}"), true),
                }
            }

            unknown => (format!("Unknown Odin tool: {unknown}"), true),
        }
    }
}

async fn is_daemon_responsive(socket_path: &Path) -> bool {
    let probe = async {
        let resp = odin_mcp::send_ipc_request(socket_path, &IpcRequest::Ping)
            .await
            .ok()?;
        matches!(resp, IpcResponse::Pong).then_some(())
    };
    tokio::time::timeout(Duration::from_millis(600), probe)
        .await
        .ok()
        .flatten()
        .is_some()
}

fn play_subtle_cue(risk: RiskLevel) {
    #[cfg(target_os = "macos")]
    {
        let sound = match risk {
            RiskLevel::Low | RiskLevel::Medium => "/System/Library/Sounds/Pop.aiff",
            RiskLevel::High | RiskLevel::Critical => "/System/Library/Sounds/Basso.aiff",
        };
        if Path::new(sound).exists() {
            let _ = std::process::Command::new("/usr/bin/afplay")
                .args(["-v", "0.35", sound])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
        }
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let ps = match risk {
            RiskLevel::Low | RiskLevel::Medium => "[System.Media.SystemSounds]::Asterisk.Play()",
            RiskLevel::High | RiskLevel::Critical => "[System.Media.SystemSounds]::Exclamation.Play()",
        };
        let _ = std::process::Command::new("powershell")
            .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", ps])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = risk;
    }
}

async fn send_frame<W: AsyncWrite + Unpin>(writer: &mut W, resp: &IpcResponse) -> Result<()> {
    let mut encoded = serde_json::to_string(resp)?;
    encoded.push('\n');
    writer.write_all(encoded.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}
