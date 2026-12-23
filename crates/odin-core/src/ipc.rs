use crate::policy::{
    ActionKind, ApprovalRequest, Guardrails, Lease, LeaseScope, LinkedDevice, PairedClient,
    PolicyState, RelayConfig,
};
use crate::snapshots::SnapshotRecord;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::PathBuf;

/// User decision submitted from an Ask-First floating card (or CLI).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ApprovalDecision {
    AllowOnce,
    AllowRedactedOnce,
    AllowLease {
        minutes: i64,
        scope: LeaseScope,
        #[serde(default)]
        folder: Option<PathBuf>,
    },
    FocusFolder {
        path: PathBuf,
    },
    Deny {
        #[serde(default)]
        reason: Option<String>,
    },
}

/// Recent audit/activity entry shown in the menu bar & status CLI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivityEntry {
    pub timestamp: DateTime<Utc>,
    pub tool: String,
    pub action: ActionKind,
    pub target: String,
    pub outcome: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub version: String,
    pub pid: u32,
    pub state: PolicyState,
    pub pending_approvals: usize,
    #[serde(default)]
    pub relay_connected: bool,
    pub recent_activity: Vec<ActivityEntry>,
    pub recent_snapshots: Vec<SnapshotRecord>,
}

/// Client -> Daemon request over the local Unix domain socket (newline-delimited JSON).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    /// Executed by `odin mcp`: invokes an Odin tool through the Policy Engine + Ask-First flow.
    ToolCall {
        tool: String,
        arguments: Value,
    },
    /// Executed by `odin card`: fetches details of a pending Ask-First card.
    GetPendingApproval {
        request_id: String,
    },
    /// Executed by `odin card`: delivers the user's click decision.
    SubmitDecision {
        request_id: String,
        decision: ApprovalDecision,
    },
    /// Management operations (menu bar tray & CLI).
    GetStatus,
    SetFocus {
        path: PathBuf,
    },
    ClearFocus,
    AddLease {
        path: PathBuf,
        scope: LeaseScope,
        minutes: i64,
        command_prefix: Option<String>,
        note: Option<String>,
    },
    RevokeLease {
        id: String,
    },
    RevokeAll,
    SetPaused {
        paused: bool,
    },
    SetGuardrails {
        guardrails: Guardrails,
    },
    AddVaultPath {
        path: PathBuf,
    },
    RemoveVaultPath {
        path: PathBuf,
    },
    UndoSnapshot {
        id: Option<String>,
    },
    ConfigureRelay {
        config: RelayConfig,
    },
    DisconnectRelay,
    AddPairedClient {
        client: PairedClient,
    },
    UnpairClient {
        id: Option<String>,
    },
    LinkDevice {
        device: LinkedDevice,
    },
    UnlinkDevice {
        name: Option<String>,
    },
    RegisterPairingSecret {
        pairing_code: String,
        secret: String,
    },
    ListPendingApprovals,
    Shutdown,
}

/// Daemon -> Client response frame over the local Unix domain socket.
/// For `ToolCall`, zero or more `Progress` frames may precede the final `ToolResult` or `Error`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcResponse {
    Pong,
    /// Heartbeat while waiting on the user to click an Ask-First card.
    Progress {
        message: String,
    },
    ToolResult {
        content: String,
        is_error: bool,
    },
    PendingApproval {
        request: ApprovalRequest,
    },
    PendingList {
        requests: Vec<ApprovalRequest>,
    },
    DecisionAccepted,
    Status {
        status: DaemonStatus,
    },
    LeaseAdded {
        lease: Lease,
    },
    UndoCompleted {
        record: SnapshotRecord,
    },
    Ok {
        message: String,
    },
    Error {
        message: String,
    },
}
