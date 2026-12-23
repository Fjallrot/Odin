use crate::path_guard::{VaultStatus, classify_vault, is_within};
use anyhow::{Context, Result};
use chrono::{DateTime, Duration, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    Read,
    List,
    Search,
    Write,
    Edit,
    Delete,
    Shell,
    Pair,
}

impl ActionKind {
    pub fn label(&self) -> &'static str {
        match self {
            ActionKind::Read => "Read file",
            ActionKind::List => "List directory",
            ActionKind::Search => "Search files",
            ActionKind::Write => "Write file",
            ActionKind::Edit => "Edit file",
            ActionKind::Delete => "Delete file",
            ActionKind::Shell => "Run command",
            ActionKind::Pair => "Pair remote device",
        }
    }

    pub fn is_read_only(&self) -> bool {
        matches!(self, ActionKind::Read | ActionKind::List | ActionKind::Search)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

impl RiskLevel {
    pub fn label(&self) -> &'static str {
        match self {
            RiskLevel::Low => "LOW",
            RiskLevel::Medium => "MODERATE",
            RiskLevel::High => "HIGH",
            RiskLevel::Critical => "CRITICAL",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseScope {
    ReadOnly,
    ReadWrite,
    FullNoShell,
    ShellOnly,
    All,
}

impl LeaseScope {
    pub fn permits(&self, action: ActionKind) -> bool {
        match self {
            LeaseScope::ReadOnly => action.is_read_only(),
            LeaseScope::ReadWrite => {
                action.is_read_only() || matches!(action, ActionKind::Write | ActionKind::Edit)
            }
            LeaseScope::FullNoShell => !matches!(action, ActionKind::Shell),
            LeaseScope::ShellOnly => matches!(action, ActionKind::Shell),
            LeaseScope::All => true,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            LeaseScope::ReadOnly => "read-only",
            LeaseScope::ReadWrite => "read & edit",
            LeaseScope::FullNoShell => "files (incl. delete)",
            LeaseScope::ShellOnly => "commands",
            LeaseScope::All => "full access",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Lease {
    pub id: String,
    pub path_scope: PathBuf,
    pub scope: LeaseScope,
    #[serde(default)]
    pub command_prefix: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    #[serde(default)]
    pub note: Option<String>,
}

impl Lease {
    pub fn new(
        path_scope: PathBuf,
        scope: LeaseScope,
        minutes: i64,
        command_prefix: Option<String>,
        note: Option<String>,
    ) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4().to_string()[..8].to_string(),
            path_scope,
            scope,
            command_prefix,
            created_at: now,
            expires_at: now + Duration::minutes(minutes.max(1)),
            note,
        }
    }

    pub fn is_active(&self, now: DateTime<Utc>) -> bool {
        self.expires_at > now
    }

    pub fn remaining_label(&self, now: DateTime<Utc>) -> String {
        let secs = (self.expires_at - now).num_seconds();
        if secs <= 0 {
            return "expired".to_string();
        }
        if secs < 60 {
            return format!("{secs}s left");
        }
        let mins = (secs + 59) / 60;
        if mins < 60 {
            format!("{mins}m left")
        } else {
            let hrs = mins / 60;
            let rem = mins % 60;
            if rem == 0 {
                format!("{hrs}h left")
            } else {
                format!("{hrs}h {rem}m left")
            }
        }
    }

    pub fn matches(&self, target_path: &Path, action: ActionKind, command: Option<&str>, now: DateTime<Utc>) -> bool {
        if !self.is_active(now) {
            return false;
        }
        if !self.scope.permits(action) {
            return false;
        }
        if !is_within(target_path, &self.path_scope) {
            return false;
        }
        if let Some(prefix) = &self.command_prefix {
            match command {
                Some(cmd) => {
                    let trimmed = cmd.trim();
                    if !trimmed.starts_with(prefix.as_str()) {
                        return false;
                    }
                }
                None => return false,
            }
        }
        true
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Guardrails {
    /// Ask before deleting files even inside the Focused Folder.
    pub ask_on_delete: bool,
    /// Ask before running shell commands unless covered by a shell lease.
    pub ask_on_shell: bool,
    /// Ask before touching sensitive files (.env, .pem, .git/hooks) even in Focused Folder.
    pub ask_on_sensitive_file: bool,
    /// Scan read_file output for API keys/private keys and prompt/redact.
    pub secret_leak_shield: bool,
    /// Wrap shell commands in macOS sandbox-exec restricting writes to Focused Folder + /tmp.
    pub sandbox_shell: bool,
    /// Play a subtle native OS sound cue when a floating Ask-First card appears.
    #[serde(default = "default_true")]
    pub sound_cues: bool,
}

fn default_true() -> bool {
    true
}

impl Default for Guardrails {
    fn default() -> Self {
        Self {
            ask_on_delete: true,
            ask_on_shell: true,
            ask_on_sensitive_file: true,
            secret_leak_shield: true,
            sandbox_shell: true,
            sound_cues: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairedClient {
    pub id: String,
    pub name: String,
    /// SHA-256 hex digest of the client's bearer token (plaintext is never persisted).
    pub token_hash: String,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub read_only: bool,
    /// Optional 256-bit AES-GCM E2EE key (Base64) derived via ECDH P-256 + HKDF-SHA-256.
    /// Never leaves the user's own devices; Cloudflare Relay only sees opaque ciphertext.
    #[serde(default)]
    pub e2ee_key_b64: Option<String>,
}

impl PairedClient {
    pub fn is_active(&self, now: DateTime<Utc>) -> bool {
        match self.expires_at {
            Some(exp) => exp > now,
            None => true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayConfig {
    pub relay_url: String,
    pub device_id: String,
    pub device_token: String,
}

/// Another user-owned computer running Odin linked via `odin link`.
/// Allows local AI tools to pass `device: "<name>"` and securely route calls over HTTPS.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkedDevice {
    pub name: String,
    pub mcp_url: String,
    pub client_id: String,
    pub client_token: String,
    pub linked_at: DateTime<Utc>,
    /// Optional 256-bit AES-GCM E2EE key (Base64) shared directly with the remote Odin machine.
    #[serde(default)]
    pub e2ee_key_b64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyState {
    pub focused_folder: Option<PathBuf>,
    pub leases: Vec<Lease>,
    pub guardrails: Guardrails,
    pub paused: bool,
    #[serde(default)]
    pub relay: Option<RelayConfig>,
    #[serde(default)]
    pub paired_clients: Vec<PairedClient>,
    #[serde(default)]
    pub linked_devices: Vec<LinkedDevice>,
    /// User-added folders hard-blocked from AI access (even inside a Focused Folder or Lease).
    #[serde(default)]
    pub custom_vault_paths: Vec<PathBuf>,
}

impl Default for PolicyState {
    fn default() -> Self {
        Self {
            focused_folder: None,
            leases: Vec::new(),
            guardrails: Guardrails::default(),
            paused: false,
            relay: None,
            paired_clients: Vec::new(),
            linked_devices: Vec::new(),
            custom_vault_paths: Vec::new(),
        }
    }
}

impl PolicyState {
    pub fn load_or_default(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed reading policy state from {}", path.display()))?;
        let mut state: Self = serde_json::from_str(&raw).unwrap_or_default();
        state.prune_expired();
        Ok(state)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            crate::ensure_private_dir(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        let payload = serde_json::to_string_pretty(self)?;
        fs::write(&tmp, payload)?;
        crate::set_private_file_perms(&tmp)?;
        fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn prune_expired(&mut self) -> bool {
        let now = Utc::now();
        let before_leases = self.leases.len();
        let before_clients = self.paired_clients.len();
        self.leases.retain(|l| l.is_active(now));
        self.paired_clients.retain(|c| c.is_active(now));
        self.leases.len() != before_leases || self.paired_clients.len() != before_clients
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub request_id: String,
    pub action: ActionKind,
    pub risk: RiskLevel,
    pub title: String,
    pub reason: String,
    pub target_path: PathBuf,
    pub suggested_folder: PathBuf,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub preview: Option<String>,
    /// True if this prompt is specifically about Secret Leak Shield on read.
    #[serde(default)]
    pub allow_redacted_option: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub enum PolicyDecision {
    Allow { reason: String },
    AskFirst { risk: RiskLevel, reason: String },
    Deny { reason: String },
}

/// Evaluates whether an AI tool call should be auto-allowed, denied, or trigger an Ask-First card.
pub fn evaluate(
    state: &PolicyState,
    resolved_path: &Path,
    action: ActionKind,
    command: Option<&str>,
) -> PolicyDecision {
    if state.paused {
        return PolicyDecision::Deny {
            reason: "Odin is paused by the user. Unpause from the menu bar to allow AI actions."
                .to_string(),
        };
    }

    // 1. Vault Hard-Block check (NEVER allowed — user custom Vault + built-in Vault)
    for vault_path in &state.custom_vault_paths {
        if is_within(resolved_path, vault_path) {
            return PolicyDecision::Deny {
                reason: format!(
                    "Hard-blocked by your Odin Vault: {} is protected",
                    vault_path.display()
                ),
            };
        }
    }
    match classify_vault(resolved_path) {
        VaultStatus::HardBlocked(reason) => {
            return PolicyDecision::Deny { reason };
        }
        VaultStatus::SensitiveFile(reason) if state.guardrails.ask_on_sensitive_file => {
            return PolicyDecision::AskFirst {
                risk: RiskLevel::High,
                reason: format!("Sensitive file: {reason}"),
            };
        }
        _ => {}
    }

    // 2. Shell command risk inspection
    if action == ActionKind::Shell {
        if let Some(cmd) = command {
            if let Some((risk, danger_reason)) = classify_shell_danger(cmd) {
                if risk == RiskLevel::Critical {
                    return PolicyDecision::AskFirst {
                        risk: RiskLevel::Critical,
                        reason: format!("Dangerous command: {danger_reason}"),
                    };
                }
                if risk == RiskLevel::High {
                    return PolicyDecision::AskFirst {
                        risk: RiskLevel::High,
                        reason: format!("Questionable command: {danger_reason}"),
                    };
                }
            }
        }
    }

    let now = Utc::now();

    // 3. Check Focused Folder
    if let Some(focus) = &state.focused_folder {
        if is_within(resolved_path, focus) {
            match action {
                ActionKind::Delete if state.guardrails.ask_on_delete => {
                    // Check if a lease explicitly authorizes delete
                    if state
                        .leases
                        .iter()
                        .any(|l| l.matches(resolved_path, action, command, now))
                    {
                        return PolicyDecision::Allow {
                            reason: "Authorized by active time-based lease".to_string(),
                        };
                    }
                    return PolicyDecision::AskFirst {
                        risk: RiskLevel::High,
                        reason: "Deleting a file (Ask-on-Delete guardrail is active)".to_string(),
                    };
                }
                ActionKind::Shell if state.guardrails.ask_on_shell => {
                    if state
                        .leases
                        .iter()
                        .any(|l| l.matches(resolved_path, action, command, now))
                    {
                        return PolicyDecision::Allow {
                            reason: "Authorized by active shell lease".to_string(),
                        };
                    }
                    return PolicyDecision::AskFirst {
                        risk: RiskLevel::Medium,
                        reason: "Running a background command in Focused Folder".to_string(),
                    };
                }
                _ => {
                    return PolicyDecision::Allow {
                        reason: format!("Inside Focused Folder ({})", focus.display()),
                    };
                }
            }
        }
    }

    // 4. Check Active Time-Based Leases
    if let Some(lease) = state
        .leases
        .iter()
        .find(|l| l.matches(resolved_path, action, command, now))
    {
        return PolicyDecision::Allow {
            reason: format!(
                "Authorized by lease {} ({})",
                lease.id,
                lease.remaining_label(now)
            ),
        };
    }

    // 5. Outside Focused Folder and no covering lease -> Ask-First!
    let risk = match action {
        ActionKind::Read | ActionKind::List | ActionKind::Search => RiskLevel::Low,
        ActionKind::Write | ActionKind::Edit => RiskLevel::Medium,
        ActionKind::Delete | ActionKind::Shell | ActionKind::Pair => RiskLevel::High,
    };

    let reason = if state.focused_folder.is_some() {
        format!("Outside your Focused Folder ({})", action.label())
    } else {
        format!("No Focused Folder set ({})", action.label())
    };

    PolicyDecision::AskFirst { risk, reason }
}

/// Inspects a shell command string for potentially destructive, privileged, or exfiltration patterns.
pub fn classify_shell_danger(cmd: &str) -> Option<(RiskLevel, String)> {
    static PATTERNS: OnceLock<Vec<(RiskLevel, &'static str, Regex)>> = OnceLock::new();
    let list = PATTERNS.get_or_init(|| {
        let raw: &[(RiskLevel, &str, &str)] = &[
            (RiskLevel::Critical, "Privilege escalation (sudo/su)", r"(?i)(^|[;&|]\s*)(sudo|su|doas)\b"),
            (RiskLevel::Critical, "Recursive force delete (rm -rf)", r"(?i)\brm\s+(-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|-r\s+-f|-f\s+-r)\b"),
            (RiskLevel::Critical, "Piped remote script execution", r"(?i)\b(curl|wget)\b[^|]*\|\s*(sh|bash|zsh|python|perl|ruby)\b"),
            (RiskLevel::Critical, "Raw disk / partition command", r"(?i)\b(dd\s+if=|mkfs|diskutil\s+erase|fdisk|parted)\b"),
            (RiskLevel::Critical, "System shutdown / reboot", r"(?i)\b(shutdown|reboot|halt|poweroff)\b"),
            (RiskLevel::Critical, "System service / LaunchAgent modification", r"(?i)\b(launchctl|systemctl)\b"),
            (RiskLevel::High, "Force git push or hard reset", r"(?i)\bgit\s+(push\s+.*(--force|-f\b)|reset\s+--hard)\b"),
            (RiskLevel::High, "Permission or ownership change (chmod/chown)", r"(?i)\b(chmod|chown)\b"),
            (RiskLevel::High, "Network transfer or remote shell", r"(?i)\b(curl|wget|ssh|scp|rsync|nc|ncat|netcat)\b"),
            (RiskLevel::High, "AppleScript / GUI automation (osascript)", r"(?i)\bosascript\b"),
            (RiskLevel::High, "File deletion (rm/unlink)", r"(?i)(^|[;&|]\s*)(rm|unlink)\b"),
        ];
        raw.iter()
            .filter_map(|(risk, desc, pat)| {
                Regex::new(pat).ok().map(|re| (*risk, *desc, re))
            })
            .collect()
    });

    for (risk, desc, re) in list {
        if re.is_match(cmd) {
            return Some((*risk, (*desc).to_string()));
        }
    }
    None
}

/// Suggests a sensible folder to focus or lease for a given target path.
pub fn suggested_folder_for(target: &Path) -> PathBuf {
    if target.is_dir() {
        target.to_path_buf()
    } else {
        target
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| target.to_path_buf())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn focused_folder_allows_normal_edits_but_asks_on_delete_and_outside() {
        let mut state = PolicyState::default();
        state.focused_folder = Some(PathBuf::from("/tmp/odin-project"));

        let inside_edit = evaluate(
            &state,
            Path::new("/tmp/odin-project/src/main.rs"),
            ActionKind::Edit,
            None,
        );
        assert!(matches!(inside_edit, PolicyDecision::Allow { .. }));

        let inside_delete = evaluate(
            &state,
            Path::new("/tmp/odin-project/src/old.rs"),
            ActionKind::Delete,
            None,
        );
        assert!(matches!(
            inside_delete,
            PolicyDecision::AskFirst {
                risk: RiskLevel::High,
                ..
            }
        ));

        let outside_read = evaluate(
            &state,
            Path::new("/tmp/other-project/notes.txt"),
            ActionKind::Read,
            None,
        );
        assert!(matches!(
            outside_read,
            PolicyDecision::AskFirst {
                risk: RiskLevel::Low,
                ..
            }
        ));
    }

    #[test]
    fn time_based_lease_grants_and_expires() {
        let mut state = PolicyState::default();
        let active_lease = Lease::new(
            PathBuf::from("/tmp/downloads"),
            LeaseScope::ReadWrite,
            15,
            None,
            None,
        );
        state.leases.push(active_lease);

        let dec = evaluate(
            &state,
            Path::new("/tmp/downloads/report.md"),
            ActionKind::Write,
            None,
        );
        assert!(matches!(dec, PolicyDecision::Allow { .. }));

        // Expired lease should revert to AskFirst
        state.leases[0].expires_at = Utc::now() - Duration::seconds(5);
        let dec2 = evaluate(
            &state,
            Path::new("/tmp/downloads/report.md"),
            ActionKind::Write,
            None,
        );
        assert!(matches!(dec2, PolicyDecision::AskFirst { .. }));
    }

    #[test]
    fn critical_commands_always_ask_even_with_lease() {
        let mut state = PolicyState::default();
        state.focused_folder = Some(PathBuf::from("/tmp/proj"));
        state.guardrails.ask_on_shell = false;

        let dec = evaluate(
            &state,
            Path::new("/tmp/proj"),
            ActionKind::Shell,
            Some("rm -rf /tmp/proj"),
        );
        assert!(matches!(
            dec,
            PolicyDecision::AskFirst {
                risk: RiskLevel::Critical,
                ..
            }
        ));
    }

    #[test]
    fn custom_vault_hard_blocks_even_inside_focused_folder() {
        let mut state = PolicyState::default();
        state.focused_folder = Some(PathBuf::from("/tmp/workspace"));
        state.custom_vault_paths.push(PathBuf::from("/tmp/workspace/taxes"));

        let blocked = evaluate(
            &state,
            Path::new("/tmp/workspace/taxes/2026.pdf"),
            ActionKind::Read,
            None,
        );
        assert!(matches!(blocked, PolicyDecision::Deny { .. }));

        let allowed = evaluate(
            &state,
            Path::new("/tmp/workspace/src/main.rs"),
            ActionKind::Read,
            None,
        );
        assert!(matches!(allowed, PolicyDecision::Allow { .. }));
    }
}
