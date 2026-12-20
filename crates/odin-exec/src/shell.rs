use anyhow::{Context, Result};
use serde::Deserialize;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

const MAX_OUTPUT_CHARS: usize = 24_000;

#[derive(Debug, Clone, Deserialize)]
pub struct RunCommandArgs {
    pub command: String,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct CommandOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    pub sandboxed: bool,
}

impl CommandOutput {
    pub fn format_for_mcp(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "exit_code: {}{}{}\n",
            self.exit_code,
            if self.sandboxed { " (sandboxed)" } else { "" },
            if self.timed_out { " [TIMED OUT]" } else { "" }
        ));
        if !self.stdout.is_empty() {
            out.push_str("--- stdout ---\n");
            out.push_str(&self.stdout);
            if !self.stdout.ends_with('\n') {
                out.push('\n');
            }
        }
        if !self.stderr.is_empty() {
            out.push_str("--- stderr ---\n");
            out.push_str(&self.stderr);
            if !self.stderr.ends_with('\n') {
                out.push('\n');
            }
        }
        out
    }
}

/// Runs a shell command completely headlessly (no terminal window ever opens).
/// On macOS, when `use_os_sandbox` is enabled, wraps the command in `sandbox-exec`
/// so writes are kernel-enforced to `writable_root` + `/tmp` and sensitive user vaults
/// (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/Library/Keychains`, etc.) are denied even at OS level.
pub async fn run_headless_command(
    command: &str,
    cwd: &Path,
    writable_root: &Path,
    timeout_secs: u64,
    use_os_sandbox: bool,
) -> Result<CommandOutput> {
    let clamped_timeout = timeout_secs.clamp(1, 120);

    #[cfg(target_os = "macos")]
    let (mut cmd, sandboxed) = if use_os_sandbox && Path::new("/usr/bin/sandbox-exec").exists() {
        let profile = build_macos_seatbelt_profile(writable_root);
        let mut c = Command::new("/usr/bin/sandbox-exec");
        c.arg("-p").arg(profile).arg("/bin/sh").arg("-c").arg(command);
        (c, true)
    } else {
        let mut c = Command::new("/bin/sh");
        c.arg("-c").arg(command);
        (c, false)
    };

    #[cfg(all(unix, not(target_os = "macos")))]
    let (mut cmd, sandboxed) = if use_os_sandbox && Path::new("/usr/bin/bwrap").exists() {
        let mut c = Command::new("/usr/bin/bwrap");
        c.args(["--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp"])
            .arg("--bind")
            .arg(writable_root)
            .arg(writable_root)
            .args(["--unshare-ipc", "--unshare-uts", "--die-with-parent"]);
        // Hide sensitive vault directories inside the Linux mount namespace
        if let Some(home) = dirs_home() {
            for rel in [".ssh", ".gnupg", ".aws", ".kube"] {
                let p = home.join(rel);
                if p.is_dir() {
                    c.arg("--tmpfs").arg(p);
                }
            }
        }
        c.args(["--", "/bin/sh", "-c", command]);
        (c, true)
    } else {
        let _ = (writable_root, use_os_sandbox);
        let mut c = Command::new("/bin/sh");
        c.arg("-c").arg(command);
        (c, false)
    };

    #[cfg(windows)]
    let (mut cmd, sandboxed) = {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let _ = (writable_root, use_os_sandbox);
        let mut c = Command::new("cmd");
        c.args(["/C", command]).creation_flags(CREATE_NO_WINDOW);
        (c, false)
    };

    cmd.current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn headless command in {}", cwd.display()))?;

    match tokio::time::timeout(Duration::from_secs(clamped_timeout), child.wait_with_output()).await {
        Ok(Ok(output)) => {
            let exit_code = output.status.code().unwrap_or(-1);
            let stdout = truncate_output(String::from_utf8_lossy(&output.stdout).into_owned());
            let stderr = truncate_output(String::from_utf8_lossy(&output.stderr).into_owned());
            Ok(CommandOutput {
                exit_code,
                stdout,
                stderr,
                timed_out: false,
                sandboxed,
            })
        }
        Ok(Err(e)) => Err(e.into()),
        Err(_) => Ok(CommandOutput {
            exit_code: -1,
            stdout: String::new(),
            stderr: format!("Command exceeded timeout of {clamped_timeout}s and was terminated."),
            timed_out: true,
            sandboxed,
        }),
    }
}

fn truncate_output(mut s: String) -> String {
    if s.len() > MAX_OUTPUT_CHARS {
        s.truncate(MAX_OUTPUT_CHARS);
        s.push_str("\n… [output truncated by Odin]");
    }
    s
}

#[cfg(target_os = "macos")]
fn escape_sb_path(p: &Path) -> String {
    p.to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

#[cfg(target_os = "macos")]
fn build_macos_seatbelt_profile(writable_root: &Path) -> String {
    let root = escape_sb_path(writable_root);
    let mut deny_reads = String::new();

    if let Some(home) = dirs_home() {
        let protected = [
            ".ssh",
            ".gnupg",
            ".aws",
            ".kube",
            ".netrc",
            "Library/Keychains",
            "Library/Cookies",
            "Library/Application Support/Google/Chrome",
            "Library/Application Support/Firefox",
            "Library/Safari",
        ];
        for rel in protected {
            let full = escape_sb_path(&home.join(rel));
            deny_reads.push_str(&format!("(deny file-read* (subpath \"{full}\"))\n"));
        }
    }

    // Also protect Odin's own data directory from subprocess tampering
    if let Ok(odin_dir) = odin_core::data_dir() {
        let odin_esc = escape_sb_path(&odin_dir);
        deny_reads.push_str(&format!(
            "(deny file-read* file-write* (subpath \"{odin_esc}\"))\n"
        ));
    }

    format!(
        r#"(version 1)
(allow default)
(deny file-write*)
(allow file-write*
    (subpath "{root}")
    (subpath "/tmp")
    (subpath "/private/tmp")
    (subpath "/private/var/folders")
    (literal "/dev/null")
    (literal "/dev/tty")
    (literal "/dev/dtracehelper"))
{deny_reads}"#
    )
}

#[cfg(unix)]
fn dirs_home() -> Option<std::path::PathBuf> {
    std::env::var_os("HOME").map(std::path::PathBuf::from)
}
