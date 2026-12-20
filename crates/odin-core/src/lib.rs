pub mod crypto;
pub mod ipc;
pub mod path_guard;
pub mod policy;
pub mod qr;
pub mod secrets;
pub mod snapshots;
pub mod transport;

use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

/// Ensure a directory exists with owner-only (`0700`) permissions on Unix.
pub fn ensure_private_dir(path: &Path) -> Result<()> {
    if !path.exists() {
        fs::create_dir_all(path)
            .with_context(|| format!("failed to create directory {}", path.display()))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o700);
        fs::set_permissions(path, perms)
            .with_context(|| format!("failed to set 0700 permissions on {}", path.display()))?;
    }
    Ok(())
}

/// Set owner-only (`0600`) permissions on a file or socket on Unix.
pub fn set_private_file_perms(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o600);
        fs::set_permissions(path, perms)
            .with_context(|| format!("failed to set 0600 permissions on {}", path.display()))?;
    }
    Ok(())
}

/// Base directory for Odin persistent data (state, snapshots, audit log).
/// Override with `ODIN_DATA_DIR` if desired.
pub fn data_dir() -> Result<PathBuf> {
    if let Some(custom) = std::env::var_os("ODIN_DATA_DIR") {
        let dir = PathBuf::from(custom);
        ensure_private_dir(&dir)?;
        return Ok(dir);
    }
    let base = dirs::data_local_dir()
        .or_else(|| dirs::home_dir().map(|h| h.join(".local/share")))
        .context("unable to determine local data directory")?;
    let dir = base.join("odin");
    ensure_private_dir(&dir)?;
    Ok(dir)
}

/// Runtime directory for the Unix domain socket and PID file.
pub fn runtime_dir() -> Result<PathBuf> {
    let base = dirs::runtime_dir()
        .or_else(|| dirs::cache_dir().map(|c| c.join("odin-run")))
        .or_else(|| dirs::home_dir().map(|h| h.join(".local/run")))
        .context("unable to determine runtime directory")?;
    let dir = base.join("odin");
    ensure_private_dir(&dir)?;
    Ok(dir)
}

pub fn default_socket_path() -> Result<PathBuf> {
    #[cfg(unix)]
    {
        Ok(runtime_dir()?.join("odin.sock"))
    }
    #[cfg(windows)]
    {
        Ok(runtime_dir()?.join("odin.ipc.json"))
    }
}

pub fn state_path() -> Result<PathBuf> {
    Ok(data_dir()?.join("state.json"))
}

pub fn snapshots_dir() -> Result<PathBuf> {
    let dir = data_dir()?.join("snapshots");
    ensure_private_dir(&dir)?;
    Ok(dir)
}

pub fn audit_log_path() -> Result<PathBuf> {
    Ok(data_dir()?.join("audit.jsonl"))
}

/// Computes lowercase hex SHA-256 of a string (used to store paired client token hashes safely).
pub fn sha256_hex(input: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Generates a 256-bit high-entropy bearer token (`odin_<64-hex>`).
pub fn generate_bearer_token() -> String {
    format!(
        "odin_{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}
