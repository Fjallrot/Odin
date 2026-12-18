//! Cross-platform private IPC transport for Odin:
//! - On Unix (macOS/Linux): owner-only (`0600`) Unix domain socket at `endpoint_path`.
//! - On Windows: loopback-only TCP (`127.0.0.1:<ephemeral_port>`) authenticated with a
//!   per-session random 256-bit secret token stored in `endpoint_path` (`odin.ipc.json`).

use anyhow::{Context, Result};
use std::path::Path;

#[cfg(windows)]
use serde::{Deserialize, Serialize};

#[cfg(windows)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowsEndpoint {
    pub port: u16,
    pub token: String,
}

/// Synchronous single-roundtrip helper used by `odin-card` (which runs on the GUI thread).
#[cfg(unix)]
pub fn sync_exchange(endpoint_path: &Path, line_json: &str) -> Result<String> {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;

    let mut stream = UnixStream::connect(endpoint_path).with_context(|| {
        format!(
            "failed to connect to Odin daemon at {}",
            endpoint_path.display()
        )
    })?;
    writeln!(stream, "{line_json}")?;
    stream.flush()?;

    let mut reply = String::new();
    BufReader::new(&stream).read_line(&mut reply)?;
    Ok(reply)
}

#[cfg(windows)]
pub fn sync_exchange(endpoint_path: &Path, line_json: &str) -> Result<String> {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpStream;

    let ep = read_windows_endpoint(endpoint_path)?;
    let mut stream = TcpStream::connect(("127.0.0.1", ep.port)).with_context(|| {
        format!(
            "failed to connect to Odin daemon on 127.0.0.1:{}",
            ep.port
        )
    })?;
    writeln!(stream, "AUTH {}", ep.token)?;
    writeln!(stream, "{line_json}")?;
    stream.flush()?;

    let mut reply = String::new();
    BufReader::new(&stream).read_line(&mut reply)?;
    Ok(reply)
}

#[cfg(windows)]
pub fn read_windows_endpoint(endpoint_path: &Path) -> Result<WindowsEndpoint> {
    let raw = std::fs::read_to_string(endpoint_path).with_context(|| {
        format!(
            "Odin daemon is not running (missing endpoint file {})",
            endpoint_path.display()
        )
    })?;
    serde_json::from_str(&raw).context("corrupted Odin Windows IPC endpoint file")
}

#[cfg(windows)]
pub fn write_windows_endpoint(endpoint_path: &Path, ep: &WindowsEndpoint) -> Result<()> {
    if let Some(parent) = endpoint_path.parent() {
        crate::ensure_private_dir(parent)?;
    }
    let tmp = endpoint_path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_string(ep)?)?;
    std::fs::rename(&tmp, endpoint_path)?;
    Ok(())
}

/// Generates a fresh 256-bit random hex token for Windows loopback IPC authentication.
#[cfg(windows)]
pub fn generate_session_token() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}
