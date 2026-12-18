use std::path::{Component, Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum GuardError {
    #[error("path contains illegal null byte")]
    NullByte,
    #[error("path is empty")]
    EmptyPath,
    #[error("could not resolve path '{0}': {1}")]
    ResolutionFailed(String, String),
    #[error("symlink escape detected: '{0}' resolves outside allowed boundary")]
    SymlinkEscape(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultStatus {
    /// Never accessible to AI (OS secrets, keychains, SSH/AWS/GPG, browser data, system dirs).
    HardBlocked(String),
    /// Sensitive file (e.g. .env, private keys, git hooks) that requires explicit Ask-First
    /// even inside an unrestricted Focused Folder.
    SensitiveFile(String),
    /// Normal user file.
    Normal,
}

/// Expand leading `~` to the user's home directory.
pub fn expand_tilde(raw: &str) -> PathBuf {
    if raw == "~" {
        return dirs::home_dir().unwrap_or_else(|| PathBuf::from(raw));
    }
    if let Some(rest) = raw.strip_prefix("~/") {
        if let Some(home) = dirs::home_dir() {
            return home.join(rest);
        }
    }
    PathBuf::from(raw)
}

/// Safely resolves a path to an absolute, canonicalized form without requiring the leaf file
/// (or even intermediate new directories) to exist yet.
///
/// - Rejects null bytes and empty paths.
/// - Canonicalizes the deepest existing ancestor so symlinks are always resolved.
/// - Normalizes any remaining non-existent components, preventing `..` from escaping above
///   the resolved ancestor.
pub fn safe_resolve(raw: &str, base_dir: Option<&Path>) -> Result<PathBuf, GuardError> {
    if raw.trim().is_empty() {
        return Err(GuardError::EmptyPath);
    }
    if raw.contains('\0') {
        return Err(GuardError::NullByte);
    }

    let expanded = expand_tilde(raw.trim());
    let candidate = if expanded.is_absolute() {
        expanded
    } else if let Some(base) = base_dir {
        base.join(expanded)
    } else {
        std::env::current_dir()
            .map_err(|e| GuardError::ResolutionFailed(raw.to_string(), e.to_string()))?
            .join(expanded)
    };

    // Normalize lexical components first so `a/b/../c` doesn't fool ancestor lookup when `b` doesn't exist.
    let lexical = lexical_normalize(&candidate);

    // If the path already exists (including broken symlink check via symlink_metadata), canonicalize directly.
    if lexical.exists() {
        return std::fs::canonicalize(&lexical)
            .map_err(|e| GuardError::ResolutionFailed(raw.to_string(), e.to_string()));
    }

    // Walk up to find the deepest existing ancestor, canonicalize it, and re-attach remaining components.
    let mut missing_tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor = lexical.as_path();

    while !cursor.exists() {
        if let Some(name) = cursor.file_name() {
            missing_tail.push(name.to_os_string());
        } else {
            break;
        }
        match cursor.parent() {
            Some(parent) => cursor = parent,
            None => break,
        }
    }

    let mut resolved = if cursor.exists() {
        std::fs::canonicalize(cursor)
            .map_err(|e| GuardError::ResolutionFailed(raw.to_string(), e.to_string()))?
    } else {
        cursor.to_path_buf()
    };

    for seg in missing_tail.into_iter().rev() {
        resolved.push(seg);
    }

    Ok(resolved)
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(s) => out.push(s),
        }
    }
    out
}

/// Strict component-wise prefix check (`path` is equal to or inside `root`).
/// Both `path` and `root` should already be canonicalized via `safe_resolve`.
pub fn is_within(path: &Path, root: &Path) -> bool {
    let mut path_comps = path.components();
    for root_comp in root.components() {
        match path_comps.next() {
            Some(pc) if pc == root_comp => {}
            _ => return false,
        }
    }
    true
}

/// Checks whether a resolved path hits Odin's Hard-Locked Vault (always blocked)
/// or is a Sensitive File (Ask-First even inside a Focused Folder).
pub fn classify_vault(resolved: &Path) -> VaultStatus {
    let path_str = resolved.to_string_lossy();
    let normalized_slashes = path_str.replace('\\', "/");

    // 1. OS-level critical directories (macOS, Linux & Windows)
    let system_blocked: &[(&str, &str)] = &[
        ("/System", "macOS protected system directory"),
        ("/private/etc/sudoers", "sudoers configuration"),
        ("/etc/sudoers", "sudoers configuration"),
        ("/etc/shadow", "system password shadow file"),
        ("/private/var/db/dslocal", "macOS local directory database"),
        ("/Library/Security", "macOS security configuration"),
        ("/Library/Keychains", "system keychains"),
        ("C:\\Windows\\System32", "Windows protected system directory"),
        ("C:\\Windows\\SysWOW64", "Windows protected system directory"),
    ];
    for (prefix, reason) in system_blocked {
        if is_within(resolved, Path::new(prefix)) {
            return VaultStatus::HardBlocked(format!("Vault protection: {reason}"));
        }
    }

    // 2. User-home credential vaults & browser data
    if let Some(home) = dirs::home_dir() {
        let home_canon = std::fs::canonicalize(&home).unwrap_or(home);
        let user_vaults: &[(&str, &str)] = &[
            (".ssh", "SSH private keys and config"),
            (".gnupg", "GPG keyring"),
            (".aws", "AWS credentials"),
            (".kube", "Kubernetes cluster credentials"),
            (".docker/config.json", "Docker registry auth"),
            (".netrc", "plaintext network credentials"),
            // macOS credential stores & browser profiles
            ("Library/Keychains", "macOS user Keychain"),
            ("Library/Cookies", "browser/system cookies"),
            (
                "Library/Application Support/Google/Chrome",
                "Chrome profile & credentials",
            ),
            (
                "Library/Application Support/Chromium",
                "Chromium profile & credentials",
            ),
            (
                "Library/Application Support/BraveSoftware",
                "Brave profile & credentials",
            ),
            (
                "Library/Application Support/Firefox",
                "Firefox profile & credentials",
            ),
            ("Library/Safari", "Safari history & credentials"),
            (
                "Library/Application Support/1Password",
                "1Password vault data",
            ),
            (
                "Library/Group Containers/2BUA8C4S2C.com.1password",
                "1Password vault data",
            ),
            (".password-store", "password-store vault"),
            // Windows credential stores & browser profiles
            (
                "AppData/Local/Google/Chrome/User Data",
                "Chrome profile & credentials",
            ),
            (
                "AppData/Local/Microsoft/Edge/User Data",
                "Edge profile & credentials",
            ),
            (
                "AppData/Local/BraveSoftware/Brave-Browser/User Data",
                "Brave profile & credentials",
            ),
            (
                "AppData/Roaming/Mozilla/Firefox/Profiles",
                "Firefox profile & credentials",
            ),
            ("AppData/Local/1Password", "1Password vault data"),
            (
                "AppData/Roaming/Microsoft/Credentials",
                "Windows Credential Manager",
            ),
            ("AppData/Roaming/Microsoft/Protect", "Windows DPAPI keys"),
            ("AppData/Local/Microsoft/Vault", "Windows Credential Vault"),
        ];

        for (rel, reason) in user_vaults {
            let blocked = home_canon.join(rel);
            if is_within(resolved, &blocked) {
                return VaultStatus::HardBlocked(format!("Vault protection: {reason}"));
            }
        }

        // Prevent AI from tampering with Odin's own state/policy/snapshots!
        if let Ok(odin_data) = crate::data_dir() {
            let odin_canon = std::fs::canonicalize(&odin_data).unwrap_or(odin_data);
            if is_within(resolved, &odin_canon) {
                return VaultStatus::HardBlocked(
                    "Vault protection: Odin's own policy & snapshot store is tamper-protected"
                        .to_string(),
                );
            }
        }
    }

    // 3. Sensitive project files (Ask-First even inside a Focused Folder)
    if let Some(file_name) = resolved.file_name().and_then(|n| n.to_str()) {
        let lower = file_name.to_ascii_lowercase();
        if lower == ".env"
            || (lower.starts_with(".env.")
                && !lower.ends_with(".example")
                && !lower.ends_with(".sample")
                && !lower.ends_with(".template"))
        {
            return VaultStatus::SensitiveFile(format!(
                "Environment secrets file ({file_name})"
            ));
        }

        let sensitive_exact = [
            "id_rsa",
            "id_ed25519",
            "id_ecdsa",
            "id_dsa",
            ".npmrc",
            ".pypirc",
            ".yarnrc.yml",
            "credentials.json",
            "service-account.json",
            "secrets.yaml",
            "secrets.yml",
            "secrets.json",
            "master.key",
        ];
        if sensitive_exact.contains(&lower.as_str()) {
            return VaultStatus::SensitiveFile(format!("Sensitive credential file ({file_name})"));
        }

        let sensitive_exts = [".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".kdbx"];
        if sensitive_exts.iter().any(|ext| lower.ends_with(ext)) {
            return VaultStatus::SensitiveFile(format!("Private key / keystore file ({file_name})"));
        }
    }

    // Protect `.git/hooks` and `.git/config` from silent code-execution injection
    if normalized_slashes.contains("/.git/hooks/") || normalized_slashes.ends_with("/.git/hooks") {
        return VaultStatus::SensitiveFile(
            "Git hooks execute code automatically on git operations".to_string(),
        );
    }
    if normalized_slashes.ends_with("/.git/config") {
        return VaultStatus::SensitiveFile("Git repository configuration".to_string());
    }

    VaultStatus::Normal
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_component_prefix_check() {
        assert!(is_within(Path::new("/a/b/c"), Path::new("/a/b")));
        assert!(is_within(Path::new("/a/b"), Path::new("/a/b")));
        assert!(!is_within(Path::new("/a/b2/c"), Path::new("/a/b")));
        assert!(!is_within(Path::new("/a"), Path::new("/a/b")));
    }

    #[test]
    fn vault_blocks_ssh_and_flags_env() {
        if let Some(home) = dirs::home_dir() {
            let ssh_key = home.join(".ssh/id_ed25519");
            assert!(matches!(classify_vault(&ssh_key), VaultStatus::HardBlocked(_)));
        }
        assert!(matches!(
            classify_vault(Path::new("/tmp/project/.env")),
            VaultStatus::SensitiveFile(_)
        ));
        assert!(matches!(
            classify_vault(Path::new("/tmp/project/.env.example")),
            VaultStatus::Normal
        ));
        assert!(matches!(
            classify_vault(Path::new("/tmp/project/.git/hooks/pre-commit")),
            VaultStatus::SensitiveFile(_)
        ));
    }

    #[test]
    fn rejects_null_bytes_and_empty() {
        assert!(matches!(safe_resolve("", None), Err(GuardError::EmptyPath)));
        assert!(matches!(
            safe_resolve("/tmp/foo\0bar", None),
            Err(GuardError::NullByte)
        ));
    }
}
