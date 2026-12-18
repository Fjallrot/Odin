use anyhow::{Context, Result, bail};
use odin_core::path_guard::{VaultStatus, classify_vault};
use odin_core::secrets;
use odin_core::snapshots::SnapshotStore;
use regex::Regex;
use serde::Deserialize;
use similar::{ChangeTag, TextDiff};
use std::fs;
use std::path::Path;
use walkdir::WalkDir;

const MAX_READ_BYTES: u64 = 2 * 1024 * 1024; // 2 MB
const MAX_DIFF_PREVIEW_LINES: usize = 24;
const MAX_SEARCH_RESULTS: usize = 100;

#[derive(Debug, Clone, Deserialize)]
pub struct ReadFileArgs {
    pub path: String,
    #[serde(default)]
    pub start_line: Option<usize>,
    #[serde(default)]
    pub end_line: Option<usize>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WriteFileArgs {
    pub path: String,
    pub content: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EditFileArgs {
    pub path: String,
    pub old_text: String,
    pub new_text: String,
    #[serde(default)]
    pub replace_all: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SearchFilesArgs {
    pub path: String,
    pub query: String,
    #[serde(default)]
    pub regex: bool,
}

pub fn read_file(
    resolved: &Path,
    start_line: Option<usize>,
    end_line: Option<usize>,
) -> Result<String> {
    if !resolved.exists() {
        bail!("file does not exist: {}", resolved.display());
    }
    let meta = fs::metadata(resolved)?;
    if !meta.is_file() {
        bail!("path is not a regular file: {}", resolved.display());
    }
    if meta.len() > MAX_READ_BYTES {
        bail!(
            "file too large ({} bytes, limit {} bytes); use line ranges or search_files",
            meta.len(),
            MAX_READ_BYTES
        );
    }

    let raw = fs::read_to_string(resolved)
        .with_context(|| format!("failed to read UTF-8 text from {}", resolved.display()))?;

    if start_line.is_none() && end_line.is_none() {
        return Ok(raw);
    }

    let lines: Vec<&str> = raw.lines().collect();
    let total = lines.len();
    let start = start_line.unwrap_or(1).max(1);
    let end = end_line.unwrap_or(total).min(total);

    if start > end || start > total {
        return Ok(format!("(no lines in range {start}..={end}; file has {total} lines)"));
    }

    let mut out = String::new();
    for (idx, line) in lines[(start - 1)..end].iter().enumerate() {
        out.push_str(&format!("{:>5} | {}\n", start + idx, line));
    }
    Ok(out)
}

/// Generates a compact unified diff preview suitable for a small floating Ask-First card.
pub fn compute_unified_diff(before: &str, after: &str) -> String {
    let diff = TextDiff::from_lines(before, after);
    let mut lines_out = Vec::new();
    for change in diff.iter_all_changes() {
        let sign = match change.tag() {
            ChangeTag::Delete => "-",
            ChangeTag::Insert => "+",
            ChangeTag::Equal => continue,
        };
        let text = change.value().trim_end_matches('\n');
        lines_out.push(format!("{sign} {text}"));
        if lines_out.len() >= MAX_DIFF_PREVIEW_LINES {
            lines_out.push("… (diff truncated)".to_string());
            break;
        }
    }
    if lines_out.is_empty() {
        "(no textual changes)".to_string()
    } else {
        lines_out.join("\n")
    }
}

pub fn preview_write(resolved: &Path, new_content: &str) -> String {
    if resolved.exists() && resolved.is_file() {
        if let Ok(before) = fs::read_to_string(resolved) {
            return compute_unified_diff(&before, new_content);
        }
    }
    let mut lines: Vec<String> = new_content
        .lines()
        .take(MAX_DIFF_PREVIEW_LINES)
        .map(|l| format!("+ {l}"))
        .collect();
    if new_content.lines().count() > MAX_DIFF_PREVIEW_LINES {
        lines.push("… (new file truncated)".to_string());
    }
    if lines.is_empty() {
        "(empty file)".to_string()
    } else {
        lines.join("\n")
    }
}

pub fn preview_edit(resolved: &Path, old_text: &str, new_text: &str, replace_all: bool) -> Result<String> {
    let before = fs::read_to_string(resolved)
        .with_context(|| format!("cannot read {} for edit preview", resolved.display()))?;
    let after = apply_replacement(&before, old_text, new_text, replace_all)?;
    Ok(compute_unified_diff(&before, &after))
}

fn apply_replacement(
    before: &str,
    old_text: &str,
    new_text: &str,
    replace_all: bool,
) -> Result<String> {
    if old_text.is_empty() {
        bail!("old_text must not be empty");
    }
    let count = before.matches(old_text).count();
    if count == 0 {
        bail!("old_text not found in file");
    }
    if count > 1 && !replace_all {
        bail!(
            "old_text matched {count} times; provide more surrounding context or set replace_all=true"
        );
    }
    if replace_all {
        Ok(before.replace(old_text, new_text))
    } else {
        Ok(before.replacen(old_text, new_text, 1))
    }
}

pub fn write_file(resolved: &Path, content: &str, snapshots: &SnapshotStore) -> Result<String> {
    let existed = resolved.exists();
    let snap = snapshots.capture(resolved, "write_file")?;
    if let Some(parent) = resolved.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(resolved, content)
        .with_context(|| format!("failed to write {}", resolved.display()))?;

    let verb = if existed { "Updated" } else { "Created" };
    Ok(format!(
        "{verb} {} ({} bytes; undo snapshot `{}`)",
        resolved.display(),
        content.len(),
        snap.id
    ))
}

pub fn edit_file(
    resolved: &Path,
    old_text: &str,
    new_text: &str,
    replace_all: bool,
    snapshots: &SnapshotStore,
) -> Result<String> {
    let before = fs::read_to_string(resolved)
        .with_context(|| format!("failed to read {} for editing", resolved.display()))?;
    let after = apply_replacement(&before, old_text, new_text, replace_all)?;
    let snap = snapshots.capture(resolved, "edit_file")?;
    fs::write(resolved, &after)
        .with_context(|| format!("failed to write edited {}", resolved.display()))?;
    Ok(format!(
        "Edited {} (undo snapshot `{}`)",
        resolved.display(),
        snap.id
    ))
}

pub fn delete_file(resolved: &Path, snapshots: &SnapshotStore) -> Result<String> {
    if !resolved.exists() {
        bail!("file does not exist: {}", resolved.display());
    }
    if !resolved.is_file() {
        bail!("delete_file only supports regular files (refusing directory: {})", resolved.display());
    }
    let snap = snapshots.capture(resolved, "delete_file")?;
    fs::remove_file(resolved)
        .with_context(|| format!("failed to delete {}", resolved.display()))?;
    Ok(format!(
        "Deleted {} (undo snapshot `{}`)",
        resolved.display(),
        snap.id
    ))
}

pub fn list_dir(resolved: &Path, max_depth: usize) -> Result<String> {
    if !resolved.exists() {
        bail!("directory does not exist: {}", resolved.display());
    }
    if !resolved.is_dir() {
        bail!("path is not a directory: {}", resolved.display());
    }

    let depth = max_depth.clamp(1, 4);
    let mut entries = Vec::new();
    let skip_dirs = [".git", "target", "node_modules", ".venv", "__pycache__"];

    for entry in WalkDir::new(resolved)
        .min_depth(1)
        .max_depth(depth)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| {
            if let Some(name) = e.file_name().to_str() {
                if e.file_type().is_dir() && skip_dirs.contains(&name) {
                    return false;
                }
            }
            !matches!(classify_vault(e.path()), VaultStatus::HardBlocked(_))
        })
        .flatten()
    {
        if entries.len() >= 300 {
            entries.push("… (truncated at 300 entries)".to_string());
            break;
        }
        let rel = entry
            .path()
            .strip_prefix(resolved)
            .unwrap_or(entry.path())
            .display();
        let suffix = if entry.file_type().is_dir() { "/" } else { "" };
        entries.push(format!("{rel}{suffix}"));
    }

    if entries.is_empty() {
        Ok("(empty directory)".to_string())
    } else {
        Ok(entries.join("\n"))
    }
}

pub fn search_files(
    resolved: &Path,
    query: &str,
    use_regex: bool,
    redact_secrets: bool,
) -> Result<String> {
    if query.is_empty() {
        bail!("search query must not be empty");
    }
    let re = if use_regex {
        Some(Regex::new(query).context("invalid search regex")?)
    } else {
        None
    };

    let skip_dirs = [".git", "target", "node_modules", ".venv", "__pycache__"];
    let mut matches = Vec::new();

    for entry in WalkDir::new(resolved)
        .max_depth(8)
        .into_iter()
        .filter_entry(|e| {
            if let Some(name) = e.file_name().to_str() {
                if e.file_type().is_dir() && skip_dirs.contains(&name) {
                    return false;
                }
            }
            matches!(classify_vault(e.path()), VaultStatus::Normal)
        })
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let Ok(meta) = entry.metadata() else { continue };
        if meta.len() > 512 * 1024 {
            continue;
        }
        let Ok(text) = fs::read_to_string(entry.path()) else {
            continue;
        };

        let rel = entry
            .path()
            .strip_prefix(resolved)
            .unwrap_or(entry.path())
            .display()
            .to_string();

        for (idx, line) in text.lines().enumerate() {
            let hit = match &re {
                Some(r) => r.is_match(line),
                None => line.contains(query),
            };
            if hit {
                let snippet = if redact_secrets {
                    secrets::scan_and_redact(line).redacted_text
                } else {
                    line.to_string()
                };
                matches.push(format!("{rel}:{}: {}", idx + 1, snippet.trim()));
                if matches.len() >= MAX_SEARCH_RESULTS {
                    matches.push(format!("… (truncated at {MAX_SEARCH_RESULTS} matches)"));
                    return Ok(matches.join("\n"));
                }
            }
        }
    }

    if matches.is_empty() {
        Ok("(no matches)".to_string())
    } else {
        Ok(matches.join("\n"))
    }
}
