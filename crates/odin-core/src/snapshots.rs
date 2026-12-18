use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

const MAX_SNAPSHOTS: usize = 200;
const MAX_SNAPSHOT_FILE_BYTES: u64 = 10 * 1024 * 1024; // 10 MB per file

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotRecord {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub path: PathBuf,
    pub action: String,
    /// Whether the file existed prior to the AI operation.
    pub existed: bool,
    pub backup_filename: Option<String>,
    pub size_bytes: u64,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SnapshotIndex {
    records: Vec<SnapshotRecord>,
}

/// Lightweight silent backup store so any AI edit, overwrite, or delete can be undone in 1 click.
pub struct SnapshotStore {
    root: PathBuf,
}

impl SnapshotStore {
    pub fn open(root: PathBuf) -> Result<Self> {
        crate::ensure_private_dir(&root)?;
        Ok(Self { root })
    }

    fn index_path(&self) -> PathBuf {
        self.root.join("index.json")
    }

    fn load_index(&self) -> Result<SnapshotIndex> {
        let path = self.index_path();
        if !path.exists() {
            return Ok(SnapshotIndex::default());
        }
        let raw = fs::read_to_string(&path)?;
        Ok(serde_json::from_str(&raw).unwrap_or_default())
    }

    fn save_index(&self, index: &SnapshotIndex) -> Result<()> {
        let path = self.index_path();
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, serde_json::to_string_pretty(index)?)?;
        crate::set_private_file_perms(&tmp)?;
        fs::rename(&tmp, &path)?;
        Ok(())
    }

    /// Captures the pre-change state of `target_path` before an AI write/edit/delete.
    pub fn capture(&self, target_path: &Path, action: &str) -> Result<SnapshotRecord> {
        let id = Uuid::new_v4().to_string()[..8].to_string();
        let mut index = self.load_index()?;

        let record = if target_path.exists() && target_path.is_file() {
            let meta = fs::metadata(target_path)?;
            let size_bytes = meta.len();
            if size_bytes <= MAX_SNAPSHOT_FILE_BYTES {
                let bytes = fs::read(target_path)?;
                let mut hasher = Sha256::new();
                hasher.update(&bytes);
                let hash = format!("{:x}", hasher.finalize());
                let backup_name = format!("{id}.bak");
                let backup_path = self.root.join(&backup_name);
                fs::write(&backup_path, &bytes)?;
                crate::set_private_file_perms(&backup_path)?;
                SnapshotRecord {
                    id,
                    timestamp: Utc::now(),
                    path: target_path.to_path_buf(),
                    action: action.to_string(),
                    existed: true,
                    backup_filename: Some(backup_name),
                    size_bytes,
                    sha256: Some(hash),
                }
            } else {
                SnapshotRecord {
                    id,
                    timestamp: Utc::now(),
                    path: target_path.to_path_buf(),
                    action: action.to_string(),
                    existed: true,
                    backup_filename: None,
                    size_bytes,
                    sha256: None,
                }
            }
        } else {
            SnapshotRecord {
                id,
                timestamp: Utc::now(),
                path: target_path.to_path_buf(),
                action: action.to_string(),
                existed: false,
                backup_filename: None,
                size_bytes: 0,
                sha256: None,
            }
        };

        index.records.push(record.clone());

        // Enforce rolling cap
        while index.records.len() > MAX_SNAPSHOTS {
            let removed = index.records.remove(0);
            if let Some(bak) = removed.backup_filename {
                let _ = fs::remove_file(self.root.join(bak));
            }
        }

        self.save_index(&index)?;
        Ok(record)
    }

    pub fn list_recent(&self, limit: usize) -> Result<Vec<SnapshotRecord>> {
        let index = self.load_index()?;
        Ok(index
            .records
            .into_iter()
            .rev()
            .take(limit)
            .collect())
    }

    /// Restores a snapshot by id (or the most recent snapshot if `id` is `None`).
    pub fn undo(&self, id: Option<&str>) -> Result<SnapshotRecord> {
        let mut index = self.load_index()?;
        let pos = match id {
            Some(target_id) => index
                .records
                .iter()
                .rposition(|r| r.id == target_id)
                .with_context(|| format!("snapshot '{target_id}' not found"))?,
            None => {
                if index.records.is_empty() {
                    bail!("no snapshots available to undo");
                }
                index.records.len() - 1
            }
        };

        let record = index.records.remove(pos);

        if record.existed {
            let bak = record
                .backup_filename
                .as_ref()
                .context("file exceeded snapshot size limit; backup not stored")?;
            let bak_path = self.root.join(bak);
            let bytes = fs::read(&bak_path)
                .with_context(|| format!("missing backup file {}", bak_path.display()))?;
            if let Some(parent) = record.path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&record.path, &bytes)?;
            let _ = fs::remove_file(bak_path);
        } else if record.path.exists() {
            fs::remove_file(&record.path)?;
        }

        self.save_index(&index)?;
        Ok(record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_and_undo_restores_original_file() {
        let tmp = std::env::temp_dir().join(format!("odin-snap-test-{}", Uuid::new_v4()));
        let store_dir = tmp.join("store");
        let work_file = tmp.join("hello.txt");
        fs::create_dir_all(&tmp).unwrap();
        fs::write(&work_file, "before").unwrap();

        let store = SnapshotStore::open(store_dir).unwrap();
        let snap = store.capture(&work_file, "edit_file").unwrap();
        fs::write(&work_file, "after").unwrap();

        store.undo(Some(&snap.id)).unwrap();
        assert_eq!(fs::read_to_string(&work_file).unwrap(), "before");

        let _ = fs::remove_dir_all(&tmp);
    }
}
