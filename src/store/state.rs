//! Machine-local state: `.state/sync.json` and `.state/cache/` (FORMAT §10).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Context, Error, Result};
use crate::fsx::atomic::{TmpDir, mkdirs, write_atomic};
use crate::store::snapshot::{SnapId, Tree};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SyncEntry {
    pub snapshot: SnapId,
    pub at: String,
    pub how: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncState {
    pub format_version: u32,
    pub machine_id: String,
    pub entries: BTreeMap<String, SyncEntry>,
}

#[derive(Debug, Clone)]
pub struct LocalState {
    dir: PathBuf,
    tmp: TmpDir,
}

impl LocalState {
    pub fn new(dir: PathBuf, tmp: TmpDir) -> Self {
        LocalState { dir, tmp }
    }

    fn sync_path(&self) -> PathBuf {
        self.dir.join("sync.json")
    }

    fn cache_path(&self, entry: &str) -> PathBuf {
        self.dir.join("cache").join(format!("{entry}.json"))
    }

    /// The sync state for this machine; empty if missing, damaged, or copied
    /// from another machine.
    pub fn load_sync(&self) -> SyncState {
        let fresh = SyncState {
            format_version: 1,
            machine_id: crate::users::machine_id(),
            entries: BTreeMap::new(),
        };
        let Ok(bytes) = std::fs::read(self.sync_path()) else {
            return fresh;
        };
        match serde_json::from_slice::<SyncState>(&bytes) {
            Ok(s) if s.format_version == 1 && s.machine_id == fresh.machine_id => s,
            _ => fresh,
        }
    }

    fn store_sync(&self, s: &SyncState) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(s).map_err(|e| Error::msg(e.to_string()))?;
        write_atomic(&self.tmp, &self.sync_path(), 0o600, &bytes)
    }

    /// Record that `entry` now matches `snapshot` on this machine, and cache
    /// its tree.
    pub fn record(&self, entry: &str, snapshot: &SnapId, tree: &Tree, how: &str) -> Result<()> {
        let mut s = self.load_sync();
        s.entries.insert(
            entry.to_owned(),
            SyncEntry {
                snapshot: snapshot.clone(),
                at: crate::store::snapshot::ts_string(jiff::Timestamp::now()),
                how: how.to_owned(),
            },
        );
        mkdirs(&self.dir.join("cache"), 0o700, self.tmp.owner())?;
        let mut doc =
            format!("{{\n  \"format_version\": 1,\n  \"snapshot\": \"{snapshot}\",\n  \"tree\": ");
        doc.push_str(&String::from_utf8_lossy(&tree.to_json()));
        doc.push_str("}\n");
        write_atomic(&self.tmp, &self.cache_path(entry), 0o600, doc.as_bytes())?;
        self.store_sync(&s)
    }

    /// Forget what `entry` was synced to (after an undo, or a removal).
    pub fn forget(&self, entry: &str) -> Result<()> {
        let mut s = self.load_sync();
        let had = s.entries.remove(entry).is_some();
        let _ = std::fs::remove_file(self.cache_path(entry));
        if had {
            self.store_sync(&s)?;
        }
        Ok(())
    }

    /// The synced snapshot of `entry` and its cached tree, if both are known
    /// and consistent.
    pub fn base(&self, entry: &str) -> Option<(SnapId, Tree)> {
        let s = self.load_sync();
        let id = s.entries.get(entry)?.snapshot.clone();
        let (cid, tree) = self.cached_tree(entry)?;
        (cid == id).then_some((id, tree))
    }

    pub fn cached_tree(&self, entry: &str) -> Option<(SnapId, Tree)> {
        #[derive(Deserialize)]
        struct Doc {
            format_version: u32,
            snapshot: SnapId,
            tree: serde_json::Value,
        }
        let bytes = std::fs::read(self.cache_path(entry)).ok()?;
        let d: Doc = serde_json::from_slice(&bytes).ok()?;
        if d.format_version != 1 {
            return None;
        }
        let tree_bytes = serde_json::to_vec(&d.tree).ok()?;
        Some((d.snapshot, Tree::from_json(&tree_bytes).ok()?))
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

/// Ensure `.state` exists with its subdirectories (mode 0700).
pub fn ensure_dirs(state: &Path, owner: Option<crate::fsx::Owner>) -> Result<()> {
    for sub in ["", "tmp", "undo", "cache"] {
        let p = if sub.is_empty() {
            state.to_path_buf()
        } else {
            state.join(sub)
        };
        mkdirs(&p, 0o700, owner).ctx(|| format!("cannot prepare {}", p.display()))?;
    }
    Ok(())
}
