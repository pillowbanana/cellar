//! The cellar directory and everything in it (FORMAT §2).

pub mod entry;
pub mod lock;
pub mod object;
pub mod snapshot;
pub mod state;

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::config::{DEFAULT_TOML, Settings};
use crate::crypto::{KeyStore, Keys};
use crate::error::{Context, Error, Result};
use crate::fsx::Owner;
use crate::fsx::atomic::{TmpDir, mkdirs, write_atomic};
use crate::hash::Hash;
use entry::EntryDef;
use object::{MAX_PLAIN, ObjectStore, PutStats};
use snapshot::{Body, SnapId, Snapshot, Tree};
use state::LocalState;

/// Largest snapshot file cellar is willing to load.
const MAX_SNAPSHOT_FILE: u64 = 512 << 20;

#[derive(Debug, Clone)]
pub struct Cellar {
    root: PathBuf,
    pub settings: Settings,
    owner: Option<Owner>,
    tmp: TmpDir,
    objects: ObjectStore,
    keystore: KeyStore,
    local: LocalState,
}

/// Owner to give new files when running as root inside `dir` (FORMAT §2).
fn owner_for(dir: &Path) -> Option<Owner> {
    if !crate::users::is_root() {
        return None;
    }
    let md = std::fs::metadata(dir).ok()?;
    (md.uid() != 0).then_some(Owner {
        uid: md.uid(),
        gid: md.gid(),
    })
}

impl Cellar {
    /// Create a new, empty cellar in `dir` (which may exist if empty).
    pub fn init(dir: &Path) -> Result<Cellar> {
        if dir.join("cellar.toml").exists() {
            return Err(Error::usage(format!(
                "{} is already a cellar",
                dir.display()
            )));
        }
        if dir.is_dir() {
            let mut rd = std::fs::read_dir(dir).ctx(|| format!("cannot read {}", dir.display()))?;
            if rd.next().is_some() {
                return Err(Error::usage(format!(
                    "{} exists and is not empty",
                    dir.display()
                )));
            }
        }
        let parent_owner = dir.parent().and_then(owner_for);
        mkdirs(dir, 0o755, parent_owner)?;
        let real =
            std::fs::canonicalize(dir).ctx(|| format!("cannot resolve {}", dir.display()))?;
        let owner = owner_for(&real);
        let st = real.join(".state");
        state::ensure_dirs(&st, owner)?;
        let tmp = TmpDir::new(st.join("tmp"), owner);
        for sub in ["entries", "snapshots", "objects"] {
            mkdirs(&real.join(sub), 0o755, owner)?;
        }
        write_atomic(&tmp, &real.join(".gitignore"), 0o644, b"/.state/\n")?;
        // cellar.toml last: its presence is what makes the directory a cellar.
        write_atomic(
            &tmp,
            &real.join("cellar.toml"),
            0o644,
            DEFAULT_TOML.as_bytes(),
        )?;
        Self::open(&real)
    }

    pub fn open(dir: &Path) -> Result<Cellar> {
        let toml = dir.join("cellar.toml");
        if !toml.is_file() {
            return Err(
                Error::usage(format!("no cellar at {}", dir.display())).with_hint(
                    "create one with `cellar init`, or point to it with --cellar / CELLAR_DIR",
                ),
            );
        }
        let root =
            std::fs::canonicalize(dir).ctx(|| format!("cannot resolve {}", dir.display()))?;
        let settings = Settings::load(&root.join("cellar.toml"))?;
        let owner = owner_for(&root);
        let st = root.join(".state");
        let tmp = TmpDir::new(st.join("tmp"), owner);
        let objects = ObjectStore::new(
            root.join("objects"),
            tmp.clone(),
            settings.compression.level,
        );
        Ok(Cellar {
            keystore: KeyStore::new(root.join("keys")),
            local: LocalState::new(st, tmp.clone()),
            root,
            settings,
            owner,
            tmp,
            objects,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn owner(&self) -> Option<Owner> {
        self.owner
    }

    pub fn tmp(&self) -> &TmpDir {
        &self.tmp
    }

    pub fn objects(&self) -> &ObjectStore {
        &self.objects
    }

    pub fn keystore(&self) -> &KeyStore {
        &self.keystore
    }

    pub fn local(&self) -> &LocalState {
        &self.local
    }

    pub fn state_dir(&self) -> PathBuf {
        self.root.join(".state")
    }

    pub fn undo_dir(&self) -> PathBuf {
        self.state_dir().join("undo")
    }

    /// Take the cellar lock. Writers also clean leftovers of interrupted
    /// operations, which is only safe while holding the exclusive lock.
    pub fn lock(&self, exclusive: bool) -> Result<lock::Lock> {
        if exclusive {
            state::ensure_dirs(&self.state_dir(), self.owner)?;
        }
        let l = lock::acquire(
            &self.state_dir().join("lock"),
            exclusive,
            Duration::from_secs(5),
        )?;
        if exclusive {
            self.tmp.clean()?;
        }
        Ok(l)
    }

    // ── entries ────────────────────────────────────────────────────────────

    pub fn entry_path(&self, name: &str) -> PathBuf {
        self.root.join("entries").join(format!("{name}.toml"))
    }

    pub fn entry_names(&self) -> Result<Vec<String>> {
        let dir = self.root.join("entries");
        let mut out = Vec::new();
        let rd = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
            Err(e) => {
                return Err(Error::msg(format!("cannot read {}", dir.display())).with_source(e));
            }
        };
        for ent in rd {
            let ent = ent.ctx(|| format!("cannot read {}", dir.display()))?;
            let name = ent.file_name().to_string_lossy().into_owned();
            if let Some(n) = name.strip_suffix(".toml")
                && entry::valid_name(n)
            {
                out.push(n.to_owned());
            }
        }
        out.sort();
        Ok(out)
    }

    pub fn has_entry(&self, name: &str) -> bool {
        self.entry_path(name).is_file()
    }

    pub fn load_entry(&self, name: &str) -> Result<EntryDef> {
        entry::check_name(name)?;
        let p = self.entry_path(name);
        let text = match std::fs::read_to_string(&p) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(
                    Error::usage(format!("no entry named {name:?}")).with_hint("see `cellar list`")
                );
            }
            Err(e) => return Err(Error::msg(format!("cannot read {}", p.display())).with_source(e)),
        };
        EntryDef::parse(&text).map_err(|e| e.context(format!("entry {name}")))
    }

    /// Atomically write an entry file: the commit point of every change to
    /// an entry (FORMAT §9).
    pub fn write_entry(&self, name: &str, def: &EntryDef) -> Result<()> {
        entry::check_name(name)?;
        write_atomic(
            &self.tmp,
            &self.entry_path(name),
            0o644,
            def.to_toml()?.as_bytes(),
        )
    }

    pub fn remove_entry_file(&self, name: &str) -> Result<()> {
        let p = self.entry_path(name);
        std::fs::remove_file(&p).ctx(|| format!("cannot remove {}", p.display()))?;
        crate::fsx::atomic::fsync_dir(&self.root.join("entries"))
    }

    // ── snapshots ──────────────────────────────────────────────────────────

    pub fn snapshot_dir(&self, entry: &str) -> PathBuf {
        self.root.join("snapshots").join(entry)
    }

    pub fn snapshot_path(&self, entry: &str, id: &SnapId) -> PathBuf {
        self.snapshot_dir(entry).join(format!("{id}.json"))
    }

    pub fn write_snapshot(&self, snap: &Snapshot) -> Result<SnapId> {
        let bytes = snap.to_json();
        let id = SnapId::compute(snap.created, &bytes);
        let dir = self.snapshot_dir(&snap.entry);
        mkdirs(&dir, 0o755, self.owner)?;
        write_atomic(
            &self.tmp,
            &self.snapshot_path(&snap.entry, &id),
            0o444,
            &bytes,
        )?;
        Ok(id)
    }

    pub fn load_snapshot(&self, entry: &str, id: &SnapId) -> Result<Snapshot> {
        let p = self.snapshot_path(entry, id);
        let len = match std::fs::metadata(&p) {
            Ok(m) => m.len(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(Error::corrupt(format!(
                    "snapshot {id} of {entry} is missing"
                )));
            }
            Err(e) => return Err(Error::msg(format!("cannot read {}", p.display())).with_source(e)),
        };
        if len > MAX_SNAPSHOT_FILE {
            return Err(Error::corrupt(format!(
                "snapshot {id} is implausibly large"
            )));
        }
        let bytes = std::fs::read(&p).ctx(|| format!("cannot read {}", p.display()))?;
        if !id.matches(&bytes) {
            return Err(Error::corrupt(format!(
                "snapshot {id} of {entry} does not match its digest (damaged or edited)"
            )));
        }
        Snapshot::parse(&bytes, entry).map_err(|e| e.context(format!("snapshot {id}")))
    }

    /// Snapshot ids present on disk for an entry (listed or not).
    pub fn snapshot_files(&self, entry: &str) -> Result<Vec<SnapId>> {
        let dir = self.snapshot_dir(entry);
        let mut out = Vec::new();
        let rd = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
            Err(e) => {
                return Err(Error::msg(format!("cannot read {}", dir.display())).with_source(e));
            }
        };
        for ent in rd {
            let ent = ent.ctx(|| format!("cannot read {}", dir.display()))?;
            let name = ent.file_name().to_string_lossy().into_owned();
            if let Some(id) = name.strip_suffix(".json").and_then(SnapId::parse) {
                out.push(id);
            }
        }
        out.sort();
        Ok(out)
    }

    /// The tree of a snapshot, decrypting it if needed.
    pub fn tree_of(&self, snap: &Snapshot, keys: Option<&Keys>) -> Result<Tree> {
        match &snap.body {
            Body::Plain(t) => Ok(t.clone()),
            Body::Sealed(ids) => {
                let keys = keys
                    .ok_or_else(|| Error::locked(format!("entry {} is encrypted", snap.entry)))?;
                open_sealed(&self.objects, ids, keys)
            }
        }
    }

    /// Store a tree as encrypted objects; returns their ids.
    pub fn seal_tree(&self, tree: &Tree, keys: &Keys, stats: &mut PutStats) -> Result<Vec<Hash>> {
        seal_tree_into(&self.objects, tree, keys, stats)
    }

    /// The current snapshot of an entry and its tree.
    pub fn current(
        &self,
        name: &str,
        def: &EntryDef,
        keys: Option<&Keys>,
    ) -> Result<Option<(SnapId, Snapshot, Tree)>> {
        let Some(id) = def.current() else {
            return Ok(None);
        };
        let snap = self.load_snapshot(name, id)?;
        let tree = self.tree_of(&snap, keys)?;
        Ok(Some((id.clone(), snap, tree)))
    }

    /// The master key, if the cellar is unlocked (kernel keyring).
    pub fn cached_keys(&self) -> Option<Keys> {
        let id = self.keystore.key_id().ok()?;
        crate::crypto::keyring::load(&id)
    }
}

pub fn seal_tree_into(
    store: &ObjectStore,
    tree: &Tree,
    keys: &Keys,
    stats: &mut PutStats,
) -> Result<Vec<Hash>> {
    let json = tree.to_json();
    json.chunks(MAX_PLAIN)
        .map(|c| store.put(c, Some(keys), stats))
        .collect()
}

pub fn open_sealed(store: &ObjectStore, ids: &[Hash], keys: &Keys) -> Result<Tree> {
    let mut json = Vec::new();
    for id in ids {
        json.extend_from_slice(&store.get(id, Some(keys))?);
    }
    Tree::from_json(&json)
}
