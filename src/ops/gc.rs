//! Garbage collection (FORMAT §9): unlisted snapshots, unreferenced objects.

use std::collections::BTreeSet;

use serde::Serialize;

use crate::error::{Error, Result};
use crate::hash::Hash;
use crate::store::Cellar;

#[derive(Debug, Default, Clone, Serialize)]
pub struct GcReport {
    pub snapshots: usize,
    pub objects: usize,
    pub entry_dirs: usize,
}

/// `(entry, snapshot id)` pairs.
type SnapKeys = BTreeSet<(String, String)>;
/// Garbage: unlisted snapshots, unreferenced objects, orphan entry directories.
pub type Garbage = (Vec<(String, String)>, Vec<Hash>, Vec<String>);

/// What is reachable: every object of every listed snapshot. Refuses if any
/// listed snapshot cannot be read, because then its objects are unknown and
/// deleting anything could destroy data.
fn reachable(cellar: &Cellar) -> Result<(SnapKeys, BTreeSet<Hash>)> {
    let mut snaps = BTreeSet::new();
    let mut objects = BTreeSet::new();
    for name in cellar.entry_names()? {
        let def = cellar
            .load_entry(&name)
            .map_err(|e| Error::corrupt(format!("garbage collection skipped: {e}")))?;
        for id in &def.versions {
            let s = cellar.load_snapshot(&name, id).map_err(|e| {
                Error::corrupt(format!("garbage collection skipped: {e}"))
                    .with_hint("run `cellar verify`")
            })?;
            objects.extend(s.objects.iter().copied());
            snaps.insert((name.clone(), id.to_string()));
        }
    }
    Ok((snaps, objects))
}

pub fn plan(cellar: &Cellar) -> Result<Garbage> {
    let (snaps, objects) = reachable(cellar)?;
    let names: BTreeSet<String> = cellar.entry_names()?.into_iter().collect();
    let mut dead_snaps = Vec::new();
    let mut dead_dirs = Vec::new();
    let sdir = cellar.root().join("snapshots");
    if let Ok(rd) = std::fs::read_dir(&sdir) {
        for ent in rd.flatten() {
            let entry = ent.file_name().to_string_lossy().into_owned();
            if !names.contains(&entry) {
                dead_dirs.push(entry.clone());
            }
            for id in cellar.snapshot_files(&entry)? {
                if !snaps.contains(&(entry.clone(), id.to_string())) {
                    dead_snaps.push((entry.clone(), id.to_string()));
                }
            }
        }
    }
    let (present, _strays) = cellar.objects().scan()?;
    let dead_objects = present
        .into_iter()
        .filter(|h| !objects.contains(h))
        .collect();
    Ok((dead_snaps, dead_objects, dead_dirs))
}

/// Delete garbage. The caller holds the exclusive lock.
pub fn collect(cellar: &Cellar) -> Result<GcReport> {
    let (snaps, objects, dirs) = plan(cellar)?;
    let mut r = GcReport::default();
    for (entry, id) in &snaps {
        let p = cellar.snapshot_dir(entry).join(format!("{id}.json"));
        match std::fs::remove_file(&p) {
            Ok(()) => r.snapshots += 1,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(Error::msg(format!("cannot remove {}", p.display())).with_source(e));
            }
        }
    }
    for d in &dirs {
        if std::fs::remove_dir(cellar.snapshot_dir(d)).is_ok() {
            r.entry_dirs += 1;
        }
    }
    for h in &objects {
        cellar.objects().remove(h)?;
        r.objects += 1;
    }
    Ok(r)
}
