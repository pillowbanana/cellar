//! Integrity check of the whole cellar (G10).

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::crypto::Keys;
use crate::error::Result;
use crate::hash::Hash;
use crate::store::Cellar;
use crate::store::object::ObjectError;
use crate::store::snapshot::Body;

#[derive(Debug, Default, Clone, Serialize)]
pub struct VerifyReport {
    pub entries: usize,
    pub snapshots: usize,
    pub objects_checked: usize,
    /// Encrypted objects whose header was checked but whose content could not
    /// be (cellar locked).
    pub objects_locked: usize,
    pub problems: Vec<String>,
    /// Entry → versions that cannot be restored because of the problems.
    pub affected: BTreeMap<String, Vec<String>>,
    pub garbage_snapshots: usize,
    pub garbage_objects: usize,
    pub stray_files: Vec<String>,
}

impl VerifyReport {
    pub fn ok(&self) -> bool {
        self.problems.is_empty()
    }
}

pub fn run(cellar: &Cellar, keys: Option<&Keys>) -> Result<VerifyReport> {
    let mut r = VerifyReport::default();
    // object → (entry, version) users, and which need a key
    let mut users: BTreeMap<Hash, Vec<(String, String)>> = BTreeMap::new();
    let mut encrypted_objects: BTreeSet<Hash> = BTreeSet::new();
    let mut listed: BTreeSet<(String, String)> = BTreeSet::new();

    for name in cellar.entry_names()? {
        r.entries += 1;
        let def = match cellar.load_entry(&name) {
            Ok(d) => d,
            Err(e) => {
                r.problems.push(format!("entry {name}: {e}"));
                r.affected
                    .entry(name.clone())
                    .or_default()
                    .push("(all)".into());
                continue;
            }
        };
        for id in &def.versions {
            r.snapshots += 1;
            listed.insert((name.clone(), id.to_string()));
            let snap = match cellar.load_snapshot(&name, id) {
                Ok(s) => s,
                Err(e) => {
                    r.problems.push(e.to_string());
                    r.affected
                        .entry(name.clone())
                        .or_default()
                        .push(id.to_string());
                    continue;
                }
            };
            if snap.encrypted != def.encrypted && Some(id) == def.current() {
                r.problems.push(format!(
                    "entry {name}: the current version's encryption does not match the entry"
                ));
            }
            for o in &snap.objects {
                users
                    .entry(*o)
                    .or_default()
                    .push((name.clone(), id.to_string()));
                if snap.encrypted {
                    encrypted_objects.insert(*o);
                }
            }
            // Encrypted: with the key, open the tree and check its chunk list.
            if let (Body::Sealed(_), Some(k)) = (&snap.body, keys) {
                match cellar.tree_of(&snap, Some(k)) {
                    Ok(t) => {
                        let mut want: BTreeSet<Hash> = t.chunk_ids();
                        if let Body::Sealed(s) = &snap.body {
                            want.extend(s.iter().copied());
                        }
                        let have: BTreeSet<Hash> = snap.objects.iter().copied().collect();
                        if want != have {
                            r.problems.push(format!(
                                "snapshot {id} of {name}: objects list does not match its files"
                            ));
                            r.affected
                                .entry(name.clone())
                                .or_default()
                                .push(id.to_string());
                        }
                    }
                    Err(e) => {
                        r.problems.push(format!("snapshot {id} of {name}: {e}"));
                        r.affected
                            .entry(name.clone())
                            .or_default()
                            .push(id.to_string());
                    }
                }
            }
        }
    }

    for (obj, used_by) in &users {
        let enc = encrypted_objects.contains(obj);
        let res = cellar.objects().read(obj, if enc { keys } else { None });
        match res {
            Ok(_) => r.objects_checked += 1,
            Err(ObjectError::NeedsKey) => r.objects_locked += 1,
            Err(e) => {
                r.problems.push(format!("object {} is {e}", obj.short(16)));
                for (n, v) in used_by {
                    let a = r.affected.entry(n.clone()).or_default();
                    if !a.contains(v) {
                        a.push(v.clone());
                    }
                }
            }
        }
    }

    // Garbage is not an error, only reported.
    let (present, strays) = cellar.objects().scan()?;
    r.garbage_objects = present.iter().filter(|h| !users.contains_key(h)).count();
    r.stray_files = strays.iter().map(|p| p.display().to_string()).collect();
    if let Ok(rd) = std::fs::read_dir(cellar.root().join("snapshots")) {
        for ent in rd.flatten() {
            let entry = ent.file_name().to_string_lossy().into_owned();
            for id in cellar.snapshot_files(&entry)? {
                if !listed.contains(&(entry.clone(), id.to_string())) {
                    r.garbage_snapshots += 1;
                }
            }
        }
    }
    Ok(r)
}
