//! Saving entries (G1, G2, G7), adding and removing roots.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::crypto::Keys;
use crate::error::{Error, Result};
use crate::fsx::space::{Needs, Verdict};
use crate::fsx::tree::is_fuse;
use crate::hash::Hash;
use crate::ops::scan::{Content, scan};
use crate::ops::{gc, history, secrets};
use crate::paths::{self, RootPath};
use crate::store::Cellar;
use crate::store::entry::{EntryDef, RootDef, lexically_overlap};
use crate::store::object::PutStats;
use crate::store::snapshot::{Body, NodeKind, RootRecord, SnapId, Snapshot, Tree};
use crate::units::human;

/// What a save would read, and what is wrong with it.
#[derive(Debug, Default, Clone, Serialize)]
pub struct Preflight {
    pub files: u64,
    pub bytes: u64,
    /// Problems that stop the save unless forced.
    pub forceable: Vec<String>,
    /// Problems that stop the save, period.
    pub blockers: Vec<String>,
    pub warnings: Vec<String>,
    /// Likely secrets found in a plain entry: `(path, why)`.
    pub secrets: Vec<(String, String)>,
}

impl Preflight {
    pub fn can_proceed(&self, force: bool) -> bool {
        self.blockers.is_empty()
            && (force || (self.forceable.is_empty() && self.secrets.is_empty()))
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SaveReport {
    pub entry: String,
    /// The new version, or `None` if nothing changed.
    pub snapshot: Option<SnapId>,
    pub new_objects: u64,
    pub reused_objects: u64,
    pub repaired_objects: u64,
    pub bytes_written: u64,
    pub files: u64,
    pub bytes: u64,
    pub dropped_versions: usize,
    pub warnings: Vec<String>,
}

/// Resolved roots of a definition: (portable path, live path, excludes).
pub fn resolve_roots(def: &EntryDef) -> Result<Vec<(RootPath, PathBuf, Vec<String>)>> {
    def.roots
        .iter()
        .map(|r| {
            let p = r.root_path()?;
            let abs = p.resolve()?;
            Ok((p, abs, r.exclude.clone()))
        })
        .collect()
}

fn root_name(abs: &Path) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    abs.file_name()
        .map(|n| n.as_bytes().to_vec())
        .unwrap_or_default()
}

/// Read every root's structure (and the first bytes of each file) to check
/// limits, secrets and space before writing anything.
pub fn preflight(cellar: &Cellar, def: &EntryDef) -> Result<Preflight> {
    let mut pf = Preflight::default();
    let limits = &cellar.settings.limits;
    let roots = resolve_roots(def)?;
    if roots.is_empty() {
        pf.blockers.push("the entry has no roots".into());
    }
    for (rp, abs, exclude) in &roots {
        if let Err(e) = paths::check_allowed(abs, cellar.root()) {
            pf.blockers.push(e.to_string());
            continue;
        }
        let name = root_name(abs);
        let mut found: Vec<(String, String)> = Vec::new();
        let mut sniff = |rel: &[u8], head: &[u8]| {
            if let Some(why) = secrets::check(&name, rel, head) {
                let shown = if rel.is_empty() {
                    abs.display().to_string()
                } else {
                    format!("{}/{}", abs.display(), String::from_utf8_lossy(rel))
                };
                found.push((shown, why.to_owned()));
            }
        };
        let content = if def.encrypted {
            Content::None
        } else {
            Content::Sniff(&mut sniff)
        };
        let out = match scan(abs, exclude, content) {
            Ok(Some(o)) => o,
            Ok(None) => {
                pf.blockers.push(format!(
                    "{} does not exist (remove it from the entry with `cellar rm`, or restore it first)",
                    rp
                ));
                continue;
            }
            Err(e) => {
                let hint = e.hint().map(|h| format!(" ({h})")).unwrap_or_default();
                pf.blockers.push(format!("{e}{hint}"));
                continue;
            }
        };
        pf.secrets.extend(found);
        for n in &out.nodes {
            if let NodeKind::File { size, .. } = n.kind {
                pf.files += 1;
                pf.bytes += size;
                let shown = format!("{}/{}", abs.display(), String::from_utf8_lossy(&n.path));
                if size > limits.max_file_size.0 {
                    pf.forceable.push(format!(
                        "{shown} is {} (limit {}); add --force to save it anyway, or exclude it",
                        human(size),
                        limits.max_file_size
                    ));
                } else if size > limits.warn_file_size.0 {
                    pf.warnings
                        .push(format!("{shown} is large ({})", human(size)));
                }
            }
        }
        for s in &out.skipped {
            pf.warnings
                .push(format!("{s} is a socket, FIFO or device and is not saved"));
        }
        for s in &out.setuid {
            pf.warnings
                .push(format!("{s}: setuid/setgid bits are never saved"));
        }
        if out.hardlinks > 0 {
            pf.warnings.push(format!(
                "{}: {} file(s) have other hard links; they are saved as independent files",
                rp, out.hardlinks
            ));
        }
        if is_fuse(abs) {
            pf.warnings.push(format!(
                "{} is on a FUSE filesystem: owners and permissions may not be meaningful",
                rp
            ));
        }
    }
    if pf.bytes > limits.warn_entry_size.0 {
        pf.warnings.push(format!(
            "this entry holds {} in total (more than {}); remember the cellar lives in a git repository",
            human(pf.bytes),
            limits.warn_entry_size
        ));
    }
    let mut needs = Needs::default();
    needs.add(cellar.root(), pf.bytes)?;
    for v in needs.verdicts() {
        match v {
            Verdict::Insufficient { .. } => pf.blockers.extend(v.message()),
            Verdict::Low { .. } => pf.warnings.extend(v.message()),
            Verdict::Ok => {}
        }
    }
    if is_fuse(cellar.root()) {
        pf.warnings
            .push("the cellar is on a FUSE filesystem: crash safety is weaker there".into());
    }
    Ok(pf)
}

/// Capture `def`'s roots and commit them as a new version of `name`, writing
/// `def` as the entry's new definition. The caller holds the exclusive lock
/// and has checked [`preflight`].
pub fn execute(
    cellar: &Cellar,
    name: &str,
    mut def: EntryDef,
    keys: Option<&Keys>,
    extra_warnings: Vec<String>,
) -> Result<SaveReport> {
    if def.encrypted && keys.is_none() {
        return Err(Error::locked(format!("entry {name} is encrypted")));
    }
    let keys = if def.encrypted { keys } else { None };
    let mut stats = PutStats::default();
    let mut records = Vec::new();
    for (rp, abs, exclude) in resolve_roots(&def)? {
        let out = scan(
            &abs,
            &exclude,
            Content::Store {
                store: cellar.objects(),
                keys,
                stats: &mut stats,
            },
        )?
        .ok_or_else(|| Error::msg(format!("{rp} disappeared while saving")))?;
        records.push(RootRecord {
            path: rp,
            exclude,
            nodes: out.nodes,
        });
    }
    let tree = Tree::new(records);
    crate::fault::point("save-after-objects");

    let previous = cellar.current(name, &def, keys)?;
    let mut report = SaveReport {
        entry: name.to_owned(),
        snapshot: None,
        new_objects: stats.new_objects,
        reused_objects: stats.reused_objects,
        repaired_objects: stats.repaired_objects,
        bytes_written: stats.bytes_written,
        files: tree.stats.files,
        bytes: tree.stats.bytes,
        dropped_versions: 0,
        warnings: extra_warnings,
    };
    if stats.repaired_objects > 0 {
        report.warnings.push(format!(
            "{} damaged object(s) in the cellar were repaired from the live files",
            stats.repaired_objects
        ));
    }
    let on_disk = cellar
        .has_entry(name)
        .then(|| cellar.load_entry(name))
        .transpose()?;
    if let Some((id, _, prev_tree)) = &previous
        && *prev_tree == tree
        && on_disk.as_ref() == Some(&def)
    {
        cellar.local().record(name, id, &tree, "save")?;
        return Ok(report);
    }

    let mut objects: BTreeSet<Hash> = tree.chunk_ids();
    let body = match keys {
        Some(k) => {
            let sealed = cellar.seal_tree(&tree, k, &mut stats)?;
            objects.extend(sealed.iter().copied());
            Body::Sealed(sealed)
        }
        None => Body::Plain(tree.clone()),
    };
    let snap = Snapshot {
        entry: name.to_owned(),
        created: jiff::Timestamp::now(),
        host: crate::users::hostname(),
        user: crate::users::invoking_user(),
        parent: previous.as_ref().map(|p| p.0.clone()),
        origin: None,
        encrypted: def.encrypted,
        objects: objects.into_iter().collect(),
        body,
    };
    let id = cellar.write_snapshot(&snap)?;
    crate::fault::point("save-after-snapshot");
    def.versions.push(id.clone());
    let dropped = history::apply_retention(&mut def, &cellar.settings.history);
    cellar.write_entry(name, &def)?;
    crate::fault::point("save-after-commit");
    report.dropped_versions = dropped;
    report.snapshot = Some(id.clone());
    gc::collect(cellar)?;
    cellar.local().record(name, &id, &tree, "save")?;
    Ok(report)
}

/// Add live paths as roots of an entry (new or existing). Returns the new
/// definition, not yet committed.
pub fn add_roots(
    cellar: &Cellar,
    mut def: EntryDef,
    inputs: &[PathBuf],
    exclude: &[String],
) -> Result<(EntryDef, Vec<String>)> {
    let mut notes = Vec::new();
    let existing: Vec<RootPath> = def
        .roots
        .iter()
        .map(RootDef::root_path)
        .collect::<Result<_>>()?;
    let mut new_roots: Vec<RootPath> = Vec::new();
    for input in inputs {
        let (rp, real) = RootPath::from_live(input)?;
        paths::check_allowed(&real, cellar.root())?;
        let typed = std::path::absolute(input).unwrap_or_else(|_| input.clone());
        if typed != real {
            notes.push(format!(
                "{} is stored as {} (its real location)",
                input.display(),
                real.display()
            ));
        }
        for other in existing.iter().chain(&new_roots) {
            if *other == rp {
                return Err(Error::usage(format!("{rp} is already part of this entry")));
            }
            if lexically_overlap(other, &rp) {
                return Err(Error::usage(format!(
                    "{rp} overlaps {other}, which is already part of this entry"
                )));
            }
        }
        for other_name in cellar.entry_names()? {
            if let Ok(o) = cellar.load_entry(&other_name) {
                for r in o.roots.iter().filter_map(|r| r.root_path().ok()) {
                    if lexically_overlap(&r, &rp)
                        && def.roots.iter().all(|x| x.path != r.to_string())
                    {
                        notes.push(format!(
                            "{rp} overlaps {r} of entry {other_name}; restoring both depends on the order"
                        ));
                    }
                }
            }
        }
        new_roots.push(rp.clone());
        def.roots.push(RootDef {
            path: rp.to_string(),
            exclude: exclude.to_vec(),
        });
    }
    Ok((def, notes))
}

/// Remove roots from an entry by deriving a new version from the current one
/// (live files are not read). Returns the new version, if any.
pub fn remove_roots(
    cellar: &Cellar,
    name: &str,
    inputs: &[PathBuf],
    keys: Option<&Keys>,
) -> Result<Option<SnapId>> {
    let mut def = cellar.load_entry(name)?;
    let mut targets = BTreeSet::new();
    for input in inputs {
        let s = input.to_string_lossy();
        let matched = def.roots.iter().find(|r| {
            r.path == s
                || RootPath::from_live(input)
                    .map(|(rp, _)| rp.to_string() == r.path)
                    .unwrap_or(false)
                || r.root_path()
                    .ok()
                    .and_then(|p| p.resolve().ok())
                    .is_some_and(|abs| {
                        std::path::absolute(input)
                            .map(|a| a == abs)
                            .unwrap_or(false)
                    })
        });
        match matched {
            Some(r) => {
                targets.insert(r.path.clone());
            }
            None => {
                return Err(Error::usage(format!(
                    "{} is not a root of {name}",
                    input.display()
                )));
            }
        }
    }
    if targets.len() == def.roots.len() {
        return Err(Error::usage(format!(
            "that would leave {name} without roots; remove the whole entry with `cellar rm {name}`"
        )));
    }
    def.roots.retain(|r| !targets.contains(&r.path));
    let Some((cur_id, cur_snap, mut tree)) = cellar.current(name, &def, keys)? else {
        cellar.write_entry(name, &def)?;
        return Ok(None);
    };
    tree.roots
        .retain(|r| !targets.contains(&r.path.to_string()));
    let tree = Tree::new(tree.roots);
    let mut stats = PutStats::default();
    let mut objects: BTreeSet<Hash> = tree.chunk_ids();
    let body = if cur_snap.encrypted {
        let k = keys.ok_or_else(|| Error::locked(format!("entry {name} is encrypted")))?;
        let sealed = cellar.seal_tree(&tree, k, &mut stats)?;
        objects.extend(sealed.iter().copied());
        Body::Sealed(sealed)
    } else {
        Body::Plain(tree.clone())
    };
    let snap = Snapshot {
        entry: name.to_owned(),
        created: jiff::Timestamp::now(),
        host: crate::users::hostname(),
        user: crate::users::invoking_user(),
        parent: Some(cur_id),
        origin: None,
        encrypted: cur_snap.encrypted,
        objects: objects.into_iter().collect(),
        body,
    };
    let id = cellar.write_snapshot(&snap)?;
    def.versions.push(id.clone());
    history::apply_retention(&mut def, &cellar.settings.history);
    cellar.write_entry(name, &def)?;
    gc::collect(cellar)?;
    cellar.local().forget(name)?;
    Ok(Some(id))
}

/// Remove a whole entry from the cellar (live files untouched).
pub fn remove_entry(cellar: &Cellar, name: &str) -> Result<()> {
    cellar.load_entry(name)?;
    cellar.remove_entry_file(name)?;
    crate::fault::point("rm-after-commit");
    gc::collect(cellar)?;
    cellar.local().forget(name)
}
