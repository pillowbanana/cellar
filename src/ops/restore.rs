//! Restoring entries (G3, G4, G5, G8).

use std::ffi::OsStr;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rustix::fs::{FileType, Mode};
use serde::Serialize;

use crate::config::Mode as RestoreMode;
use crate::crypto::Keys;
use crate::error::{Error, Result};
use crate::fsx::creds::{identity_for, with_identity};
use crate::fsx::space::{Needs, Verdict};
use crate::fsx::tree::{
    Exchange, file_type, is_fuse, list_dir, open_dir_at, open_dir_path, open_file_at,
    remove_tree_at, rename_exchange, rename_noreplace, try_stat_at,
};
use crate::ops::diff::{Change, ChangeKind, diff_nodes};
use crate::ops::materialize::{Writer, open_rel_dir, split_rel, stage_name};
use crate::ops::scan::{Content, build_excludes, hash_reader, scan, scan_at};
use crate::ops::{resolve_version, undo};
use crate::paths::{self, RootPath};
use crate::store::Cellar;
use crate::store::object::ObjectStore;
use crate::store::snapshot::{Node, NodeKind, RootRecord, SnapId, Tree};

#[derive(Debug, Clone, Serialize)]
pub struct RootPlan {
    #[serde(skip)]
    pub index: usize,
    pub path: String,
    pub dest: PathBuf,
    pub exists: bool,
    pub changes: Vec<Change>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RestorePlan {
    pub entry: String,
    pub snapshot: SnapId,
    pub encrypted: bool,
    pub mode: RestoreMode,
    #[serde(skip)]
    pub tree: Tree,
    pub roots: Vec<RootPlan>,
    pub warnings: Vec<String>,
    /// Problems that prevent the restore.
    pub blockers: Vec<String>,
}

impl RestorePlan {
    pub fn has_changes(&self) -> bool {
        self.roots.iter().any(|r| !r.changes.is_empty())
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RestoreReport {
    pub entry: String,
    pub snapshot: SnapId,
    pub undo: Option<String>,
    pub restored: Vec<String>,
    pub warnings: Vec<String>,
}

fn live_bytes(nodes: &[Node]) -> u64 {
    nodes
        .iter()
        .map(|n| match n.kind {
            NodeKind::File { size, .. } => size,
            _ => 0,
        })
        .sum()
}

/// Work out what restoring `name` (at `version`, or the current version)
/// would do, without changing anything.
pub fn plan(
    cellar: &Cellar,
    name: &str,
    version: Option<&str>,
    mode: Option<RestoreMode>,
    keys: Option<&Keys>,
) -> Result<RestorePlan> {
    let def = cellar.load_entry(name)?;
    let id = resolve_version(&def, name, version)?;
    let snap = cellar.load_snapshot(name, &id)?;
    let tree = cellar.tree_of(&snap, keys)?;
    let mode = mode.unwrap_or(def.mode);
    let mut plan = RestorePlan {
        entry: name.to_owned(),
        snapshot: id,
        encrypted: snap.encrypted,
        mode,
        tree: Tree::new(Vec::new()),
        roots: Vec::new(),
        warnings: Vec::new(),
        blockers: Vec::new(),
    };
    let mut needs = Needs::default();
    let owners = crate::users::is_root();
    for (index, r) in tree.roots.iter().enumerate() {
        let shown = r.path.to_string();
        let dest = match r.path.resolve() {
            Ok(d) => d,
            Err(e) => {
                plan.blockers.push(format!("{shown}: {e}"));
                continue;
            }
        };
        if let Err(e) = paths::check_allowed(&dest, cellar.root()) {
            plan.blockers.push(format!("{shown}: {e}"));
            continue;
        }
        if let RootPath::Home { user, .. } = &r.path
            && !r.path.home_dir().is_some_and(|h| h.is_dir())
        {
            plan.blockers.push(format!(
                "{shown}: the home directory of {user} does not exist"
            ));
            continue;
        }
        let parent = paths::split(&dest)?.0;
        if let Err(e) = identity_for(parent) {
            plan.blockers.push(format!("{shown}: {e}"));
            continue;
        }
        if !crate::users::is_root() {
            let at = crate::fsx::space::nearest_existing(parent);
            if rustix::fs::access(&at, rustix::fs::Access::WRITE_OK).is_err() {
                plan.blockers.push(format!(
                    "{shown}: no permission to write in {} (run with sudo)",
                    at.display()
                ));
                continue;
            }
        }
        let live = match scan(&dest, &r.exclude, Content::Hash) {
            Ok(l) => l,
            Err(e) => {
                let hint = e.hint().map(|h| format!(" ({h})")).unwrap_or_default();
                plan.blockers.push(format!("{shown}: {e}{hint}"));
                continue;
            }
        };
        let mut changes = diff_nodes(
            live.as_ref().map(|l| l.nodes.as_slice()),
            Some(&r.nodes),
            owners,
        );
        if mode == RestoreMode::Merge {
            changes.retain(|c| c.kind != ChangeKind::Removed);
        }
        if !changes.is_empty() {
            let stored = live_bytes(&r.nodes);
            needs.add(&dest, stored)?;
            if let Some(l) = &live {
                needs.add(cellar.root(), live_bytes(&l.nodes))?;
            }
            if is_fuse(&dest) {
                plan.warnings.push(format!(
                    "{shown} is on a FUSE filesystem: it will be replaced, but not atomically"
                ));
            }
        }
        plan.roots.push(RootPlan {
            index,
            path: shown,
            exists: live.is_some(),
            dest,
            changes,
        });
    }
    for v in needs.verdicts() {
        match v {
            Verdict::Insufficient { .. } => plan.blockers.extend(v.message()),
            Verdict::Low { .. } => plan.warnings.extend(v.message()),
            Verdict::Ok => {}
        }
    }
    plan.tree = tree;
    Ok(plan)
}

/// Carry out a plan. The caller holds the exclusive lock and has shown the
/// plan to the user.
pub fn execute(cellar: &Cellar, plan: &RestorePlan, keys: Option<&Keys>) -> Result<RestoreReport> {
    if let Some(b) = plan.blockers.first() {
        return Err(Error::msg(format!("cannot restore {}: {b}", plan.entry)));
    }
    let mut report = RestoreReport {
        entry: plan.entry.clone(),
        snapshot: plan.snapshot.clone(),
        undo: None,
        restored: Vec::new(),
        warnings: plan.warnings.clone(),
    };
    for r in &plan.roots {
        tidy(&r.dest, &mut report.warnings);
    }
    let changed: Vec<&RootPlan> = plan
        .roots
        .iter()
        .filter(|r| !r.changes.is_empty())
        .collect();
    if changed.is_empty() {
        cellar
            .local()
            .record(&plan.entry, &plan.snapshot, &plan.tree, "restore")?;
        return Ok(report);
    }
    if plan.encrypted && keys.is_none() {
        return Err(Error::locked(format!("entry {} is encrypted", plan.entry)));
    }

    // G5: capture everything that is about to be replaced, before touching it.
    let targets: Vec<undo::Target> = changed
        .iter()
        .map(|r| {
            let rec = &plan.tree.roots[r.index];
            undo::Target {
                path: rec.path.clone(),
                dest: r.dest.clone(),
                exclude: rec.exclude.clone(),
            }
        })
        .collect();
    let undo_id = undo::capture(
        cellar,
        &plan.entry,
        plan.encrypted,
        plan.snapshot.as_str(),
        &targets,
        if plan.encrypted { keys } else { None },
    )?;
    report.undo = Some(undo_id.clone());
    crate::fault::point("restore-after-undo");

    for r in changed {
        let rec = &plan.tree.roots[r.index];
        let mut warnings = Vec::new();
        apply_root(
            cellar.objects(),
            keys,
            rec,
            &r.dest,
            plan.mode,
            &mut warnings,
        )
        .map_err(|e| {
            let done = if report.restored.is_empty() {
                String::new()
            } else {
                format!(" (already restored: {})", report.restored.join(", "))
            };
            e.context(format!("restoring {}{done}", r.path))
                .with_hint(format!(
                    "`cellar undo {undo_id}` puts back what was replaced"
                ))
        })?;
        report.warnings.extend(warnings);
        report.restored.push(r.path.clone());
    }
    cellar
        .local()
        .record(&plan.entry, &plan.snapshot, &plan.tree, "restore")?;
    undo::prune(cellar)?;
    Ok(report)
}

/// Make the live root at `dest` match `rec` (from `store`).
pub fn apply_root(
    store: &ObjectStore,
    keys: Option<&Keys>,
    rec: &RootRecord,
    dest: &Path,
    mode: RestoreMode,
    warnings: &mut Vec<String>,
) -> Result<()> {
    let (parent, name) = paths::split(dest)?;
    let identity = identity_for(parent)?;
    with_identity(identity, || {
        if !parent.is_dir() {
            std::fs::create_dir_all(parent).map_err(|e| {
                Error::msg(format!("cannot create {}", parent.display())).with_source(e)
            })?;
        }
        let pfd = open_dir_path(parent)?;
        remove_leftovers(pfd.as_fd(), parent, warnings);
        let mut w = Writer::new(store, keys, identity, dest.display().to_string());
        let existing = try_stat_at(pfd.as_fd(), name).map_err(|e| {
            Error::msg(format!("cannot stat {}", dest.display()))
                .with_source(std::io::Error::from(e))
        })?;
        let root_is_dir = matches!(
            rec.nodes.first().map(|n| &n.kind),
            Some(NodeKind::Dir { .. })
        );
        let live_is_dir = existing
            .as_ref()
            .is_some_and(|s| file_type(s) == FileType::Directory);
        if mode == RestoreMode::Merge && root_is_dir && live_is_dir {
            merge_into(pfd.as_fd(), name, rec, &mut w, dest)?;
        } else {
            mirror_replace(
                pfd.as_fd(),
                name,
                rec,
                &mut w,
                dest,
                existing.is_some(),
                warnings,
            )?;
        }
        rustix::fs::fsync(&pfd).map_err(|e| {
            Error::msg(format!("cannot flush {}", parent.display()))
                .with_source(std::io::Error::from(e))
        })?;
        warnings.extend(w.warnings);
        Ok(())
    })
}

/// Whether `name` is one of cellar's own staging names (`.cellar-<what>-<16 hex>`).
fn is_leftover(name: &[u8]) -> bool {
    let Some(rest) = name.strip_prefix(b".cellar-") else {
        return false;
    };
    let Some(dash) = rest.iter().position(|&b| b == b'-') else {
        return false;
    };
    let (what, hex) = (&rest[..dash], &rest[dash + 1..]);
    matches!(what, b"stage" | b"old" | b"file" | b"link")
        && hex.len() == 16
        && hex
            .iter()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Remove leftovers next to `dest`, with the right identity (G8).
fn tidy(dest: &Path, warnings: &mut Vec<String>) {
    let Ok((parent, _)) = paths::split(dest) else {
        return;
    };
    let Ok(identity) = identity_for(parent) else {
        return;
    };
    let _ = with_identity(identity, || {
        if let Ok(pfd) = open_dir_path(parent) {
            remove_leftovers(pfd.as_fd(), parent, warnings);
        }
        Ok(())
    });
}

/// Remove staging copies left next to destinations by an interrupted
/// restore (their content is in the undo record or in place).
fn remove_leftovers(pfd: BorrowedFd<'_>, parent: &Path, warnings: &mut Vec<String>) {
    let Ok(names) = list_dir(pfd) else {
        return;
    };
    for n in names.iter().filter(|n| is_leftover(n.as_bytes())) {
        let name = OsStr::from_bytes(n.as_bytes());
        if remove_tree_at(pfd, name).is_ok() {
            warnings.push(format!(
                "removed {} left behind by an interrupted restore",
                parent.join(name).display()
            ));
        }
    }
}

/// Structural comparison of what was built with what was asked for.
fn verify_built(
    parent: BorrowedFd<'_>,
    stage: &OsStr,
    dest: &Path,
    rec: &RootRecord,
) -> Result<()> {
    let built = scan_at(parent, stage, dest, &[], Content::None)?
        .ok_or_else(|| Error::msg("staged copy vanished"))?;
    let same = built.nodes.len() == rec.nodes.len()
        && built.nodes.iter().zip(&rec.nodes).all(|(a, b)| {
            a.path == b.path
                && match (&a.kind, &b.kind) {
                    (NodeKind::Dir { mode: m1 }, NodeKind::Dir { mode: m2 }) => m1 == m2,
                    (
                        NodeKind::File {
                            mode: m1, size: s1, ..
                        },
                        NodeKind::File {
                            mode: m2, size: s2, ..
                        },
                    ) => m1 == m2 && s1 == s2,
                    (NodeKind::Symlink { target: t1 }, NodeKind::Symlink { target: t2 }) => {
                        t1 == t2
                    }
                    _ => false,
                }
        });
    if same {
        Ok(())
    } else {
        Err(Error::corrupt(format!(
            "the staged copy of {} does not match the snapshot",
            dest.display()
        )))
    }
}

fn io(e: rustix::io::Errno, what: &str, p: &Path) -> Error {
    Error::msg(format!("cannot {what} {}", p.display())).with_source(std::io::Error::from(e))
}

fn mirror_replace(
    pfd: BorrowedFd<'_>,
    name: &OsStr,
    rec: &RootRecord,
    w: &mut Writer<'_>,
    dest: &Path,
    exists: bool,
    warnings: &mut Vec<String>,
) -> Result<()> {
    let stage = stage_name("stage");
    let built = w
        .build(pfd, &stage, &rec.nodes)
        .and_then(|()| verify_built(pfd, &stage, dest, rec));
    if let Err(e) = built {
        let _ = remove_tree_at(pfd, &stage);
        return Err(e);
    }
    crate::fault::point("restore-before-swap");
    if !exists {
        return rename_noreplace(pfd, &stage, name).map_err(|e| io(e, "move into place", dest));
    }
    let old = match rename_exchange(pfd, &stage, name).map_err(|e| io(e, "swap in", dest))? {
        Exchange::Done => stage,
        Exchange::Unsupported => {
            warnings.push(format!(
                "{}: the filesystem cannot swap atomically; replaced in two steps",
                dest.display()
            ));
            let old = stage_name("old");
            rustix::fs::renameat(pfd, name, pfd, &old).map_err(|e| io(e, "move aside", dest))?;
            rename_noreplace(pfd, &stage, name).map_err(|e| io(e, "move into place", dest))?;
            old
        }
    };
    crate::fault::point("restore-after-swap");
    if !rec.exclude.is_empty() {
        preserve_excluded(pfd, &old, name, dest, &rec.exclude)?;
    }
    remove_tree_at(pfd, &old).map_err(|e| io(e, "remove the previous copy of", dest))
}

/// After a mirror swap, move paths excluded from the entry from the old copy
/// back into the new one: excluded means "not cellar's business", so a
/// restore must not delete them.
fn preserve_excluded(
    pfd: BorrowedFd<'_>,
    old: &OsStr,
    new: &OsStr,
    dest: &Path,
    exclude: &[String],
) -> Result<()> {
    let ex = build_excludes(dest, exclude)?;
    let Ok(old_fd) = open_dir_at(pfd, old) else {
        return Ok(());
    };
    let Ok(new_fd) = open_dir_at(pfd, new) else {
        return Ok(());
    };
    let mut stack: Vec<Vec<u8>> = vec![Vec::new()];
    while let Some(rel) = stack.pop() {
        let odir = open_rel_dir(old_fd.as_fd(), &rel).map_err(|e| io(e, "open", dest))?;
        for child in list_dir(odir.as_fd()).map_err(|e| io(e, "list", dest))? {
            let mut crel = rel.clone();
            if !crel.is_empty() {
                crel.push(b'/');
            }
            crel.extend_from_slice(child.as_bytes());
            let cname = OsStr::from_bytes(child.as_bytes());
            let Some(st) = try_stat_at(odir.as_fd(), cname).map_err(|e| io(e, "stat", dest))?
            else {
                continue;
            };
            let is_dir = file_type(&st) == FileType::Directory;
            if ex
                .matched(Path::new(OsStr::from_bytes(&crel)), is_dir)
                .is_ignore()
            {
                let ndir = ensure_rel_dir(new_fd.as_fd(), odir.as_fd(), &rel, old_fd.as_fd())
                    .map_err(|e| io(e, "prepare", dest))?;
                if try_stat_at(ndir.as_fd(), cname)
                    .map_err(|e| io(e, "stat", dest))?
                    .is_none()
                {
                    rustix::fs::renameat(&odir, cname, &ndir, cname)
                        .map_err(|e| io(e, "keep excluded path in", dest))?;
                }
            } else if is_dir {
                stack.push(crel);
            }
        }
    }
    Ok(())
}

/// Open `rel` under `new_base`, creating missing directories with the modes
/// they have under `old_base`.
fn ensure_rel_dir(
    new_base: BorrowedFd<'_>,
    _odir: BorrowedFd<'_>,
    rel: &[u8],
    old_base: BorrowedFd<'_>,
) -> rustix::io::Result<std::os::fd::OwnedFd> {
    let mut cur = rustix::io::fcntl_dupfd_cloexec(new_base, 0)?;
    let mut prefix: Vec<u8> = Vec::new();
    for comp in rel.split(|&b| b == b'/').filter(|c| !c.is_empty()) {
        if !prefix.is_empty() {
            prefix.push(b'/');
        }
        prefix.extend_from_slice(comp);
        let c = OsStr::from_bytes(comp);
        if try_stat_at(cur.as_fd(), c)?.is_none() {
            let mode = open_rel_dir(old_base, &prefix)
                .and_then(rustix::fs::fstat)
                .map_or(0o700, |s| s.st_mode & 0o1777);
            rustix::fs::mkdirat(&cur, c, Mode::from_raw_mode(mode))?;
        }
        cur = open_dir_at(cur.as_fd(), c)?;
    }
    Ok(cur)
}

/// Merge mode: write every stored path into the existing directory, each file
/// replaced atomically; never delete anything else.
fn merge_into(
    pfd: BorrowedFd<'_>,
    name: &OsStr,
    rec: &RootRecord,
    w: &mut Writer<'_>,
    dest: &Path,
) -> Result<()> {
    let base = open_dir_at(pfd, name).map_err(|e| io(e, "open", dest))?;
    for n in &rec.nodes[1..] {
        let (prel, leaf) = split_rel(&n.path);
        let pdir = open_rel_dir(base.as_fd(), prel).map_err(|e| io(e, "open", dest))?;
        let leaf = OsStr::from_bytes(leaf);
        let existing = try_stat_at(pdir.as_fd(), leaf).map_err(|e| io(e, "stat", dest))?;
        let existing_type = existing.as_ref().map(file_type);
        match &n.kind {
            NodeKind::Dir { .. } => match existing_type {
                Some(FileType::Directory) => {}
                Some(_) => {
                    remove_tree_at(pdir.as_fd(), leaf).map_err(|e| io(e, "replace", dest))?;
                    rustix::fs::mkdirat(&pdir, leaf, Mode::from_raw_mode(0o700))
                        .map_err(|e| io(e, "create", dest))?;
                }
                None => rustix::fs::mkdirat(&pdir, leaf, Mode::from_raw_mode(0o700))
                    .map_err(|e| io(e, "create", dest))?,
            },
            NodeKind::File {
                size, hash, mode, ..
            } => {
                if existing_type == Some(FileType::RegularFile)
                    && let Some(st) = &existing
                {
                    let same_meta = u64::try_from(st.st_size).ok() == Some(*size)
                        && st.st_mode & 0o1777 == *mode;
                    if same_meta && same_content(pdir.as_fd(), leaf, *hash) {
                        continue;
                    }
                }
                let tmp = stage_name("file");
                if let Err(e) = w.write_file(pdir.as_fd(), &tmp, n) {
                    let _ = remove_tree_at(pdir.as_fd(), &tmp);
                    return Err(e);
                }
                if existing_type == Some(FileType::Directory) {
                    remove_tree_at(pdir.as_fd(), leaf).map_err(|e| io(e, "replace", dest))?;
                }
                rustix::fs::renameat(&pdir, &tmp, &pdir, leaf)
                    .map_err(|e| io(e, "move into place", dest))?;
            }
            NodeKind::Symlink { .. } => {
                let tmp = stage_name("link");
                w.make_symlink(pdir.as_fd(), &tmp, n)?;
                if existing_type == Some(FileType::Directory) {
                    remove_tree_at(pdir.as_fd(), leaf).map_err(|e| io(e, "replace", dest))?;
                }
                rustix::fs::renameat(&pdir, &tmp, &pdir, leaf)
                    .map_err(|e| io(e, "move into place", dest))?;
            }
        }
    }
    w.finish_dirs(base.as_fd(), &rec.nodes)
}

fn same_content(dir: BorrowedFd<'_>, name: &OsStr, hash: crate::hash::Hash) -> bool {
    let Ok(fd) = open_file_at(dir, name) else {
        return false;
    };
    let mut f = std::fs::File::from(fd);
    hash_reader(&mut f).is_ok_and(|(h, _)| h == hash)
}

#[cfg(test)]
mod tests {
    #[test]
    fn leftover_names() {
        assert!(super::is_leftover(b".cellar-stage-0123456789abcdef"));
        assert!(super::is_leftover(b".cellar-old-0123456789abcdef"));
        assert!(!super::is_leftover(b".cellar-stage-0123"));
        assert!(!super::is_leftover(b".cellar-other-0123456789abcdef"));
        assert!(!super::is_leftover(b"cellar-stage-0123456789abcdef"));
    }
}
