//! Writing stored trees back to disk (G3, G8).
//!
//! Every file is created fresh (`O_EXCL`, no symlink following) relative to
//! an open directory, filled from validated objects, checked against its
//! recorded hash, fsynced, re-read and checked again — before it is given
//! its final mode, owner and time, and long before it becomes visible at its
//! final name.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;

use rustix::fs::{AtFlags, Gid, Mode, OFlags, Timespec, Timestamps, Uid};
use rustix::io::Errno;

use crate::crypto::Keys;
use crate::error::{Error, Result};
use crate::fsx::creds::{Identity, as_root_while};
use crate::fsx::tree::open_dir_at;
use crate::hash::{finish, hasher};
use crate::ops::scan::hash_reader;
use crate::store::object::ObjectStore;
use crate::store::snapshot::{Node, NodeKind};
use crate::users;

/// Who the writes are made as, which decides what ownership can be applied.
#[derive(Debug, Clone)]
pub enum Acting {
    /// Root: owners can be set to anything.
    Root,
    /// A regular user: files are theirs; only the group may be changed.
    User { name: String, gid: u32 },
}

impl Acting {
    pub fn for_identity(id: Identity) -> Acting {
        match id {
            Identity::User { uid, gid } => Acting::User {
                name: users::user_name(uid),
                gid,
            },
            Identity::Me if users::is_root() => Acting::Root,
            Identity::Me => Acting::User {
                name: users::current_user(),
                gid: rustix::process::getegid().as_raw(),
            },
        }
    }
}

#[derive(Debug)]
pub struct Writer<'a> {
    store: &'a ObjectStore,
    keys: Option<&'a Keys>,
    identity: Identity,
    acting: Acting,
    /// Shown in messages, e.g. the destination path.
    shown: String,
    pub warnings: BTreeSet<String>,
}

fn errno(e: Errno, what: &str, shown: &str, rel: &[u8]) -> Error {
    let p = if rel.is_empty() {
        shown.to_owned()
    } else {
        format!("{shown}/{}", String::from_utf8_lossy(rel))
    };
    Error::msg(format!("cannot {what} {p}")).with_source(std::io::Error::from(e))
}

/// Split `a/b/c` into (`a/b`, `c`).
pub fn split_rel(rel: &[u8]) -> (&[u8], &[u8]) {
    match rel.iter().rposition(|&b| b == b'/') {
        Some(i) => (&rel[..i], &rel[i + 1..]),
        None => (b"", rel),
    }
}

/// Open directory `rel` below `base`, one component at a time, never
/// following a symlink.
pub fn open_rel_dir(base: BorrowedFd<'_>, rel: &[u8]) -> rustix::io::Result<OwnedFd> {
    let mut cur = rustix::io::fcntl_dupfd_cloexec(base, 0)?;
    for comp in rel.split(|&b| b == b'/').filter(|c| !c.is_empty()) {
        cur = open_dir_at(cur.as_fd(), OsStr::from_bytes(comp))?;
    }
    Ok(cur)
}

fn timestamps(mtime_ns: i64) -> Timestamps {
    Timestamps {
        last_access: Timespec {
            tv_sec: 0,
            tv_nsec: rustix::fs::UTIME_OMIT,
        },
        last_modification: Timespec {
            tv_sec: mtime_ns.div_euclid(1_000_000_000),
            tv_nsec: mtime_ns.rem_euclid(1_000_000_000) as _,
        },
    }
}

/// A fresh temporary name for staging inside a directory.
pub fn stage_name(what: &str) -> OsString {
    OsString::from(format!(".cellar-{what}-{}", crate::fsx::random_suffix()))
}

impl<'a> Writer<'a> {
    pub fn new(
        store: &'a ObjectStore,
        keys: Option<&'a Keys>,
        identity: Identity,
        shown: String,
    ) -> Self {
        Writer {
            store,
            keys,
            identity,
            acting: Acting::for_identity(identity),
            shown,
            warnings: BTreeSet::new(),
        }
    }

    /// Create `name` inside `parent` from `nodes` (the root node first). The
    /// name must not exist yet.
    pub fn build(&mut self, parent: BorrowedFd<'_>, name: &OsStr, nodes: &[Node]) -> Result<()> {
        let root = nodes.first().ok_or_else(|| Error::corrupt("empty root"))?;
        match &root.kind {
            NodeKind::File { .. } => return self.write_file(parent, name, root),
            NodeKind::Symlink { .. } => return self.make_symlink(parent, name, root),
            NodeKind::Dir { .. } => {}
        }
        rustix::fs::mkdirat(parent, name, Mode::from_raw_mode(0o700))
            .map_err(|e| errno(e, "create", &self.shown, b""))?;
        let base = open_dir_at(parent, name).map_err(|e| errno(e, "open", &self.shown, b""))?;
        for n in &nodes[1..] {
            let (prel, leaf) = split_rel(&n.path);
            let pdir = open_rel_dir(base.as_fd(), prel)
                .map_err(|e| errno(e, "open", &self.shown, prel))?;
            let leaf = OsStr::from_bytes(leaf);
            match &n.kind {
                NodeKind::Dir { .. } => {
                    rustix::fs::mkdirat(&pdir, leaf, Mode::from_raw_mode(0o700))
                        .map_err(|e| errno(e, "create", &self.shown, &n.path))?
                }
                NodeKind::File { .. } => self.write_file(pdir.as_fd(), leaf, n)?,
                NodeKind::Symlink { .. } => self.make_symlink(pdir.as_fd(), leaf, n)?,
            }
        }
        self.finish_dirs(base.as_fd(), nodes)
    }

    /// Apply mode, owner and mtime to every directory node, deepest first
    /// (creating children changes a directory's mtime, and a read-only
    /// directory could not receive children).
    pub fn finish_dirs(&mut self, base: BorrowedFd<'_>, nodes: &[Node]) -> Result<()> {
        for n in nodes.iter().rev() {
            if let NodeKind::Dir { mode } = n.kind {
                let fd = open_rel_dir(base, &n.path)
                    .map_err(|e| errno(e, "open", &self.shown, &n.path))?;
                self.apply_owner_fd(fd.as_fd(), n);
                rustix::fs::fchmod(&fd, Mode::from_raw_mode(mode))
                    .map_err(|e| errno(e, "set the mode of", &self.shown, &n.path))?;
                rustix::fs::futimens(&fd, &timestamps(n.mtime))
                    .map_err(|e| errno(e, "set the time of", &self.shown, &n.path))?;
                rustix::fs::fsync(&fd).map_err(|e| errno(e, "flush", &self.shown, &n.path))?;
            }
        }
        Ok(())
    }

    fn read_chunk(&self, id: &crate::hash::Hash) -> Result<Vec<u8>> {
        let (store, keys) = (self.store, self.keys);
        as_root_while(self.identity, || store.get(id, keys))
    }

    /// Create the regular file `name` in `dir` (must not exist) from `node`.
    pub fn write_file(&mut self, dir: BorrowedFd<'_>, name: &OsStr, node: &Node) -> Result<()> {
        let NodeKind::File {
            mode,
            size,
            hash,
            chunks,
        } = &node.kind
        else {
            return Err(Error::msg("internal error: write_file on a non-file"));
        };
        let fd = rustix::fs::openat(
            dir,
            name,
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|e| errno(e, "create", &self.shown, &node.path))?;
        let mut file = File::from(fd);
        let shown_file = || format!("{}/{}", self.shown, String::from_utf8_lossy(&node.path));
        let mut h = hasher(None);
        let mut total = 0u64;
        for id in chunks {
            let data = self.read_chunk(id)?;
            h.update(&data);
            total += data.len() as u64;
            file.write_all(&data)
                .map_err(|e| Error::msg(format!("cannot write {}", shown_file())).with_source(e))?;
        }
        if total != *size || finish(&h) != *hash {
            return Err(Error::corrupt(format!(
                "{} does not match its recorded hash in the cellar",
                shown_file()
            )));
        }
        file.sync_all()
            .map_err(|e| Error::msg(format!("cannot flush {}", shown_file())).with_source(e))?;
        file.seek(SeekFrom::Start(0))
            .map_err(|e| Error::msg(format!("cannot re-read {}", shown_file())).with_source(e))?;
        let (h2, n2) = hash_reader(&mut file)
            .map_err(|e| Error::msg(format!("cannot re-read {}", shown_file())).with_source(e))?;
        if n2 != *size || h2 != *hash {
            return Err(Error::corrupt(format!(
                "{} reads back differently from what was written; the disk may be failing",
                shown_file()
            )));
        }
        self.apply_owner_fd(file.as_fd(), node);
        rustix::fs::fchmod(&file, Mode::from_raw_mode(*mode))
            .map_err(|e| errno(e, "set the mode of", &self.shown, &node.path))?;
        rustix::fs::futimens(&file, &timestamps(node.mtime))
            .map_err(|e| errno(e, "set the time of", &self.shown, &node.path))?;
        Ok(())
    }

    pub fn make_symlink(&mut self, dir: BorrowedFd<'_>, name: &OsStr, node: &Node) -> Result<()> {
        let NodeKind::Symlink { target } = &node.kind else {
            return Err(Error::msg("internal error: make_symlink on a non-symlink"));
        };
        rustix::fs::symlinkat(OsStr::from_bytes(target), dir, name)
            .map_err(|e| errno(e, "create link", &self.shown, &node.path))?;
        if let Some((uid, gid)) = self.owner_ids(node)
            && let Err(e) = rustix::fs::chownat(dir, name, uid, gid, AtFlags::SYMLINK_NOFOLLOW)
        {
            self.owner_warning(node, e);
        }
        rustix::fs::utimensat(
            dir,
            name,
            &timestamps(node.mtime),
            AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(|e| errno(e, "set the time of", &self.shown, &node.path))?;
        Ok(())
    }

    /// The ownership to apply, or `None` when there is nothing to change.
    fn owner_ids(&mut self, node: &Node) -> Option<(Option<Uid>, Option<Gid>)> {
        match &self.acting {
            Acting::Root => {
                let uid = users::uid_of(&node.user).unwrap_or_else(|| {
                    self.warnings.insert(format!(
                        "user {:?} does not exist here; its files are owned by root",
                        node.user
                    ));
                    0
                });
                let gid = users::gid_of(&node.group).unwrap_or_else(|| {
                    self.warnings.insert(format!(
                        "group {:?} does not exist here; its files get group root",
                        node.group
                    ));
                    0
                });
                Some((Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid))))
            }
            Acting::User { name, gid } => {
                if &node.user != name {
                    self.warnings.insert(format!(
                        "files stored as owned by {:?} were restored as owned by {name:?} (restoring without root)",
                        node.user
                    ));
                }
                match users::gid_of(&node.group) {
                    Some(g) if g != *gid => Some((None, Some(Gid::from_raw(g)))),
                    _ => None,
                }
            }
        }
    }

    fn owner_warning(&mut self, node: &Node, e: Errno) {
        self.warnings.insert(format!(
            "could not give files to {}:{} ({e}); left with the current owner",
            node.user, node.group
        ));
    }

    fn apply_owner_fd(&mut self, fd: BorrowedFd<'_>, node: &Node) {
        if let Some((uid, gid)) = self.owner_ids(node)
            && let Err(e) = rustix::fs::fchown(fd, uid, gid)
        {
            self.owner_warning(node, e);
        }
    }
}
