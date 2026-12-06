//! Directory-fd based operations.
//!
//! Inside a root, cellar never resolves a path from the top again: every
//! step is relative to an already opened directory and refuses to follow a
//! symlink. A tree that changes under cellar's feet can make an operation
//! fail, but never redirect it somewhere else.

use std::ffi::{CString, OsStr};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use rustix::fs::{AtFlags, FileType, Mode, OFlags, RenameFlags, Stat};
use rustix::io::Errno;

use crate::error::{Context, Error, Result};

pub fn cstr(name: &OsStr) -> Result<CString> {
    CString::new(name.as_bytes())
        .map_err(|_| Error::msg(format!("file name contains a NUL byte: {name:?}")))
}

/// Open a directory by path, following symlinks (used only for the parent of
/// a root, after the identity switch of G8).
pub fn open_dir_path(p: &Path) -> Result<OwnedFd> {
    rustix::fs::open(
        p,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ctx(|| format!("cannot open directory {}", p.display()))
}

/// Open a subdirectory without following a symlink.
pub fn open_dir_at(dir: BorrowedFd<'_>, name: &OsStr) -> rustix::io::Result<OwnedFd> {
    rustix::fs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

/// Open a regular file for reading without following a symlink. NONBLOCK
/// keeps a FIFO swapped in at the last moment from hanging the process.
pub fn open_file_at(dir: BorrowedFd<'_>, name: &OsStr) -> rustix::io::Result<OwnedFd> {
    rustix::fs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

pub fn stat_at(dir: BorrowedFd<'_>, name: &OsStr) -> rustix::io::Result<Stat> {
    rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)
}

/// `None` if the name does not exist.
pub fn try_stat_at(dir: BorrowedFd<'_>, name: &OsStr) -> rustix::io::Result<Option<Stat>> {
    match stat_at(dir, name) {
        Ok(s) => Ok(Some(s)),
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(e),
    }
}

pub fn file_type(st: &Stat) -> FileType {
    FileType::from_raw_mode(st.st_mode)
}

/// Names in a directory, sorted bytewise, without `.` and `..`.
pub fn list_dir(dir: BorrowedFd<'_>) -> rustix::io::Result<Vec<CString>> {
    let mut names = Vec::new();
    for ent in rustix::fs::Dir::read_from(dir)? {
        let ent = ent?;
        let n = ent.file_name();
        if n.to_bytes() == b"." || n.to_bytes() == b".." {
            continue;
        }
        names.push(n.to_owned());
    }
    names.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    Ok(names)
}

/// Remove `name` inside `dir` and everything under it, never following
/// symlinks.
pub fn remove_tree_at(dir: BorrowedFd<'_>, name: &OsStr) -> rustix::io::Result<()> {
    let st = match stat_at(dir, name) {
        Ok(s) => s,
        Err(Errno::NOENT) => return Ok(()),
        Err(e) => return Err(e),
    };
    if file_type(&st) == FileType::Directory {
        let sub = open_dir_at(dir, name)?;
        // A read-only directory of ours cannot be emptied until it is
        // writable; if it is not ours, the unlinks below fail anyway.
        let _ = rustix::fs::fchmod(&sub, Mode::from_raw_mode(0o700));
        for child in list_dir(sub.as_fd())? {
            remove_tree_at(sub.as_fd(), OsStr::from_bytes(child.as_bytes()))?;
        }
        drop(sub);
        rustix::fs::unlinkat(dir, name, AtFlags::REMOVEDIR)
    } else {
        rustix::fs::unlinkat(dir, name, AtFlags::empty())
    }
}

/// Outcome of trying to swap two names atomically.
#[derive(Debug, PartialEq, Eq)]
pub enum Exchange {
    Done,
    /// The filesystem does not support `RENAME_EXCHANGE`.
    Unsupported,
}

pub fn rename_exchange(dir: BorrowedFd<'_>, a: &OsStr, b: &OsStr) -> rustix::io::Result<Exchange> {
    match rustix::fs::renameat_with(dir, a, dir, b, RenameFlags::EXCHANGE) {
        Ok(()) => Ok(Exchange::Done),
        Err(Errno::INVAL | Errno::NOSYS | Errno::OPNOTSUPP) => Ok(Exchange::Unsupported),
        Err(e) => Err(e),
    }
}

/// Rename `from` to `to` in the same directory, failing if `to` exists.
pub fn rename_noreplace(dir: BorrowedFd<'_>, from: &OsStr, to: &OsStr) -> rustix::io::Result<()> {
    match rustix::fs::renameat_with(dir, from, dir, to, RenameFlags::NOREPLACE) {
        Err(Errno::INVAL | Errno::NOSYS | Errno::OPNOTSUPP) => {
            // No RENAME_NOREPLACE (FUSE): check, then rename. The window is
            // tiny and we hold the cellar lock.
            if try_stat_at(dir, to)?.is_some() {
                return Err(Errno::EXIST);
            }
            rustix::fs::renameat(dir, from, dir, to)
        }
        other => other,
    }
}

pub fn fsync_fd(fd: BorrowedFd<'_>) -> rustix::io::Result<()> {
    rustix::fs::fsync(fd)
}

/// Whether a filesystem is FUSE (where rename/fsync guarantees are weaker).
pub fn is_fuse(p: &Path) -> bool {
    const FUSE_SUPER_MAGIC: i64 = 0x6573_5546;
    let at = super::space::nearest_existing(p);
    #[allow(clippy::unnecessary_cast)]
    rustix::fs::statfs(&at).is_ok_and(|s| s.f_type as i64 == FUSE_SUPER_MAGIC)
}
