//! Walking a live root (FORMAT §6.2, G2).
//!
//! The parent of a root is opened by path with the identity of G8; from there
//! everything is relative to open directory descriptors and never follows a
//! symlink. Files are read while walking, through the descriptor that was
//! checked, so what is recorded is what was read.

use std::ffi::OsStr;
use std::fs::File;
use std::io::Read;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use ignore::gitignore::{Gitignore, GitignoreBuilder};
use rustix::fs::{FileType, Stat};
use rustix::io::Errno;

use crate::crypto::Keys;
use crate::error::{Error, Result};
use crate::fsx::creds::{identity_for, with_identity};
use crate::fsx::tree::{
    file_type, list_dir, open_dir_at, open_dir_path, open_file_at, stat_at, try_stat_at,
};
use crate::hash::{Hash, finish, hasher};
use crate::paths;
use crate::store::object::{CHUNK_AVG, CHUNK_MAX, CHUNK_MIN, ObjectStore, PutStats};
use crate::store::snapshot::{Node, NodeKind};
use crate::users::{group_name, user_name};

/// Optional in-memory hash cache for long-running processes (the watcher).
/// Keyed by device and inode, valid only while size, mtime and ctime are
/// unchanged; ctime cannot be set from user space, so a modified file always
/// misses.
type CacheKey = (u64, u64);
type CacheVal = (i64, i64, u64, i64, u64, Hash);
static HASH_CACHE: std::sync::Mutex<Option<std::collections::HashMap<CacheKey, CacheVal>>> =
    std::sync::Mutex::new(None);
const HASH_CACHE_MAX: usize = 200_000;

pub fn enable_hash_cache() {
    if let Ok(mut c) = HASH_CACHE.lock() {
        c.get_or_insert_with(std::collections::HashMap::new);
    }
}

fn cache_val(st: &Stat, h: Hash) -> CacheVal {
    (
        st.st_size,
        st.st_mtime,
        st.st_mtime_nsec,
        st.st_ctime,
        st.st_ctime_nsec,
        h,
    )
}

fn cache_get(st: &Stat) -> Option<Hash> {
    let c = HASH_CACHE.lock().ok()?;
    let v = c.as_ref()?.get(&(st.st_dev, st.st_ino))?;
    (cache_val(st, v.5) == *v).then_some(v.5)
}

fn cache_put(st: &Stat, h: Hash) {
    if let Ok(mut c) = HASH_CACHE.lock()
        && let Some(map) = c.as_mut()
    {
        if map.len() >= HASH_CACHE_MAX {
            map.clear();
        }
        map.insert((st.st_dev, st.st_ino), cache_val(st, h));
    }
}

/// How many times a file that changes while being read is retried (G2).
const RETRIES: usize = 3;

/// What to do with the content of each regular file.
pub enum Content<'a> {
    /// Hash it (status, diff, verification).
    Hash,
    /// Chunk it into an object store (save, undo capture).
    Store {
        store: &'a ObjectStore,
        keys: Option<&'a Keys>,
        stats: &'a mut PutStats,
    },
    /// Read at most the first bytes and hand them to a callback (preflight);
    /// the recorded hash is meaningless.
    Sniff(&'a mut dyn FnMut(&[u8], &[u8])),
    /// Do not read at all (structural checks); the recorded hash is meaningless.
    None,
}

impl std::fmt::Debug for Content<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Content::Hash => "Hash",
            Content::Store { .. } => "Store",
            Content::Sniff(_) => "Sniff",
            Content::None => "None",
        })
    }
}

/// Number of bytes `Content::Sniff` reads.
pub const SNIFF_LEN: usize = 64 << 10;

#[derive(Debug, Default)]
pub struct ScanOutput {
    pub nodes: Vec<Node>,
    /// Paths skipped because of their type (sockets, FIFOs, devices).
    pub skipped: Vec<String>,
    /// Files with setuid/setgid bits (not stored).
    pub setuid: Vec<String>,
    /// Number of files with more than one hard link.
    pub hardlinks: u64,
}

pub fn build_excludes(root: &Path, patterns: &[String]) -> Result<Gitignore> {
    let mut b = GitignoreBuilder::new(root);
    for p in patterns {
        b.add_line(None, p)
            .map_err(|e| Error::usage(format!("invalid exclude pattern {p:?}: {e}")))?;
    }
    b.build()
        .map_err(|e| Error::usage(format!("invalid exclude patterns: {e}")))
}

fn io_err(e: Errno, what: &str, rel: &[u8], root: &Path) -> Error {
    let shown = if rel.is_empty() {
        root.display().to_string()
    } else {
        format!("{}/{}", root.display(), String::from_utf8_lossy(rel))
    };
    let err = Error::msg(format!("cannot {what} {shown}")).with_source(std::io::Error::from(e));
    if e == Errno::ACCESS || e == Errno::PERM {
        err.with_hint("run with sudo, or exclude it with --exclude")
    } else {
        err
    }
}

fn mtime_ns(st: &Stat) -> i64 {
    st.st_mtime
        .saturating_mul(1_000_000_000)
        .saturating_add(i64::try_from(st.st_mtime_nsec).unwrap_or(0))
}

fn same_version(a: &Stat, b: &Stat) -> bool {
    a.st_dev == b.st_dev
        && a.st_ino == b.st_ino
        && a.st_size == b.st_size
        && a.st_mtime == b.st_mtime
        && a.st_mtime_nsec == b.st_mtime_nsec
        && a.st_ctime == b.st_ctime
        && a.st_ctime_nsec == b.st_ctime_nsec
}

struct Walker<'a, 'c> {
    root: &'a Path,
    excludes: Gitignore,
    content: Content<'c>,
    out: ScanOutput,
}

/// Scan the live root at absolute path `root`. Returns `None` if it does not
/// exist.
pub fn scan(root: &Path, exclude: &[String], content: Content<'_>) -> Result<Option<ScanOutput>> {
    let (parent, name) = paths::split(root)?;
    let identity = identity_for(parent)?;
    let parent_fd: OwnedFd = match with_identity(identity, || open_dir_path(parent)) {
        Ok(fd) => fd,
        Err(e) if e.is_not_found() => return Ok(None),
        Err(e) => return Err(e),
    };
    scan_at(parent_fd.as_fd(), name, root, exclude, content)
}

/// Like [`scan`], with the parent directory already open.
pub fn scan_at(
    parent: BorrowedFd<'_>,
    name: &OsStr,
    shown_as: &Path,
    exclude: &[String],
    content: Content<'_>,
) -> Result<Option<ScanOutput>> {
    let Some(st) = try_stat_at(parent, name).map_err(|e| io_err(e, "access", b"", shown_as))?
    else {
        return Ok(None);
    };
    let mut w = Walker {
        root: shown_as,
        excludes: build_excludes(shown_as, exclude)?,
        content,
        out: ScanOutput::default(),
    };
    match file_type(&st) {
        FileType::Directory => {
            w.dir(parent, name, Vec::new(), st)?;
        }
        FileType::RegularFile | FileType::Symlink => {
            w.leaf(parent, name, Vec::new(), st)?;
        }
        _ => {
            return Err(Error::usage(format!(
                "{} is not a file, directory or symlink",
                shown_as.display()
            )));
        }
    }
    let mut out = w.out;
    out.nodes.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(Some(out))
}

impl Walker<'_, '_> {
    fn base_node(&self, rel: Vec<u8>, st: &Stat, kind: NodeKind) -> Node {
        Node {
            path: rel,
            kind,
            user: user_name(st.st_uid),
            group: group_name(st.st_gid),
            mtime: mtime_ns(st),
        }
    }

    fn shown(&self, rel: &[u8]) -> String {
        if rel.is_empty() {
            self.root.display().to_string()
        } else {
            format!("{}/{}", self.root.display(), String::from_utf8_lossy(rel))
        }
    }

    fn mode_of(&mut self, rel: &[u8], st: &Stat) -> u32 {
        if st.st_mode & 0o6000 != 0 {
            self.out.setuid.push(self.shown(rel));
        }
        st.st_mode & 0o1777
    }

    fn dir(&mut self, parent: BorrowedFd<'_>, name: &OsStr, rel: Vec<u8>, st: Stat) -> Result<()> {
        let fd =
            open_dir_at(parent, name).map_err(|e| io_err(e, "open directory", &rel, self.root))?;
        let mode = self.mode_of(&rel, &st);
        let node = self.base_node(rel.clone(), &st, NodeKind::Dir { mode });
        self.out.nodes.push(node);
        let names = list_dir(fd.as_fd()).map_err(|e| io_err(e, "list", &rel, self.root))?;
        for child in names {
            let cname = OsStr::from_bytes(child.as_bytes());
            let mut crel = rel.clone();
            if !crel.is_empty() {
                crel.push(b'/');
            }
            crel.extend_from_slice(child.as_bytes());
            let cst = match stat_at(fd.as_fd(), cname) {
                Ok(s) => s,
                // Vanished between listing and stat: it is simply not there.
                Err(Errno::NOENT) => continue,
                Err(e) => return Err(io_err(e, "stat", &crel, self.root)),
            };
            let ft = file_type(&cst);
            let is_dir = ft == FileType::Directory;
            if self
                .excludes
                .matched(Path::new(OsStr::from_bytes(&crel)), is_dir)
                .is_ignore()
            {
                continue;
            }
            match ft {
                FileType::Directory => self.dir(fd.as_fd(), cname, crel, cst)?,
                FileType::RegularFile | FileType::Symlink => {
                    self.leaf(fd.as_fd(), cname, crel, cst)?
                }
                _ => self.out.skipped.push(self.shown(&crel)),
            }
        }
        Ok(())
    }

    fn leaf(&mut self, parent: BorrowedFd<'_>, name: &OsStr, rel: Vec<u8>, st: Stat) -> Result<()> {
        if file_type(&st) == FileType::Symlink {
            let target = rustix::fs::readlinkat(parent, name, Vec::new())
                .map_err(|e| io_err(e, "read link", &rel, self.root))?;
            let node = self.base_node(
                rel,
                &st,
                NodeKind::Symlink {
                    target: target.into_bytes(),
                },
            );
            self.out.nodes.push(node);
            return Ok(());
        }
        if st.st_nlink > 1 {
            self.out.hardlinks += 1;
        }
        let mut last_err = None;
        for _ in 0..RETRIES {
            match self.read_file(parent, name, &rel, &st)? {
                Ok(node) => {
                    self.out.nodes.push(node);
                    return Ok(());
                }
                Err(why) => last_err = Some(why),
            }
        }
        Err(Error::msg(format!(
            "{} kept changing while being read ({}); close the program that writes it and try again",
            self.shown(&rel),
            last_err.unwrap_or_default()
        )))
    }

    /// One attempt at reading a regular file. The inner `Err` means "it
    /// changed, try again".
    fn read_file(
        &mut self,
        parent: BorrowedFd<'_>,
        name: &OsStr,
        rel: &[u8],
        listed: &Stat,
    ) -> Result<std::result::Result<Node, String>> {
        let fd = match open_file_at(parent, name) {
            Ok(fd) => fd,
            Err(Errno::LOOP | Errno::NOENT) => return Ok(Err("replaced while reading".into())),
            Err(e) => return Err(io_err(e, "open", rel, self.root)),
        };
        let before = rustix::fs::fstat(&fd).map_err(|e| io_err(e, "stat", rel, self.root))?;
        if file_type(&before) != FileType::RegularFile || before.st_ino != listed.st_ino {
            return Ok(Err("replaced while reading".into()));
        }
        let mut file = File::from(fd);
        let size = u64::try_from(before.st_size).unwrap_or(0);
        let (hash, chunks, read) = match &mut self.content {
            Content::Hash => {
                if let Some(h) = cache_get(&before) {
                    return Ok(Ok(self.file_node(rel, &before, h, Vec::new())));
                }
                let (h, n) = hash_reader(&mut file).map_err(|e| read_err(e, rel, self.root))?;
                (h, Vec::new(), n)
            }
            Content::Store { store, keys, stats } => {
                store_reader(&mut file, store, *keys, stats)
                    .map_err(|e| e.context(format!("reading {}", self.shown_static(rel))))?
            }
            Content::Sniff(cb) => {
                let mut head = Vec::with_capacity(SNIFF_LEN.min(size as usize));
                (&mut file)
                    .take(SNIFF_LEN as u64)
                    .read_to_end(&mut head)
                    .map_err(|e| read_err(e, rel, self.root))?;
                cb(rel, &head);
                return Ok(Ok(self.file_node(rel, &before, Hash([0; 32]), Vec::new())));
            }
            Content::None => {
                return Ok(Ok(self.file_node(rel, &before, Hash([0; 32]), Vec::new())));
            }
        };
        let after = rustix::fs::fstat(&file).map_err(|e| io_err(e, "stat", rel, self.root))?;
        if !same_version(&before, &after) || read != size {
            return Ok(Err("size or timestamps changed".into()));
        }
        if matches!(self.content, Content::Hash) {
            cache_put(&after, hash);
        }
        Ok(Ok(self.file_node(rel, &after, hash, chunks)))
    }

    fn shown_static(&self, rel: &[u8]) -> String {
        self.shown(rel)
    }

    fn file_node(&mut self, rel: &[u8], st: &Stat, hash: Hash, chunks: Vec<Hash>) -> Node {
        let mode = self.mode_of(rel, st);
        self.base_node(
            rel.to_vec(),
            st,
            NodeKind::File {
                mode,
                size: u64::try_from(st.st_size).unwrap_or(0),
                hash,
                chunks,
            },
        )
    }
}

fn read_err(e: std::io::Error, rel: &[u8], root: &Path) -> Error {
    Error::msg(format!(
        "cannot read {}/{}",
        root.display(),
        String::from_utf8_lossy(rel)
    ))
    .with_source(e)
}

/// BLAKE3 of everything `r` yields, and how many bytes that was.
pub fn hash_reader(r: &mut impl Read) -> std::io::Result<(Hash, u64)> {
    let mut h = hasher(None);
    let mut buf = vec![0u8; 1 << 20];
    let mut n = 0u64;
    loop {
        match r.read(&mut buf) {
            Ok(0) => break,
            Ok(k) => {
                h.update(&buf[..k]);
                n += k as u64;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok((finish(&h), n))
}

/// Hashes everything read through it.
struct HashingReader<'r, R> {
    inner: &'r mut R,
    hasher: blake3::Hasher,
    count: u64,
}

impl<R: Read> Read for HashingReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(&buf[..n]);
        self.count += n as u64;
        Ok(n)
    }
}

/// Chunk a stream into an object store (FORMAT §7.1). Memory: one chunk.
pub fn store_reader(
    r: &mut impl Read,
    store: &ObjectStore,
    keys: Option<&Keys>,
    stats: &mut PutStats,
) -> Result<(Hash, Vec<Hash>, u64)> {
    let mut hr = HashingReader {
        inner: r,
        hasher: hasher(None),
        count: 0,
    };
    let mut ids = Vec::new();
    {
        let cdc = fastcdc::v2020::StreamCDC::new(&mut hr, CHUNK_MIN, CHUNK_AVG, CHUNK_MAX);
        for chunk in cdc {
            let chunk = chunk.map_err(|e| Error::msg(format!("read error: {e}")))?;
            ids.push(store.put(&chunk.data, keys, stats)?);
        }
    }
    Ok((finish(&hr.hasher), ids, hr.count))
}
