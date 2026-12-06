//! Atomic file writes (FORMAT §9): temp file, fsync, rename, fsync directory.

use std::fs::File;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use super::{Owner, random_suffix};
use crate::error::{Context, Result};

/// The staging directory (`.state/tmp`), on the same filesystem as the
/// destinations so that `rename(2)` is atomic.
#[derive(Debug, Clone)]
pub struct TmpDir {
    dir: PathBuf,
    owner: Option<Owner>,
}

impl TmpDir {
    pub fn new(dir: PathBuf, owner: Option<Owner>) -> Self {
        TmpDir { dir, owner }
    }

    pub fn path(&self) -> &Path {
        &self.dir
    }

    pub fn owner(&self) -> Option<Owner> {
        self.owner
    }

    /// Create a new, empty, exclusively created temp file (mode 0600).
    pub fn create(&self) -> Result<TmpFile> {
        let path = self
            .dir
            .join(format!("tmp-{}-{}", std::process::id(), random_suffix()));
        let file = std::fs::OpenOptions::new()
            .write(true)
            .read(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::CLOEXEC.bits() as i32)
            .open(&path)
            .ctx(|| format!("cannot create a temporary file in {}", self.dir.display()))?;
        Ok(TmpFile {
            path,
            file: Some(file),
            owner: self.owner,
        })
    }

    /// Remove leftovers of interrupted operations. The caller must hold the
    /// exclusive lock, otherwise it could delete another process's files.
    pub fn clean(&self) -> Result<usize> {
        let mut n = 0;
        let rd = match std::fs::read_dir(&self.dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => {
                return Err(crate::error::Error::msg(format!(
                    "cannot read {}",
                    self.dir.display()
                ))
                .with_source(e));
            }
        };
        for ent in rd {
            let ent = ent.ctx(|| format!("cannot read {}", self.dir.display()))?;
            let p = ent.path();
            let ft = ent
                .file_type()
                .ctx(|| format!("cannot stat {}", p.display()))?;
            if ft.is_dir() {
                std::fs::remove_dir_all(&p).ctx(|| format!("cannot remove {}", p.display()))?;
            } else {
                std::fs::remove_file(&p).ctx(|| format!("cannot remove {}", p.display()))?;
            }
            n += 1;
        }
        Ok(n)
    }
}

/// A temp file that is deleted on drop unless [`TmpFile::commit`] succeeds.
#[derive(Debug)]
pub struct TmpFile {
    path: PathBuf,
    file: Option<File>,
    owner: Option<Owner>,
}

impl TmpFile {
    pub fn file(&mut self) -> &mut File {
        // Only `commit` takes the file, and it consumes self.
        self.file.as_mut().expect("temp file is open until commit")
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// fsync the content (before verifying it by re-reading).
    pub fn sync(&mut self) -> Result<()> {
        let p = self.path.clone();
        self.file()
            .sync_all()
            .ctx(|| format!("cannot flush {}", p.display()))
    }

    /// Give the file its final mode and owner, move it to `dest`, and fsync
    /// the destination directory. The content must already be synced.
    pub fn commit(mut self, dest: &Path, mode: u32) -> Result<()> {
        let file = self.file.take().expect("temp file is open until commit");
        file.set_permissions(std::fs::Permissions::from_mode(mode))
            .ctx(|| format!("cannot set the mode of {}", self.path.display()))?;
        if let Some(o) = self.owner {
            rustix::fs::fchown(
                &file,
                Some(rustix::fs::Uid::from_raw(o.uid)),
                Some(rustix::fs::Gid::from_raw(o.gid)),
            )
            .ctx(|| format!("cannot set the owner of {}", self.path.display()))?;
        }
        drop(file);
        std::fs::rename(&self.path, dest)
            .ctx(|| format!("cannot move a temporary file to {}", dest.display()))?;
        // From here on the file is at its destination: nothing to clean up.
        self.path = PathBuf::new();
        if let Some(parent) = dest.parent() {
            fsync_dir(parent)?;
        }
        Ok(())
    }
}

impl Drop for TmpFile {
    fn drop(&mut self) {
        if !self.path.as_os_str().is_empty() {
            self.file.take();
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Write `data` to `dest` atomically.
pub fn write_atomic(tmp: &TmpDir, dest: &Path, mode: u32, data: &[u8]) -> Result<()> {
    let mut t = tmp.create()?;
    let p = t.path().to_path_buf();
    t.file()
        .write_all(data)
        .ctx(|| format!("cannot write {}", p.display()))?;
    t.sync()?;
    t.commit(dest, mode)
}

pub fn fsync_dir(dir: &Path) -> Result<()> {
    let f = File::open(dir).ctx(|| format!("cannot open {}", dir.display()))?;
    f.sync_all()
        .ctx(|| format!("cannot flush directory {}", dir.display()))
}

/// Create `path` and any missing parents with `mode`, giving new directories
/// to `owner` when set. Existing directories are left alone.
pub fn mkdirs(path: &Path, mode: u32, owner: Option<Owner>) -> Result<()> {
    if path.is_dir() {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        mkdirs(parent, mode, owner)?;
    }
    match std::fs::DirBuilder::new().mode(mode).create(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && path.is_dir() => return Ok(()),
        Err(e) => {
            return Err(
                crate::error::Error::msg(format!("cannot create {}", path.display()))
                    .with_source(e),
            );
        }
    }
    // The umask may have removed bits; set the mode explicitly.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .ctx(|| format!("cannot set the mode of {}", path.display()))?;
    if let Some(o) = owner {
        rustix::fs::chown(
            path,
            Some(rustix::fs::Uid::from_raw(o.uid)),
            Some(rustix::fs::Gid::from_raw(o.gid)),
        )
        .ctx(|| format!("cannot set the owner of {}", path.display()))?;
    }
    if let Some(parent) = path.parent() {
        fsync_dir(parent)?;
    }
    Ok(())
}
