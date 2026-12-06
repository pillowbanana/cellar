//! Free-space checks (G7).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::error::{Context, Result};
use crate::units::human;

/// The closest existing ancestor of `p` (or `p` itself).
pub fn nearest_existing(p: &Path) -> PathBuf {
    let mut cur = p.to_path_buf();
    loop {
        if std::fs::symlink_metadata(&cur).is_ok() {
            return cur;
        }
        if !cur.pop() {
            return PathBuf::from("/");
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Space {
    pub avail: u64,
    pub total: u64,
    pub dev: u64,
}

pub fn space_at(p: &Path) -> Result<Space> {
    let at = nearest_existing(p);
    let vfs =
        rustix::fs::statvfs(&at).ctx(|| format!("cannot query free space at {}", at.display()))?;
    let st = rustix::fs::stat(&at).ctx(|| format!("cannot stat {}", at.display()))?;
    Ok(Space {
        avail: vfs.f_bavail.saturating_mul(vfs.f_frsize),
        total: vfs.f_blocks.saturating_mul(vfs.f_frsize),
        dev: st.st_dev,
    })
}

/// Space that should stay free: 5 % of the filesystem or 1 GiB, whichever is
/// smaller.
pub fn reserve(total: u64) -> u64 {
    (total / 20).min(1 << 30)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Ok,
    /// Fits, but leaves less than the reserve.
    Low {
        at: PathBuf,
        avail: u64,
        needed: u64,
    },
    /// Does not fit.
    Insufficient {
        at: PathBuf,
        avail: u64,
        needed: u64,
    },
}

impl Verdict {
    pub fn message(&self) -> Option<String> {
        match self {
            Verdict::Ok => None,
            Verdict::Low { at, avail, needed } => Some(format!(
                "low disk space on {}: this needs up to {} and only {} is free",
                at.display(),
                human(*needed),
                human(*avail)
            )),
            Verdict::Insufficient { at, avail, needed } => Some(format!(
                "not enough disk space on {}: this needs up to {} but only {} is free",
                at.display(),
                human(*needed),
                human(*avail)
            )),
        }
    }
}

/// Accumulates space needs per filesystem, then judges them all.
#[derive(Debug, Default)]
pub struct Needs {
    by_dev: BTreeMap<u64, (PathBuf, Space, u64)>,
}

impl Needs {
    pub fn add(&mut self, at: &Path, bytes: u64) -> Result<()> {
        let s = space_at(at)?;
        let e = self
            .by_dev
            .entry(s.dev)
            .or_insert_with(|| (nearest_existing(at), s, 0));
        e.2 = e.2.saturating_add(bytes);
        Ok(())
    }

    /// The worst verdict over all filesystems.
    pub fn verdicts(&self) -> Vec<Verdict> {
        self.by_dev
            .values()
            .filter_map(|(at, s, needed)| {
                if *needed > s.avail {
                    Some(Verdict::Insufficient {
                        at: at.clone(),
                        avail: s.avail,
                        needed: *needed,
                    })
                } else if s.avail - needed < reserve(s.total) {
                    Some(Verdict::Low {
                        at: at.clone(),
                        avail: s.avail,
                        needed: *needed,
                    })
                } else {
                    None
                }
            })
            .collect()
    }
}
