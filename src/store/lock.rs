//! The cellar lock (G9): `flock` on `.state/lock`.

use std::fs::File;
use std::path::Path;
use std::time::{Duration, Instant};

use rustix::fs::FlockOperation;
use rustix::io::Errno;

use crate::error::{Context, Error, Kind, Result};

/// Held until dropped.
#[derive(Debug)]
pub struct Lock {
    _file: File,
}

pub fn acquire(path: &Path, exclusive: bool, wait: Duration) -> Result<Lock> {
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
    {
        Ok(f) => f,
        // A read-only user may still take a shared lock.
        Err(e) if !exclusive && e.kind() == std::io::ErrorKind::PermissionDenied => {
            File::open(path).ctx(|| format!("cannot open {}", path.display()))?
        }
        Err(e) => return Err(Error::msg(format!("cannot open {}", path.display())).with_source(e)),
    };
    let op = if exclusive {
        FlockOperation::NonBlockingLockExclusive
    } else {
        FlockOperation::NonBlockingLockShared
    };
    let start = Instant::now();
    loop {
        match rustix::fs::flock(&file, op) {
            Ok(()) => return Ok(Lock { _file: file }),
            Err(Errno::WOULDBLOCK) if start.elapsed() < wait => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(Errno::WOULDBLOCK) => {
                return Err(Error::new(
                    Kind::Busy,
                    "the cellar is busy: another cellar process is using it",
                )
                .with_hint("wait for it to finish (is the TUI or a restore running?)"));
            }
            Err(e) => return Err(Error::msg("cannot lock the cellar").with_source(e)),
        }
    }
}
