//! Acting with a user's credentials when running as root (G8).
//!
//! Rule: walking a destination path from `/` downwards, the effective
//! identity starts as root and switches to the owner of the first directory
//! not owned by root. It never switches back, and meeting a second,
//! different non-root owner aborts. A user can therefore only redirect
//! cellar's writes (with symlinks, renames…) to places they could already
//! write themselves.
//!
//! The switch is per thread (raw `setresuid`/`setresgid`/`setgroups`
//! syscalls), keeping the saved uid at 0 so that root can be regained.

use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use rustix::process::{Gid, Uid};

use crate::error::{Context, Error, Result};
use crate::users;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Identity {
    /// Act as the process already is (always the case when not root).
    Me,
    /// Act as this user.
    User { uid: u32, gid: u32 },
}

/// The identity to use for writing inside directory `dir` (which need not
/// exist entirely).
pub fn identity_for(dir: &Path) -> Result<Identity> {
    if !users::is_root() {
        return Ok(Identity::Me);
    }
    let mut cur = PathBuf::from("/");
    let mut found: Option<(u32, u32)> = None;
    let mut note = |uid: u32, gid: u32, at: &Path| -> Result<()> {
        if uid == 0 {
            return Ok(());
        }
        match found {
            None => found = Some((uid, gid)),
            Some((u, _)) if u == uid => {}
            Some((u, _)) => {
                return Err(Error::msg(format!(
                    "{} belongs to {} but lies inside a directory of {}; refusing to write there as root",
                    at.display(),
                    users::user_name(uid),
                    users::user_name(u)
                )));
            }
        }
        Ok(())
    };
    for comp in dir.components() {
        let Component::Normal(name) = comp else {
            continue;
        };
        let next = cur.join(name);
        let md = match std::fs::symlink_metadata(&next) {
            Ok(md) => md,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => {
                return Err(Error::msg(format!("cannot stat {}", next.display())).with_source(e));
            }
        };
        let real = if md.file_type().is_symlink() {
            note(md.uid(), md.gid(), &next)?;
            let real = std::fs::canonicalize(&next)
                .ctx(|| format!("cannot resolve {}", next.display()))?;
            let rmd = std::fs::symlink_metadata(&real)
                .ctx(|| format!("cannot stat {}", real.display()))?;
            note(rmd.uid(), rmd.gid(), &real)?;
            real
        } else {
            note(md.uid(), md.gid(), &next)?;
            next
        };
        cur = real;
    }
    Ok(match found {
        None => Identity::Me,
        Some((uid, dir_gid)) => {
            let gid = users::user_by_uid(uid).map_or(dir_gid, |u| u.gid);
            Identity::User { uid, gid }
        }
    })
}

/// Root's own supplementary groups, captured before the first switch.
static ROOT_GROUPS: std::sync::OnceLock<Vec<Gid>> = std::sync::OnceLock::new();

fn switch_to(uid: u32, gid: u32) -> Result<()> {
    let groups: Vec<Gid> = match users::user_by_uid(uid) {
        Some(info) => users::groups_of(&info)
            .into_iter()
            .map(Gid::from_raw)
            .collect(),
        None => vec![Gid::from_raw(gid)],
    };
    rustix::thread::set_thread_groups(&groups).ctx(|| "cannot set supplementary groups".into())?;
    rustix::thread::set_thread_res_gid(Gid::ROOT, Gid::from_raw(gid), Gid::ROOT)
        .ctx(|| format!("cannot switch to group {gid}"))?;
    rustix::thread::set_thread_res_uid(Uid::ROOT, Uid::from_raw(uid), Uid::ROOT)
        .ctx(|| format!("cannot switch to user {uid}"))?;
    Ok(())
}

fn back_to_root_or_abort() {
    let groups = ROOT_GROUPS.get().cloned().unwrap_or_default();
    let ok = rustix::thread::set_thread_res_uid(Uid::ROOT, Uid::ROOT, Uid::ROOT).is_ok()
        && rustix::thread::set_thread_res_gid(Gid::ROOT, Gid::ROOT, Gid::ROOT).is_ok()
        && rustix::thread::set_thread_groups(&groups).is_ok();
    if !ok {
        // Continuing with the wrong credentials could write files as the
        // wrong user. Stopping is the only safe option.
        eprintln!("cellar: fatal: cannot restore root credentials");
        std::process::abort();
    }
}

/// While alive, the current thread acts as the given identity.
#[derive(Debug)]
pub struct AsIdentity {
    switched: bool,
}

impl AsIdentity {
    pub fn enter(id: Identity) -> Result<Self> {
        let Identity::User { uid, gid } = id else {
            return Ok(AsIdentity { switched: false });
        };
        if ROOT_GROUPS.get().is_none() {
            let g =
                rustix::process::getgroups().ctx(|| "cannot read supplementary groups".into())?;
            let _ = ROOT_GROUPS.set(g);
        }
        let guard = AsIdentity { switched: true };
        switch_to(uid, gid)?;
        Ok(guard)
    }
}

impl Drop for AsIdentity {
    fn drop(&mut self) {
        if self.switched {
            back_to_root_or_abort();
        }
    }
}

/// From inside an [`AsIdentity`] scope for `id`: run `f` as root, then act
/// as `id` again. Used to read cellar files the user may not be able to read
/// while writing as that user.
pub fn as_root_while<T>(id: Identity, f: impl FnOnce() -> Result<T>) -> Result<T> {
    let Identity::User { uid, gid } = id else {
        return f();
    };
    back_to_root_or_abort();
    let r = f();
    if switch_to(uid, gid).is_err() {
        eprintln!("cellar: fatal: cannot switch back to the destination's owner");
        std::process::abort();
    }
    r
}

/// Run `f` as `id`.
pub fn with_identity<T>(id: Identity, f: impl FnOnce() -> Result<T>) -> Result<T> {
    let _g = AsIdentity::enter(id)?;
    f()
}
