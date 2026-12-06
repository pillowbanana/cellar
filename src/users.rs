//! Users, groups and home directories.
//!
//! Snapshots store owners by name (FORMAT §6.2) so that they survive moving
//! to a machine with different numeric ids. Lookups go through NSS (via the
//! `nix` crate), so they agree with the rest of the system.

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::PathBuf;

use nix::unistd::{Gid, Group, Uid, User};

/// Name of a uid, or `#<uid>` when it has none.
pub fn user_name(uid: u32) -> String {
    thread_local!(static CACHE: RefCell<HashMap<u32, String>> = RefCell::new(HashMap::new()));
    CACHE.with(|c| {
        c.borrow_mut()
            .entry(uid)
            .or_insert_with(|| match User::from_uid(Uid::from_raw(uid)) {
                Ok(Some(u)) => u.name,
                _ => format!("#{uid}"),
            })
            .clone()
    })
}

/// Name of a gid, or `#<gid>` when it has none.
pub fn group_name(gid: u32) -> String {
    thread_local!(static CACHE: RefCell<HashMap<u32, String>> = RefCell::new(HashMap::new()));
    CACHE.with(|c| {
        c.borrow_mut()
            .entry(gid)
            .or_insert_with(|| match Group::from_gid(Gid::from_raw(gid)) {
                Ok(Some(g)) => g.name,
                _ => format!("#{gid}"),
            })
            .clone()
    })
}

fn numeric(name: &str) -> Option<u32> {
    name.strip_prefix('#')?.parse().ok()
}

/// uid for a stored user name (`#1234` is taken literally).
pub fn uid_of(name: &str) -> Option<u32> {
    if let Some(n) = numeric(name) {
        return Some(n);
    }
    User::from_name(name).ok().flatten().map(|u| u.uid.as_raw())
}

/// gid for a stored group name (`#1234` is taken literally).
pub fn gid_of(name: &str) -> Option<u32> {
    if let Some(n) = numeric(name) {
        return Some(n);
    }
    Group::from_name(name)
        .ok()
        .flatten()
        .map(|g| g.gid.as_raw())
}

#[derive(Debug, Clone)]
pub struct UserInfo {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: PathBuf,
}

pub fn user_by_name(name: &str) -> Option<UserInfo> {
    let u = User::from_name(name).ok().flatten()?;
    Some(UserInfo {
        name: u.name,
        uid: u.uid.as_raw(),
        gid: u.gid.as_raw(),
        home: u.dir,
    })
}

pub fn user_by_uid(uid: u32) -> Option<UserInfo> {
    let u = User::from_uid(Uid::from_raw(uid)).ok().flatten()?;
    Some(UserInfo {
        name: u.name,
        uid: u.uid.as_raw(),
        gid: u.gid.as_raw(),
        home: u.dir,
    })
}

/// Supplementary groups of a user, including its primary group.
pub fn groups_of(user: &UserInfo) -> Vec<u32> {
    let Ok(name) = std::ffi::CString::new(user.name.as_bytes()) else {
        return vec![user.gid];
    };
    match nix::unistd::getgrouplist(&name, Gid::from_raw(user.gid)) {
        Ok(gs) => gs.into_iter().map(Gid::as_raw).collect(),
        Err(_) => vec![user.gid],
    }
}

pub fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

pub fn is_root() -> bool {
    euid() == 0
}

/// Name of the effective user.
pub fn current_user() -> String {
    user_name(euid())
}

/// The human behind the process: `$SUDO_USER` when running through sudo as
/// root, the effective user otherwise.
pub fn invoking_user() -> String {
    if is_root()
        && let Ok(u) = std::env::var("SUDO_USER")
        && !u.is_empty()
        && user_by_name(&u).is_some()
    {
        return u;
    }
    current_user()
}

pub fn hostname() -> String {
    rustix::system::uname()
        .nodename()
        .to_string_lossy()
        .into_owned()
}

/// Contents of /etc/machine-id, trimmed; empty if unavailable.
pub fn machine_id() -> String {
    std::fs::read_to_string("/etc/machine-id")
        .map(|s| s.trim().to_owned())
        .unwrap_or_default()
}

/// Validate a user name as it may appear in `~user/` (FORMAT §5.1).
pub fn valid_user_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'$'))
}
