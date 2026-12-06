//! Comparing live files with the cellar, three ways (FORMAT §10.1).

use serde::Serialize;

use crate::crypto::Keys;
use crate::ops::diff::{Change, diff_nodes};
use crate::ops::scan::{Content, scan};
use crate::store::Cellar;
use crate::store::snapshot::{SnapId, Tree};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum State {
    /// Live files match the current version.
    InSync,
    /// Changed here since the last save/restore on this machine.
    Modified,
    /// The cellar has a newer version (e.g. saved on another machine).
    Outdated,
    /// Both changed.
    Conflict,
    /// Different, and this machine has no record to say which side changed.
    Differs,
    /// No root exists on this machine.
    Missing,
    /// Never saved.
    Unsaved,
    /// Encrypted and the cellar is locked.
    Locked,
    /// Could not be checked.
    Error,
}

impl State {
    pub fn label(self) -> &'static str {
        match self {
            State::InSync => "in sync",
            State::Modified => "modified here",
            State::Outdated => "cellar is newer",
            State::Conflict => "conflict",
            State::Differs => "differs",
            State::Missing => "missing",
            State::Unsaved => "not saved",
            State::Locked => "locked",
            State::Error => "error",
        }
    }

    /// Whether this state means "not in sync" for `check`.
    pub fn is_drift(self) -> bool {
        !matches!(self, State::InSync | State::Locked)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RootStatus {
    pub path: String,
    pub exists: bool,
    /// Live compared with the current version: `added` = only on disk.
    pub changes: Vec<Change>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EntryStatus {
    pub entry: String,
    pub state: State,
    pub encrypted: bool,
    pub current: Option<SnapId>,
    pub synced: Option<SnapId>,
    pub roots: Vec<RootStatus>,
    pub error: Option<String>,
}

impl EntryStatus {
    fn bare(entry: &str, state: State, encrypted: bool) -> Self {
        EntryStatus {
            entry: entry.to_owned(),
            state,
            encrypted,
            current: None,
            synced: None,
            roots: Vec::new(),
            error: None,
        }
    }
}

/// Live roots compared with `tree`; `None` on the first error.
fn compare(tree: &Tree) -> Result<Vec<RootStatus>, String> {
    let mut out = Vec::new();
    for r in &tree.roots {
        let dest = r.path.resolve().map_err(|e| e.to_string())?;
        let live = scan(&dest, &r.exclude, Content::Hash).map_err(|e| {
            let hint = e.hint().map(|h| format!(" ({h})")).unwrap_or_default();
            format!("{e}{hint}")
        })?;
        out.push(RootStatus {
            path: r.path.to_string(),
            exists: live.is_some(),
            changes: diff_nodes(
                Some(&r.nodes),
                live.as_ref().map(|l| l.nodes.as_slice()),
                true,
            ),
        });
    }
    Ok(out)
}

fn same_as(tree: &Tree, live: &[RootStatus]) -> Result<bool, String> {
    Ok(compare(tree)?
        .iter()
        .zip(live)
        .all(|(a, _)| a.changes.is_empty())
        && tree.roots.len() == live.len())
}

pub fn entry_status(cellar: &Cellar, name: &str, keys: Option<&Keys>) -> EntryStatus {
    let def = match cellar.load_entry(name) {
        Ok(d) => d,
        Err(e) => {
            let mut s = EntryStatus::bare(name, State::Error, false);
            s.error = Some(e.to_string());
            return s;
        }
    };
    let mut st = EntryStatus::bare(name, State::Unsaved, def.encrypted);
    let Some(current) = def.current().cloned() else {
        return st;
    };
    st.current = Some(current.clone());
    let base = cellar.local().base(name);
    st.synced = base.as_ref().map(|b| b.0.clone());

    let tree = match cellar.load_snapshot(name, &current).and_then(|s| {
        if s.encrypted && keys.is_none() {
            match &base {
                Some((bid, t)) if *bid == current => Ok(t.clone()),
                _ => Err(crate::error::Error::locked("encrypted")),
            }
        } else {
            cellar.tree_of(&s, keys)
        }
    }) {
        Ok(t) => t,
        Err(e) if e.kind() == crate::error::Kind::Locked => {
            st.state = State::Locked;
            return st;
        }
        Err(e) => {
            st.state = State::Error;
            st.error = Some(e.to_string());
            return st;
        }
    };

    let roots = match compare(&tree) {
        Ok(r) => r,
        Err(e) => {
            st.state = State::Error;
            st.error = Some(e);
            return st;
        }
    };
    let in_sync = roots.iter().all(|r| r.changes.is_empty());
    let all_missing = !roots.is_empty() && roots.iter().all(|r| !r.exists);
    st.state = if in_sync {
        State::InSync
    } else if all_missing {
        State::Missing
    } else {
        match &base {
            None => State::Differs,
            Some((bid, btree)) => {
                let live_is_base = match same_as(btree, &roots) {
                    Ok(b) => b,
                    Err(e) => {
                        st.error = Some(e);
                        false
                    }
                };
                match (live_is_base, *bid == current) {
                    (true, false) => State::Outdated,
                    (false, true) => State::Modified,
                    (false, false) => State::Conflict,
                    (true, true) => State::InSync,
                }
            }
        }
    };
    st.roots = roots;
    st
}
