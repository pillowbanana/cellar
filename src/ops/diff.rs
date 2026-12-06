//! Comparing trees of nodes.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::store::snapshot::{Node, NodeKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ChangeKind {
    /// Present on the "new" side only.
    Added,
    /// Present on the "old" side only.
    Removed,
    Modified,
}

/// What differs for a path present on both sides.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Aspects {
    pub content: bool,
    #[serde(rename = "type")]
    pub kind: bool,
    pub mode: bool,
    pub owner: bool,
    pub target: bool,
}

impl Aspects {
    pub fn any(&self) -> bool {
        self.content || self.kind || self.mode || self.owner || self.target
    }

    pub fn describe(&self) -> String {
        let mut v = Vec::new();
        if self.kind {
            v.push("type");
        }
        if self.content {
            v.push("content");
        }
        if self.target {
            v.push("link target");
        }
        if self.mode {
            v.push("permissions");
        }
        if self.owner {
            v.push("owner");
        }
        v.join(", ")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Change {
    /// Path relative to the root, lossily decoded for display.
    pub path: String,
    pub kind: ChangeKind,
    /// Node type on the side where it exists (new side for modifications).
    pub node: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aspects: Option<Aspects>,
}

pub fn compare(old: &Node, new: &Node, owners: bool) -> Aspects {
    let mut a = Aspects {
        owner: owners && (old.user != new.user || old.group != new.group),
        mode: old.kind.mode() != new.kind.mode() && old.kind.name() == new.kind.name(),
        ..Aspects::default()
    };
    match (&old.kind, &new.kind) {
        (NodeKind::Dir { .. }, NodeKind::Dir { .. }) => {}
        (
            NodeKind::File {
                size: s1, hash: h1, ..
            },
            NodeKind::File {
                size: s2, hash: h2, ..
            },
        ) => {
            a.content = s1 != s2 || h1 != h2;
        }
        (NodeKind::Symlink { target: t1 }, NodeKind::Symlink { target: t2 }) => {
            a.target = t1 != t2;
        }
        _ => a.kind = true,
    }
    a
}

/// Differences between two node lists of the same root (`None` = the root
/// does not exist on that side). Owners are compared only when `owners`.
pub fn diff_nodes(old: Option<&[Node]>, new: Option<&[Node]>, owners: bool) -> Vec<Change> {
    let old: BTreeMap<&[u8], &Node> = old
        .unwrap_or(&[])
        .iter()
        .map(|n| (n.path.as_slice(), n))
        .collect();
    let new: BTreeMap<&[u8], &Node> = new
        .unwrap_or(&[])
        .iter()
        .map(|n| (n.path.as_slice(), n))
        .collect();
    let show = |p: &[u8]| {
        if p.is_empty() {
            ".".to_owned()
        } else {
            String::from_utf8_lossy(p).into_owned()
        }
    };
    let mut out = Vec::new();
    for (p, o) in &old {
        match new.get(p) {
            None => out.push(Change {
                path: show(p),
                kind: ChangeKind::Removed,
                node: o.kind.name(),
                aspects: None,
            }),
            Some(n) => {
                let a = compare(o, n, owners);
                if a.any() {
                    out.push(Change {
                        path: show(p),
                        kind: ChangeKind::Modified,
                        node: n.kind.name(),
                        aspects: Some(a),
                    });
                }
            }
        }
    }
    for (p, n) in &new {
        if !old.contains_key(p) {
            out.push(Change {
                path: show(p),
                kind: ChangeKind::Added,
                node: n.kind.name(),
                aspects: None,
            });
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    // Children of an added or removed directory are implied; keep the list short.
    let mut pruned: Vec<Change> = Vec::with_capacity(out.len());
    for c in out {
        let implied = pruned.iter().any(|p| {
            p.kind == c.kind
                && p.kind != ChangeKind::Modified
                && p.node == "dir"
                && (p.path == "." || c.path.starts_with(&format!("{}/", p.path)))
        });
        if !implied {
            pruned.push(c);
        }
    }
    pruned
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::Hash;

    fn n(p: &str, kind: NodeKind) -> Node {
        Node {
            path: p.as_bytes().to_vec(),
            kind,
            user: "u".into(),
            group: "g".into(),
            mtime: 0,
        }
    }

    fn file(p: &str, c: &[u8]) -> Node {
        n(
            p,
            NodeKind::File {
                mode: 0o644,
                size: c.len() as u64,
                hash: Hash::of(c),
                chunks: vec![],
            },
        )
    }

    #[test]
    fn detects_changes() {
        let d = || n("", NodeKind::Dir { mode: 0o755 });
        let old = vec![
            d(),
            file("a", b"1"),
            file("b", b"2"),
            n("sub", NodeKind::Dir { mode: 0o755 }),
            file("sub/x", b"x"),
        ];
        let mut new = vec![d(), file("a", b"1"), file("b", b"changed"), file("c", b"3")];
        let ch = diff_nodes(Some(&old), Some(&new), true);
        let kinds: Vec<(&str, ChangeKind)> = ch.iter().map(|c| (c.path.as_str(), c.kind)).collect();
        assert_eq!(
            kinds,
            vec![
                ("b", ChangeKind::Modified),
                ("c", ChangeKind::Added),
                ("sub", ChangeKind::Removed)
            ]
        );
        new[1].mtime = 99;
        assert_eq!(
            diff_nodes(Some(&old[..2]), Some(&new[..2]), true),
            vec![],
            "mtime alone is not a change"
        );
        assert_eq!(
            diff_nodes(None, Some(&old), true).len(),
            1,
            "a whole new root is one change"
        );
    }
}
