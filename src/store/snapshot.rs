//! Snapshot manifests (FORMAT §6).

use std::collections::BTreeSet;
use std::fmt::Write as _;

use serde::Deserialize;

use crate::error::{Error, Result};
use crate::hash::{Hash, hex, unhex};
use crate::paths::RootPath;

/// `20261205T174012Z-<32 hex>` (FORMAT §3.4).
#[derive(
    Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(try_from = "String", into = "String")]
pub struct SnapId(String);

impl SnapId {
    pub fn parse(s: &str) -> Option<Self> {
        let b = s.as_bytes();
        let ok = b.len() == 16 + 1 + 32
            && b[..8].iter().all(u8::is_ascii_digit)
            && b[8] == b'T'
            && b[9..15].iter().all(u8::is_ascii_digit)
            && b[15] == b'Z'
            && b[16] == b'-'
            && b[17..]
                .iter()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c));
        ok.then(|| SnapId(s.to_owned()))
    }

    /// Build the id of a snapshot file from its creation time and bytes.
    pub fn compute(created: jiff::Timestamp, bytes: &[u8]) -> Self {
        let ts = created.strftime("%Y%m%dT%H%M%SZ").to_string();
        let digest = blake3::hash(bytes);
        SnapId(format!("{ts}-{}", hex(&digest.as_bytes()[..16])))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn digest(&self) -> &str {
        &self.0[17..]
    }

    /// `2026-12-05 17:40:12` for display.
    pub fn when(&self) -> String {
        let s = &self.0;
        format!(
            "{}-{}-{} {}:{}:{}",
            &s[0..4],
            &s[4..6],
            &s[6..8],
            &s[9..11],
            &s[11..13],
            &s[13..15]
        )
    }

    /// True if the digest matches the file bytes.
    pub fn matches(&self, bytes: &[u8]) -> bool {
        hex(&blake3::hash(bytes).as_bytes()[..16]) == self.digest()
    }
}

impl TryFrom<String> for SnapId {
    type Error = String;
    fn try_from(s: String) -> std::result::Result<Self, String> {
        SnapId::parse(&s).ok_or_else(|| format!("invalid snapshot id {s:?}"))
    }
}

impl From<SnapId> for String {
    fn from(s: SnapId) -> String {
        s.0
    }
}

impl std::fmt::Display for SnapId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeKind {
    Dir {
        mode: u32,
    },
    File {
        mode: u32,
        size: u64,
        hash: Hash,
        chunks: Vec<Hash>,
    },
    Symlink {
        target: Vec<u8>,
    },
}

impl NodeKind {
    pub fn name(&self) -> &'static str {
        match self {
            NodeKind::Dir { .. } => "dir",
            NodeKind::File { .. } => "file",
            NodeKind::Symlink { .. } => "symlink",
        }
    }

    pub fn mode(&self) -> Option<u32> {
        match self {
            NodeKind::Dir { mode } | NodeKind::File { mode, .. } => Some(*mode),
            NodeKind::Symlink { .. } => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    /// Relative to the root, as raw bytes; empty for the root itself.
    pub path: Vec<u8>,
    pub kind: NodeKind,
    pub user: String,
    pub group: String,
    /// Nanoseconds since the epoch.
    pub mtime: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootRecord {
    pub path: RootPath,
    pub exclude: Vec<String>,
    pub nodes: Vec<Node>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stats {
    pub files: u64,
    pub dirs: u64,
    pub symlinks: u64,
    pub bytes: u64,
}

impl Stats {
    pub fn of(roots: &[RootRecord]) -> Stats {
        let mut s = Stats::default();
        for n in roots.iter().flat_map(|r| &r.nodes) {
            match &n.kind {
                NodeKind::Dir { .. } => s.dirs += 1,
                NodeKind::File { size, .. } => {
                    s.files += 1;
                    s.bytes += size;
                }
                NodeKind::Symlink { .. } => s.symlinks += 1,
            }
        }
        s
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tree {
    pub stats: Stats,
    pub roots: Vec<RootRecord>,
}

impl Tree {
    pub fn new(roots: Vec<RootRecord>) -> Tree {
        Tree {
            stats: Stats::of(&roots),
            roots,
        }
    }

    /// Every chunk id referenced by the files of this tree.
    pub fn chunk_ids(&self) -> BTreeSet<Hash> {
        let mut out = BTreeSet::new();
        for n in self.roots.iter().flat_map(|r| &r.nodes) {
            if let NodeKind::File { chunks, .. } = &n.kind {
                out.extend(chunks.iter().copied());
            }
        }
        out
    }

    /// Canonical JSON `{"stats": …, "roots": […]}`: the sealed plaintext of
    /// encrypted snapshots and the format of the local cache.
    pub fn to_json(&self) -> Vec<u8> {
        let mut s = String::from("{\n");
        write_tree_fields(&mut s, self);
        s.push_str("}\n");
        s.into_bytes()
    }

    pub fn from_json(bytes: &[u8]) -> Result<Tree> {
        let w: TreeWire = serde_json::from_slice(bytes)
            .map_err(|e| Error::corrupt(format!("invalid tree: {e}")))?;
        tree_from_wire(w.stats, w.roots)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    Plain(Tree),
    Sealed(Vec<Hash>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub entry: String,
    /// RFC 3339 with nanoseconds, UTC.
    pub created: jiff::Timestamp,
    pub host: String,
    pub user: String,
    pub parent: Option<SnapId>,
    pub origin: Option<SnapId>,
    pub encrypted: bool,
    pub objects: Vec<Hash>,
    pub body: Body,
}

/// The moment encoded in a `YYYYMMDDTHHMMSSZ` prefix (snapshot and undo ids).
pub fn compact_ts(s: &str) -> Option<jiff::Timestamp> {
    let b = s.get(..16)?;
    format!(
        "{}-{}-{}T{}:{}:{}Z",
        &b[0..4],
        &b[4..6],
        &b[6..8],
        &b[9..11],
        &b[11..13],
        &b[13..15]
    )
    .parse()
    .ok()
}

pub fn ts_string(t: jiff::Timestamp) -> String {
    t.strftime("%Y-%m-%dT%H:%M:%S.%9fZ").to_string()
}

fn json_str(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into())
}

/// `"key": "value"` or `"key_hex": "…"` for raw bytes (FORMAT §6.3).
fn bytes_field(out: &mut String, key: &str, b: &[u8]) {
    match std::str::from_utf8(b) {
        Ok(s) => {
            let _ = write!(out, "\"{key}\": {}", json_str(s));
        }
        Err(_) => {
            let _ = write!(out, "\"{key}_hex\": \"{}\"", hex(b));
        }
    }
}

pub fn write_node(out: &mut String, n: &Node) {
    out.push('{');
    bytes_field(out, "path", &n.path);
    let _ = write!(out, ", \"type\": \"{}\"", n.kind.name());
    if let Some(m) = n.kind.mode() {
        let _ = write!(out, ", \"mode\": \"{m:04o}\"");
    }
    let _ = write!(
        out,
        ", \"user\": {}, \"group\": {}, \"mtime\": {}",
        json_str(&n.user),
        json_str(&n.group),
        n.mtime
    );
    match &n.kind {
        NodeKind::Dir { .. } => {}
        NodeKind::File {
            size, hash, chunks, ..
        } => {
            let _ = write!(
                out,
                ", \"size\": {size}, \"hash\": \"{hash}\", \"chunks\": ["
            );
            for (i, c) in chunks.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                let _ = write!(out, "\"{c}\"");
            }
            out.push(']');
        }
        NodeKind::Symlink { target } => {
            out.push_str(", ");
            bytes_field(out, "target", target);
        }
    }
    out.push('}');
}

fn write_string_list(out: &mut String, items: impl Iterator<Item = String>) {
    out.push('[');
    for (i, it) in items.enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        out.push_str(&json_str(&it));
    }
    out.push(']');
}

/// The `stats` and `roots` members, at one level of indentation.
pub fn write_tree_fields(out: &mut String, t: &Tree) {
    let s = &t.stats;
    let _ = writeln!(
        out,
        "  \"stats\": {{ \"files\": {}, \"dirs\": {}, \"symlinks\": {}, \"bytes\": {} }},",
        s.files, s.dirs, s.symlinks, s.bytes
    );
    out.push_str("  \"roots\": [");
    for (ri, r) in t.roots.iter().enumerate() {
        out.push_str(if ri == 0 { "\n" } else { ",\n" });
        out.push_str("    {\n");
        let _ = writeln!(out, "      \"path\": {},", json_str(&r.path.to_string()));
        out.push_str("      \"exclude\": ");
        write_string_list(out, r.exclude.iter().cloned());
        out.push_str(",\n      \"nodes\": [");
        for (ni, n) in r.nodes.iter().enumerate() {
            out.push_str(if ni == 0 { "\n        " } else { ",\n        " });
            write_node(out, n);
        }
        out.push_str("\n      ]\n    }");
    }
    out.push_str(if t.roots.is_empty() { "]\n" } else { "\n  ]\n" });
}

fn opt_id(o: &Option<SnapId>) -> String {
    o.as_ref()
        .map_or_else(|| "null".into(), |i| format!("\"{i}\""))
}

impl Snapshot {
    /// The canonical file content (FORMAT §6).
    pub fn to_json(&self) -> Vec<u8> {
        let mut s = String::from("{\n");
        s.push_str("  \"format\": \"cellar-snapshot\",\n");
        s.push_str("  \"format_version\": 1,\n");
        let _ = writeln!(s, "  \"entry\": {},", json_str(&self.entry));
        let _ = writeln!(s, "  \"created\": \"{}\",", ts_string(self.created));
        let _ = writeln!(s, "  \"host\": {},", json_str(&self.host));
        let _ = writeln!(s, "  \"user\": {},", json_str(&self.user));
        let _ = writeln!(s, "  \"parent\": {},", opt_id(&self.parent));
        let _ = writeln!(s, "  \"origin\": {},", opt_id(&self.origin));
        let _ = writeln!(s, "  \"encrypted\": {},", self.encrypted);
        s.push_str("  \"objects\": [");
        for (i, o) in self.objects.iter().enumerate() {
            s.push_str(if i == 0 { "\n    " } else { ",\n    " });
            let _ = write!(s, "\"{o}\"");
        }
        s.push_str(if self.objects.is_empty() {
            "],\n"
        } else {
            "\n  ],\n"
        });
        match &self.body {
            Body::Plain(t) => write_tree_fields(&mut s, t),
            Body::Sealed(ids) => {
                s.push_str("  \"sealed\": ");
                write_string_list(&mut s, ids.iter().map(Hash::to_hex));
                s.push('\n');
            }
        }
        s.push_str("}\n");
        s.into_bytes()
    }

    /// Parse and validate a snapshot file. `expect_entry` must match.
    pub fn parse(bytes: &[u8], expect_entry: &str) -> Result<Snapshot> {
        let w: SnapshotWire = serde_json::from_slice(bytes)
            .map_err(|e| Error::corrupt(format!("invalid snapshot: {e}")))?;
        if w.format != "cellar-snapshot" {
            return Err(Error::corrupt("not a cellar snapshot"));
        }
        if w.format_version != 1 {
            return Err(Error::usage(format!(
                "snapshot format_version {} is not supported by this cellar",
                w.format_version
            ))
            .with_hint("upgrade cellar"));
        }
        if w.entry != expect_entry {
            return Err(Error::corrupt(format!(
                "snapshot belongs to entry {:?}, found under {expect_entry:?}",
                w.entry
            )));
        }
        let created: jiff::Timestamp = w
            .created
            .parse()
            .map_err(|e| Error::corrupt(format!("invalid created timestamp: {e}")))?;
        let objects = w.objects;
        if !objects.windows(2).all(|p| p[0] < p[1]) {
            return Err(Error::corrupt("objects list is not sorted and unique"));
        }
        let body = match (w.encrypted, w.stats, w.roots, w.sealed) {
            (false, Some(stats), Some(roots), None) => {
                let t = tree_from_wire(stats, roots)?;
                let refs: Vec<Hash> = t.chunk_ids().into_iter().collect();
                if refs != objects {
                    return Err(Error::corrupt("objects list does not match the files"));
                }
                Body::Plain(t)
            }
            (true, None, None, Some(sealed)) => {
                if sealed.is_empty() || !sealed.iter().all(|s| objects.binary_search(s).is_ok()) {
                    return Err(Error::corrupt(
                        "sealed tree objects missing from the objects list",
                    ));
                }
                Body::Sealed(sealed)
            }
            _ => {
                return Err(Error::corrupt(
                    "snapshot body does not match its encrypted flag",
                ));
            }
        };
        Ok(Snapshot {
            entry: w.entry,
            created,
            host: w.host,
            user: w.user,
            parent: w.parent,
            origin: w.origin,
            encrypted: w.encrypted,
            objects,
            body,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotWire {
    format: String,
    format_version: u32,
    entry: String,
    created: String,
    host: String,
    user: String,
    parent: Option<SnapId>,
    origin: Option<SnapId>,
    encrypted: bool,
    objects: Vec<Hash>,
    #[serde(default)]
    stats: Option<Stats>,
    #[serde(default)]
    roots: Option<Vec<RootWire>>,
    #[serde(default)]
    sealed: Option<Vec<Hash>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TreeWire {
    stats: Stats,
    roots: Vec<RootWire>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RootWire {
    path: String,
    exclude: Vec<String>,
    nodes: Vec<NodeWire>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NodeWire {
    path: Option<String>,
    path_hex: Option<String>,
    #[serde(rename = "type")]
    kind: String,
    mode: Option<String>,
    user: String,
    group: String,
    mtime: i64,
    size: Option<u64>,
    hash: Option<Hash>,
    chunks: Option<Vec<Hash>>,
    target: Option<String>,
    target_hex: Option<String>,
}

fn either_bytes(plain: Option<String>, hexed: Option<String>, what: &str) -> Result<Vec<u8>> {
    match (plain, hexed) {
        (Some(s), None) => Ok(s.into_bytes()),
        (None, Some(h)) => {
            let b = unhex(&h).ok_or_else(|| Error::corrupt(format!("invalid {what}_hex")))?;
            if std::str::from_utf8(&b).is_ok() {
                return Err(Error::corrupt(format!("{what}_hex used for a UTF-8 value")));
            }
            Ok(b)
        }
        _ => Err(Error::corrupt(format!(
            "node needs exactly one of {what} / {what}_hex"
        ))),
    }
}

fn parse_mode(m: Option<String>) -> Result<u32> {
    let m = m.ok_or_else(|| Error::corrupt("node without mode"))?;
    if m.len() != 4 || !m.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return Err(Error::corrupt(format!("invalid mode {m:?}")));
    }
    let v =
        u32::from_str_radix(&m, 8).map_err(|_| Error::corrupt(format!("invalid mode {m:?}")))?;
    if v & !0o1777 != 0 {
        return Err(Error::corrupt(format!("mode {m} has setuid/setgid bits")));
    }
    Ok(v)
}

fn node_from_wire(w: NodeWire) -> Result<Node> {
    let path = either_bytes(w.path, w.path_hex, "path")?;
    let extra = |cond: bool, what: &str| -> Result<()> {
        if cond {
            Err(Error::corrupt(format!(
                "unexpected field {what} on a {} node",
                w.kind
            )))
        } else {
            Ok(())
        }
    };
    let kind = match w.kind.as_str() {
        "dir" => {
            extra(
                w.size.is_some() || w.hash.is_some() || w.chunks.is_some(),
                "size/hash/chunks",
            )?;
            extra(w.target.is_some() || w.target_hex.is_some(), "target")?;
            NodeKind::Dir {
                mode: parse_mode(w.mode)?,
            }
        }
        "file" => {
            extra(w.target.is_some() || w.target_hex.is_some(), "target")?;
            NodeKind::File {
                mode: parse_mode(w.mode)?,
                size: w.size.ok_or_else(|| Error::corrupt("file without size"))?,
                hash: w.hash.ok_or_else(|| Error::corrupt("file without hash"))?,
                chunks: w
                    .chunks
                    .ok_or_else(|| Error::corrupt("file without chunks"))?,
            }
        }
        "symlink" => {
            extra(w.mode.is_some(), "mode")?;
            extra(
                w.size.is_some() || w.hash.is_some() || w.chunks.is_some(),
                "size/hash/chunks",
            )?;
            NodeKind::Symlink {
                target: either_bytes(w.target, w.target_hex, "target")?,
            }
        }
        other => return Err(Error::corrupt(format!("unknown node type {other:?}"))),
    };
    if let NodeKind::File { size, chunks, .. } = &kind
        && (*size == 0) != chunks.is_empty()
    {
        return Err(Error::corrupt("file size and chunk list disagree"));
    }
    Ok(Node {
        path,
        kind,
        user: w.user,
        group: w.group,
        mtime: w.mtime,
    })
}

/// Check the node path rules of FORMAT §6.2.
fn check_nodes(nodes: &[Node]) -> Result<()> {
    let first = nodes
        .first()
        .ok_or_else(|| Error::corrupt("root without nodes"))?;
    if !first.path.is_empty() {
        return Err(Error::corrupt("first node is not the root"));
    }
    if !matches!(first.kind, NodeKind::Dir { .. }) && nodes.len() > 1 {
        return Err(Error::corrupt(
            "a file or symlink root cannot have children",
        ));
    }
    let mut dirs: BTreeSet<&[u8]> = BTreeSet::new();
    if matches!(first.kind, NodeKind::Dir { .. }) {
        dirs.insert(b"");
    }
    for pair in nodes.windows(2) {
        if pair[0].path >= pair[1].path {
            return Err(Error::corrupt("nodes are not sorted and unique"));
        }
    }
    for n in &nodes[1..] {
        let p = &n.path;
        if p.split(|&b| b == b'/')
            .any(|c| c.is_empty() || c == b"." || c == b"..")
            || p.contains(&0)
        {
            return Err(Error::corrupt(format!(
                "invalid node path {:?}",
                String::from_utf8_lossy(p)
            )));
        }
        let parent: &[u8] = match p.iter().rposition(|&b| b == b'/') {
            Some(i) => &p[..i],
            None => b"",
        };
        if !dirs.contains(parent) {
            return Err(Error::corrupt(format!(
                "node {:?} has no parent directory node",
                String::from_utf8_lossy(p)
            )));
        }
        if matches!(n.kind, NodeKind::Dir { .. }) {
            dirs.insert(p);
        }
    }
    Ok(())
}

pub(crate) fn tree_from_wire(stats: Stats, roots: Vec<RootWire>) -> Result<Tree> {
    let mut out = Vec::with_capacity(roots.len());
    for r in roots {
        let path = RootPath::parse(&r.path).map_err(|e| Error::corrupt(e.to_string()))?;
        let nodes = r
            .nodes
            .into_iter()
            .map(node_from_wire)
            .collect::<Result<Vec<_>>>()?;
        check_nodes(&nodes)?;
        out.push(RootRecord {
            path,
            exclude: r.exclude,
            nodes,
        });
    }
    let t = Tree::new(out);
    if t.stats != stats {
        return Err(Error::corrupt("stats do not match the nodes"));
    }
    Ok(t)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn sample_tree() -> Tree {
        let h = Hash::of(b"content");
        Tree::new(vec![RootRecord {
            path: RootPath::parse("~alice/cfg").expect("path"),
            exclude: vec!["*.log".into()],
            nodes: vec![
                Node {
                    path: b"".to_vec(),
                    kind: NodeKind::Dir { mode: 0o755 },
                    user: "alice".into(),
                    group: "users".into(),
                    mtime: 1,
                },
                Node {
                    path: b"a.txt".to_vec(),
                    kind: NodeKind::File {
                        mode: 0o644,
                        size: 7,
                        hash: h,
                        chunks: vec![h],
                    },
                    user: "alice".into(),
                    group: "users".into(),
                    mtime: 2,
                },
                Node {
                    path: b"bad\xffname".to_vec(),
                    kind: NodeKind::Symlink {
                        target: b"a.txt".to_vec(),
                    },
                    user: "alice".into(),
                    group: "users".into(),
                    mtime: 3,
                },
                Node {
                    path: b"sub".to_vec(),
                    kind: NodeKind::Dir { mode: 0o700 },
                    user: "alice".into(),
                    group: "users".into(),
                    mtime: 4,
                },
                Node {
                    path: b"sub/empty".to_vec(),
                    kind: NodeKind::File {
                        mode: 0o600,
                        size: 0,
                        hash: Hash::of(b""),
                        chunks: vec![],
                    },
                    user: "alice".into(),
                    group: "users".into(),
                    mtime: 5,
                },
            ],
        }])
    }

    fn sample() -> Snapshot {
        let t = sample_tree();
        Snapshot {
            entry: "cfg".into(),
            created: "2026-12-05T17:40:12.5Z".parse().expect("ts"),
            host: "host".into(),
            user: "alice".into(),
            parent: None,
            origin: None,
            encrypted: false,
            objects: t.chunk_ids().into_iter().collect(),
            body: Body::Plain(t),
        }
    }

    #[test]
    fn round_trip_is_identical() {
        let s = sample();
        let bytes = s.to_json();
        let back = Snapshot::parse(&bytes, "cfg").expect("parse");
        assert_eq!(back, s);
        assert_eq!(back.to_json(), bytes, "canonical form must be stable");
        let text = String::from_utf8(bytes).expect("utf8");
        assert!(text.contains("\"path_hex\": \"626164ff6e616d65\""));
    }

    #[test]
    fn rejects_inconsistencies() {
        let good = String::from_utf8(sample().to_json()).expect("utf8");
        for (from, to) in [
            ("\"entry\": \"cfg\"", "\"entry\": \"other\""),
            ("\"mode\": \"0644\"", "\"mode\": \"4644\""),
            ("\"files\": 2", "\"files\": 3"),
            ("\"type\": \"symlink\"", "\"type\": \"fifo\""),
            ("\"path\": \"sub\"", "\"path\": \"zzz\""),
            ("\"format_version\": 1", "\"format_version\": 2"),
        ] {
            assert!(good.contains(from), "{from}");
            let bad = good.replacen(from, to, 1);
            assert!(
                Snapshot::parse(bad.as_bytes(), "cfg").is_err(),
                "{from} -> {to} accepted"
            );
        }
    }

    #[test]
    fn snap_ids() {
        let ts: jiff::Timestamp = "2026-12-05T17:40:12Z".parse().expect("ts");
        let id = SnapId::compute(ts, b"x");
        assert!(id.as_str().starts_with("20261205T174012Z-"));
        assert!(SnapId::parse(id.as_str()).is_some());
        assert!(id.matches(b"x"));
        assert!(!id.matches(b"y"));
        assert_eq!(id.when(), "2026-12-05 17:40:12");
        assert!(SnapId::parse("20261205T174012Z-XYZ").is_none());
    }

    #[test]
    fn tree_json_round_trip() {
        let t = sample_tree();
        assert_eq!(Tree::from_json(&t.to_json()).expect("parse"), t);
    }
}
