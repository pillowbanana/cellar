//! Undo records (FORMAT §10.2, G5).

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::config::Mode;
use crate::crypto::Keys;
use crate::error::{Context, Error, Result};
use crate::fsx::atomic::{mkdirs, write_atomic};
use crate::fsx::creds::{identity_for, with_identity};
use crate::fsx::tree::{open_dir_path, remove_tree_at};
use crate::hash::Hash;
use crate::ops::restore::apply_root;
use crate::ops::scan::{Content, scan};
use crate::paths::{self, RootPath};
use crate::store::object::{ObjectStore, PutStats};
use crate::store::snapshot::{
    RootRecord, Stats, Tree, tree_from_wire, ts_string, write_tree_fields,
};
use crate::store::{Cellar, open_sealed, seal_tree_into};

/// A live root to capture before it is replaced.
#[derive(Debug, Clone)]
pub struct Target {
    pub path: RootPath,
    pub dest: PathBuf,
    pub exclude: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UndoSummary {
    pub id: String,
    pub entry: String,
    pub created: String,
    pub restored: String,
    pub encrypted: bool,
    pub roots: Vec<String>,
}

#[derive(Debug)]
pub struct UndoRecord {
    pub id: String,
    pub entry: String,
    pub created: String,
    pub restored: String,
    pub encrypted: bool,
    pub absent: Vec<RootPath>,
    pub objects: Vec<Hash>,
    pub tree: Option<Tree>,
    pub sealed: Vec<Hash>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    format: String,
    format_version: u32,
    entry: String,
    created: String,
    host: String,
    user: String,
    restored: String,
    encrypted: bool,
    absent: Vec<String>,
    objects: Vec<Hash>,
    #[serde(default)]
    stats: Option<Stats>,
    #[serde(default)]
    roots: Option<Vec<crate::store::snapshot::RootWire>>,
    #[serde(default)]
    sealed: Option<Vec<Hash>>,
}

fn dir_of(cellar: &Cellar, id: &str) -> PathBuf {
    cellar.undo_dir().join(id)
}

fn store_of(cellar: &Cellar, id: &str) -> ObjectStore {
    ObjectStore::new(
        dir_of(cellar, id).join("objects"),
        cellar.tmp().clone(),
        cellar.settings.compression.level,
    )
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Capture the current contents of `targets` into a new undo record. Roots
/// that do not exist are recorded as absent. Returns the record id.
pub fn capture(
    cellar: &Cellar,
    entry: &str,
    encrypted: bool,
    restored: &str,
    targets: &[Target],
    keys: Option<&Keys>,
) -> Result<String> {
    if encrypted && keys.is_none() {
        return Err(Error::locked(format!("entry {entry} is encrypted")));
    }
    let now = jiff::Timestamp::now();
    let id = format!(
        "{}-{entry}-{}",
        now.strftime("%Y%m%dT%H%M%SZ"),
        &crate::fsx::random_suffix()[..6]
    );
    let dir = dir_of(cellar, &id);
    mkdirs(&dir, 0o700, cellar.owner())?;
    let store = store_of(cellar, &id);
    let mut stats = PutStats::default();
    let mut roots = Vec::new();
    let mut absent = Vec::new();
    let result: Result<()> = (|| {
        for t in targets {
            let out = scan(
                &t.dest,
                &t.exclude,
                Content::Store {
                    store: &store,
                    keys,
                    stats: &mut stats,
                },
            )
            .map_err(|e| e.context(format!("saving the current {} for undo", t.dest.display())))?;
            match out {
                Some(o) => roots.push(RootRecord {
                    path: t.path.clone(),
                    exclude: t.exclude.clone(),
                    nodes: o.nodes,
                }),
                None => absent.push(t.path.clone()),
            }
        }
        let tree = Tree::new(roots.clone());
        let mut objects: BTreeSet<Hash> = tree.chunk_ids();
        let mut s = String::from("{\n");
        s.push_str("  \"format\": \"cellar-undo\",\n  \"format_version\": 1,\n");
        let js = |v: &str| serde_json::to_string(v).unwrap_or_default();
        let _ = writeln!(s, "  \"entry\": {},", js(entry));
        let _ = writeln!(s, "  \"created\": \"{}\",", ts_string(now));
        let _ = writeln!(s, "  \"host\": {},", js(&crate::users::hostname()));
        let _ = writeln!(s, "  \"user\": {},", js(&crate::users::invoking_user()));
        let _ = writeln!(s, "  \"restored\": {},", js(restored));
        let _ = writeln!(s, "  \"encrypted\": {encrypted},");
        let absent_s: Vec<String> = absent
            .iter()
            .map(|a: &RootPath| js(&a.to_string()))
            .collect();
        let _ = writeln!(s, "  \"absent\": [{}],", absent_s.join(", "));
        let body = match keys.filter(|_| encrypted) {
            Some(k) => {
                let sealed = seal_tree_into(&store, &tree, k, &mut stats)?;
                objects.extend(sealed.iter().copied());
                let ids: Vec<String> = sealed.iter().map(|h| format!("\"{h}\"")).collect();
                format!("  \"sealed\": [{}]\n", ids.join(", "))
            }
            None => {
                let mut b = String::new();
                write_tree_fields(&mut b, &tree);
                b
            }
        };
        let ids: Vec<String> = objects.iter().map(|h| format!("\"{h}\"")).collect();
        let _ = writeln!(s, "  \"objects\": [{}],", ids.join(", "));
        s.push_str(&body);
        s.push_str("}\n");
        write_atomic(cellar.tmp(), &dir.join("undo.json"), 0o600, s.as_bytes())
    })();
    if let Err(e) = result {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(e);
    }
    Ok(id)
}

pub fn load(cellar: &Cellar, id: &str) -> Result<UndoRecord> {
    if !valid_id(id) {
        return Err(Error::usage(format!("invalid undo id {id:?}")));
    }
    let p = dir_of(cellar, id).join("undo.json");
    let bytes = match std::fs::read(&p) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(Error::usage(format!("no undo record {id:?}"))
                .with_hint("see `cellar undo --list`"));
        }
        Err(e) => return Err(Error::msg(format!("cannot read {}", p.display())).with_source(e)),
    };
    let w: Wire = serde_json::from_slice(&bytes)
        .map_err(|e| Error::corrupt(format!("undo record {id} is damaged: {e}")))?;
    if w.format != "cellar-undo" || w.format_version != 1 {
        return Err(Error::corrupt(format!(
            "undo record {id} has an unknown format"
        )));
    }
    let _ = (&w.host, &w.user);
    let absent = w
        .absent
        .iter()
        .map(|a| RootPath::parse(a))
        .collect::<Result<Vec<_>>>()?;
    let (tree, sealed) = match (w.encrypted, w.stats, w.roots, w.sealed) {
        (false, Some(st), Some(r), None) => (Some(tree_from_wire(st, r)?), Vec::new()),
        (true, None, None, Some(s)) => (None, s),
        _ => return Err(Error::corrupt(format!("undo record {id} is inconsistent"))),
    };
    Ok(UndoRecord {
        id: id.to_owned(),
        entry: w.entry,
        created: w.created,
        restored: w.restored,
        encrypted: w.encrypted,
        absent,
        objects: w.objects,
        tree,
        sealed,
    })
}

/// All undo records, newest first.
pub fn list(cellar: &Cellar) -> Result<Vec<UndoSummary>> {
    let mut ids = record_ids(cellar)?;
    ids.reverse();
    let mut out = Vec::new();
    for id in ids {
        match load(cellar, &id) {
            Ok(r) => {
                let mut roots: Vec<String> = r
                    .tree
                    .as_ref()
                    .map(|t| t.roots.iter().map(|x| x.path.to_string()).collect())
                    .unwrap_or_default();
                roots.extend(r.absent.iter().map(|a| format!("{a} (absent)")));
                out.push(UndoSummary {
                    id: r.id,
                    entry: r.entry,
                    created: r.created,
                    restored: r.restored,
                    encrypted: r.encrypted,
                    roots,
                });
            }
            Err(_) => out.push(UndoSummary {
                id,
                entry: "?".into(),
                created: String::new(),
                restored: "damaged record".into(),
                encrypted: false,
                roots: Vec::new(),
            }),
        }
    }
    Ok(out)
}

/// Undo record ids, oldest first. Ordered by their creation time with
/// nanoseconds (from undo.json), not by id: ids only have second precision.
fn record_ids(cellar: &Cellar) -> Result<Vec<String>> {
    #[derive(Deserialize)]
    struct Created {
        created: String,
    }
    let dir = cellar.undo_dir();
    let mut ids: Vec<(String, String)> = Vec::new();
    let rd = match std::fs::read_dir(&dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(Error::msg(format!("cannot read {}", dir.display())).with_source(e)),
    };
    for ent in rd {
        let ent = ent.ctx(|| format!("cannot read {}", dir.display()))?;
        let n = ent.file_name().to_string_lossy().into_owned();
        let file = ent.path().join("undo.json");
        if !valid_id(&n) || !file.is_file() {
            continue;
        }
        let created = std::fs::read(&file)
            .ok()
            .and_then(|b| serde_json::from_slice::<Created>(&b).ok())
            .map(|c| c.created)
            .unwrap_or_default();
        ids.push((created, n));
    }
    ids.sort();
    Ok(ids.into_iter().map(|(_, n)| n).collect())
}

#[derive(Debug, Serialize)]
pub struct UndoReport {
    pub applied: String,
    pub entry: String,
    /// The record that captured what this undo replaced.
    pub new_record: String,
    pub warnings: Vec<String>,
}

/// Put back what record `id` captured. The caller holds the exclusive lock.
pub fn apply(cellar: &Cellar, id: &str, keys: Option<&Keys>) -> Result<UndoReport> {
    let rec = load(cellar, id)?;
    let store = store_of(cellar, id);
    let tree = match (&rec.tree, rec.encrypted) {
        (Some(t), _) => t.clone(),
        (None, true) => {
            let k = keys.ok_or_else(|| Error::locked(format!("undo record {id} is encrypted")))?;
            open_sealed(&store, &rec.sealed, k)?
        }
        (None, false) => return Err(Error::corrupt(format!("undo record {id} has no tree"))),
    };
    let mut targets = Vec::new();
    for r in &tree.roots {
        targets.push(Target {
            path: r.path.clone(),
            dest: r.path.resolve()?,
            exclude: r.exclude.clone(),
        });
    }
    // An absent root will be deleted entirely, so capture all of it.
    for a in &rec.absent {
        targets.push(Target {
            path: a.clone(),
            dest: a.resolve()?,
            exclude: Vec::new(),
        });
    }
    for t in &targets {
        paths::check_allowed(&t.dest, cellar.root())?;
    }
    let new_record = capture(
        cellar,
        &rec.entry,
        rec.encrypted,
        &format!("undo:{id}"),
        &targets,
        if rec.encrypted { keys } else { None },
    )?;
    let mut warnings = Vec::new();
    for (r, t) in tree.roots.iter().zip(&targets) {
        apply_root(&store, keys, r, &t.dest, Mode::Mirror, &mut warnings).map_err(|e| {
            e.context(format!("undoing {}", r.path)).with_hint(format!(
                "`cellar undo {new_record}` reverts this partial undo"
            ))
        })?;
    }
    for a in &rec.absent {
        let dest = a.resolve()?;
        let (parent, name) = paths::split(&dest)?;
        if !parent.is_dir() {
            continue;
        }
        with_identity(identity_for(parent)?, || {
            let pfd = open_dir_path(parent)?;
            remove_tree_at(std::os::fd::AsFd::as_fd(&pfd), name).map_err(|e| {
                Error::msg(format!("cannot remove {}", dest.display()))
                    .with_source(std::io::Error::from(e))
            })
        })?;
    }
    cellar.local().forget(&rec.entry)?;
    prune(cellar)?;
    Ok(UndoReport {
        applied: id.to_owned(),
        entry: rec.entry,
        new_record,
        warnings: warnings.into_iter().collect(),
    })
}

/// Apply `[undo] keep_last` / `keep_days`.
pub fn prune(cellar: &Cellar) -> Result<usize> {
    let ids = record_ids(cellar)?;
    let u = &cellar.settings.undo;
    let now = jiff::Timestamp::now();
    let mut removed = 0;
    let n = ids.len();
    for (i, id) in ids.iter().enumerate() {
        let newer = n - 1 - i;
        let too_many = u.keep_last > 0 && newer >= u.keep_last as usize;
        let too_old = u.keep_days > 0
            && crate::store::snapshot::compact_ts(id)
                .is_some_and(|t| now.duration_since(t).as_secs() > i64::from(u.keep_days) * 86_400);
        if too_many || too_old {
            remove(cellar, id)?;
            removed += 1;
        }
    }
    Ok(removed)
}

fn remove(cellar: &Cellar, id: &str) -> Result<()> {
    let d = dir_of(cellar, id);
    std::fs::remove_dir_all(&d).ctx(|| format!("cannot remove {}", d.display()))
}

/// Delete every undo record.
pub fn clear(cellar: &Cellar) -> Result<usize> {
    let ids = record_ids(cellar)?;
    for id in &ids {
        remove(cellar, id)?;
    }
    Ok(ids.len())
}

/// The newest record id.
pub fn latest(cellar: &Cellar) -> Result<Option<String>> {
    Ok(record_ids(cellar)?.pop())
}
