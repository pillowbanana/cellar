//! Versions of an entry: retention, selection, checkout.

use serde::Serialize;

use crate::config::History;
use crate::error::{Error, Result};
use crate::ops::gc;
use crate::store::Cellar;
use crate::store::entry::EntryDef;
use crate::store::snapshot::{Body, SnapId, Snapshot};

fn age_secs(id: &SnapId, now: jiff::Timestamp) -> Option<i64> {
    let ts = crate::store::snapshot::compact_ts(id.as_str())?;
    Some(now.duration_since(ts).as_secs())
}

/// Drop versions that the history settings do not keep. The current (last)
/// version is always kept. Returns how many were dropped.
pub fn apply_retention(def: &mut EntryDef, h: &History) -> usize {
    let before = def.versions.len();
    if before <= 1 {
        return 0;
    }
    if !h.enabled {
        let last = def.versions.pop();
        def.versions = last.into_iter().collect();
        return before - 1;
    }
    let now = jiff::Timestamp::now();
    let n = def.versions.len();
    let keep: Vec<SnapId> = def
        .versions
        .iter()
        .enumerate()
        .filter(|(i, id)| {
            let newer = n - 1 - i;
            if newer == 0 {
                return true;
            }
            let by_count = h.keep_last == 0 || newer < h.keep_last as usize;
            let by_age = h.keep_days == 0
                || age_secs(id, now).is_none_or(|s| s <= i64::from(h.keep_days) * 86_400);
            by_count && by_age
        })
        .map(|(_, id)| id.clone())
        .collect();
    def.versions = keep;
    before - def.versions.len()
}

/// Resolve a version selector: none (current), `~N` (N versions back), a
/// full id, or a unique prefix of an id or of its digest.
pub fn resolve(def: &EntryDef, name: &str, sel: Option<&str>) -> Result<SnapId> {
    let none = || Error::usage(format!("{name} has no saved version"));
    let Some(sel) = sel else {
        return def.current().cloned().ok_or_else(none);
    };
    if let Some(n) = sel.strip_prefix('~') {
        let back: usize = n.parse().map_err(|_| {
            Error::usage(format!(
                "invalid version {sel:?} (use ~1 for the previous one)"
            ))
        })?;
        let len = def.versions.len();
        return if back < len {
            Ok(def.versions[len - 1 - back].clone())
        } else {
            Err(Error::usage(format!("{name} has only {len} version(s)")))
        };
    }
    let matches: Vec<&SnapId> = def
        .versions
        .iter()
        .filter(|id| id.as_str().starts_with(sel) || id.digest().starts_with(sel))
        .collect();
    match matches.as_slice() {
        [one] => Ok((*one).clone()),
        [] => Err(
            Error::usage(format!("{name} has no version matching {sel:?}"))
                .with_hint(format!("see `cellar history {name}`")),
        ),
        _ => Err(Error::usage(format!(
            "{sel:?} matches several versions of {name}; be more specific"
        ))),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct VersionInfo {
    pub id: SnapId,
    pub when: String,
    pub host: String,
    pub user: String,
    pub current: bool,
    /// The version this machine was last synced to.
    pub synced_here: bool,
    pub origin: Option<SnapId>,
    pub encrypted: bool,
    pub files: Option<u64>,
    pub bytes: Option<u64>,
    pub damaged: Option<String>,
}

/// Versions of an entry, newest first.
pub fn list(cellar: &Cellar, name: &str) -> Result<Vec<VersionInfo>> {
    let def = cellar.load_entry(name)?;
    let synced = cellar
        .local()
        .load_sync()
        .entries
        .get(name)
        .map(|s| s.snapshot.clone());
    let current = def.current().cloned();
    let mut out = Vec::new();
    for id in def.versions.iter().rev() {
        let base = VersionInfo {
            id: id.clone(),
            when: id.when(),
            host: String::new(),
            user: String::new(),
            current: Some(id) == current.as_ref(),
            synced_here: Some(id) == synced.as_ref(),
            origin: None,
            encrypted: def.encrypted,
            files: None,
            bytes: None,
            damaged: None,
        };
        out.push(match cellar.load_snapshot(name, id) {
            Ok(s) => {
                let (files, bytes) = match &s.body {
                    Body::Plain(t) => (Some(t.stats.files), Some(t.stats.bytes)),
                    Body::Sealed(_) => (None, None),
                };
                VersionInfo {
                    host: s.host,
                    user: s.user,
                    origin: s.origin,
                    encrypted: s.encrypted,
                    files,
                    bytes,
                    ..base
                }
            }
            Err(e) => VersionInfo {
                damaged: Some(e.to_string()),
                ..base
            },
        });
    }
    Ok(out)
}

/// Make an older version current by copying it as a new version (nothing is
/// lost; the live files are not touched). No key needed, even when
/// encrypted: the sealed tree is reused as is.
pub fn checkout(cellar: &Cellar, name: &str, sel: &str) -> Result<SnapId> {
    let mut def = cellar.load_entry(name)?;
    let target = resolve(&def, name, Some(sel))?;
    if def.current() == Some(&target) {
        return Err(Error::usage(format!(
            "{target} is already the current version of {name}"
        )));
    }
    let old = cellar.load_snapshot(name, &target)?;
    let snap = Snapshot {
        created: jiff::Timestamp::now(),
        host: crate::users::hostname(),
        user: crate::users::invoking_user(),
        parent: def.current().cloned(),
        origin: Some(target),
        ..old
    };
    let id = cellar.write_snapshot(&snap)?;
    def.versions.push(id.clone());
    apply_retention(&mut def, &cellar.settings.history);
    cellar.write_entry(name, &def)?;
    gc::collect(cellar)?;
    Ok(id)
}

/// Drop specific versions (never the current one), or apply the retention
/// settings when `versions` is empty. Returns how many were dropped.
pub fn prune(cellar: &Cellar, name: &str, versions: &[String]) -> Result<usize> {
    let mut def = cellar.load_entry(name)?;
    let dropped = if versions.is_empty() {
        apply_retention(&mut def, &cellar.settings.history)
    } else {
        let mut drop = Vec::new();
        for v in versions {
            let id = resolve(&def, name, Some(v))?;
            if def.current() == Some(&id) {
                return Err(Error::usage(format!(
                    "{id} is the current version of {name} and cannot be dropped"
                )));
            }
            drop.push(id);
        }
        let before = def.versions.len();
        def.versions.retain(|v| !drop.contains(v));
        before - def.versions.len()
    };
    if dropped > 0 {
        cellar.write_entry(name, &def)?;
        gc::collect(cellar)?;
    }
    Ok(dropped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Mode;

    fn def_with(n: usize) -> EntryDef {
        let mut d = EntryDef::new(Mode::Mirror, false, String::new());
        let now = jiff::Timestamp::now();
        for i in 0..n {
            let t = now - jiff::SignedDuration::from_hours(24 * (n - i) as i64);
            d.versions
                .push(SnapId::compute(t, format!("{i}").as_bytes()));
        }
        d
    }

    #[test]
    fn retention() {
        let mut d = def_with(5);
        let last = d.versions[4].clone();
        assert_eq!(
            apply_retention(
                &mut d,
                &History {
                    enabled: false,
                    keep_last: 10,
                    keep_days: 0
                }
            ),
            4
        );
        assert_eq!(d.versions, vec![last]);

        let mut d = def_with(5);
        assert_eq!(
            apply_retention(
                &mut d,
                &History {
                    enabled: true,
                    keep_last: 3,
                    keep_days: 0
                }
            ),
            2
        );
        let mut d = def_with(5);
        // Versions are 1..5 days old; keep 2.5 days → the 1- and 2-day-old ones, plus current.
        assert_eq!(
            apply_retention(
                &mut d,
                &History {
                    enabled: true,
                    keep_last: 0,
                    keep_days: 2
                }
            ),
            3
        );
        assert_eq!(d.versions.len(), 2);
    }

    #[test]
    fn selectors() {
        let d = def_with(3);
        assert_eq!(resolve(&d, "x", None).ok(), Some(d.versions[2].clone()));
        assert_eq!(
            resolve(&d, "x", Some("~1")).ok(),
            Some(d.versions[1].clone())
        );
        assert!(resolve(&d, "x", Some("~3")).is_err());
        let digest = &d.versions[0].digest()[..10];
        assert_eq!(
            resolve(&d, "x", Some(digest)).ok(),
            Some(d.versions[0].clone())
        );
        assert!(resolve(&d, "x", Some("zzz")).is_err());
    }
}
