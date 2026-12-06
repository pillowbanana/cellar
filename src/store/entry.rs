//! Entry definitions, `entries/<name>.toml` (FORMAT §5).

use serde::{Deserialize, Serialize};

use crate::config::{FORMAT_VERSION, Mode};
use crate::error::{Error, Result};
use crate::paths::RootPath;
use crate::store::snapshot::SnapId;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntryDef {
    pub format_version: u32,
    #[serde(default)]
    pub description: String,
    pub encrypted: bool,
    pub mode: Mode,
    pub created: String,
    /// Oldest first; the last one is the current version.
    #[serde(default)]
    pub versions: Vec<SnapId>,
    #[serde(default)]
    pub roots: Vec<RootDef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootDef {
    pub path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
}

impl RootDef {
    pub fn root_path(&self) -> Result<RootPath> {
        RootPath::parse(&self.path)
    }
}

/// `^[a-z0-9][a-z0-9_-]{0,63}$` (FORMAT §3.1).
pub fn valid_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}

pub fn check_name(name: &str) -> Result<()> {
    if valid_name(name) {
        Ok(())
    } else {
        Err(Error::usage(format!(
            "invalid entry name {name:?}: use lowercase letters, digits, '-' and '_' (max 64, starting with a letter or digit)"
        )))
    }
}

impl EntryDef {
    pub fn new(mode: Mode, encrypted: bool, description: String) -> Self {
        EntryDef {
            format_version: FORMAT_VERSION,
            description,
            encrypted,
            mode,
            created: jiff::Timestamp::now()
                .strftime("%Y-%m-%dT%H:%M:%SZ")
                .to_string(),
            versions: Vec::new(),
            roots: Vec::new(),
        }
    }

    pub fn current(&self) -> Option<&SnapId> {
        self.versions.last()
    }

    pub fn parse(text: &str) -> Result<Self> {
        let d: EntryDef =
            toml::from_str(text).map_err(|e| Error::corrupt(format!("invalid entry file: {e}")))?;
        if d.format_version != FORMAT_VERSION {
            return Err(Error::usage(format!(
                "entry format_version {} is not supported",
                d.format_version
            ))
            .with_hint("upgrade cellar"));
        }
        let mut seen = std::collections::BTreeSet::new();
        for v in &d.versions {
            if !seen.insert(v) {
                return Err(Error::corrupt(format!("version {v} is listed twice")));
            }
        }
        let roots = d
            .roots
            .iter()
            .map(RootDef::root_path)
            .collect::<Result<Vec<_>>>()
            .map_err(|e| Error::corrupt(e.to_string()))?;
        for (i, a) in roots.iter().enumerate() {
            for b in &roots[i + 1..] {
                if lexically_overlap(a, b) {
                    return Err(Error::corrupt(format!("roots {a} and {b} overlap")));
                }
            }
        }
        Ok(d)
    }

    pub fn to_toml(&self) -> Result<String> {
        let body = toml::to_string_pretty(self)
            .map_err(|e| Error::msg(format!("cannot serialise entry: {e}")))?;
        Ok(format!(
            "# cellar entry; see docs/FORMAT.md §5. The last of `versions` is the current one.\n{body}"
        ))
    }
}

/// Overlap test that needs no user database: same base and one path is a
/// prefix of the other.
pub fn lexically_overlap(a: &RootPath, b: &RootPath) -> bool {
    match (a, b) {
        (RootPath::Abs(x), RootPath::Abs(y)) => crate::paths::overlaps(x, y),
        (RootPath::Home { user: u1, rel: r1 }, RootPath::Home { user: u2, rel: r2 }) => {
            u1 == u2 && crate::paths::overlaps(r1, r2)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for ok in ["myapp", "a", "ssh-keys", "x_1", "0abc"] {
            assert!(valid_name(ok), "{ok}");
        }
        for bad in ["", "MyApp", "-a", "_a", "a.b", "a/b", "..", &"a".repeat(65)] {
            assert!(!valid_name(bad), "{bad}");
        }
    }

    #[test]
    fn toml_round_trip() {
        let mut d = EntryDef::new(Mode::Mirror, false, "test".into());
        d.roots.push(RootDef {
            path: "~alice/.config/myapp".into(),
            exclude: vec!["*.log".into()],
        });
        d.roots.push(RootDef {
            path: "/etc/x.conf".into(),
            exclude: vec![],
        });
        let text = d.to_toml().expect("toml");
        assert_eq!(EntryDef::parse(&text).expect("parse"), d);
    }

    #[test]
    fn rejects_overlap_and_unknown() {
        let base = "format_version = 1\nencrypted = false\nmode = \"mirror\"\ncreated = \"x\"\n";
        let overlap =
            format!("{base}[[roots]]\npath = \"/etc/a\"\n[[roots]]\npath = \"/etc/a/b\"\n");
        assert!(EntryDef::parse(&overlap).is_err());
        assert!(EntryDef::parse(&format!("{base}colour = 1\n")).is_err());
        assert!(EntryDef::parse(base).is_ok());
    }
}
