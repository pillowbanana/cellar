//! `cellar.toml` (FORMAT §4) and locating the cellar (FORMAT §11).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Context, Error, Result};
use crate::units::ByteSize;

pub const FORMAT_VERSION: u32 = 1;

/// Restore mode of an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// The destination becomes an exact copy; extra files are removed.
    Mirror,
    /// Stored files are written; nothing else is removed.
    Merge,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Mirror => "mirror",
            Mode::Merge => "merge",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub format_version: u32,
    #[serde(default)]
    pub history: History,
    #[serde(default)]
    pub compression: Compression,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub restore: RestoreSettings,
    #[serde(default)]
    pub undo: UndoSettings,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct History {
    pub enabled: bool,
    pub keep_last: u32,
    pub keep_days: u32,
}

impl Default for History {
    fn default() -> Self {
        History {
            enabled: false,
            keep_last: 10,
            keep_days: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Compression {
    pub level: i32,
}

impl Default for Compression {
    fn default() -> Self {
        Compression { level: 3 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    pub warn_file_size: ByteSize,
    pub max_file_size: ByteSize,
    pub warn_entry_size: ByteSize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            warn_file_size: ByteSize(50 << 20),
            max_file_size: ByteSize(1 << 30),
            warn_entry_size: ByteSize(200 << 20),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RestoreSettings {
    pub mode: Mode,
}

impl Default for RestoreSettings {
    fn default() -> Self {
        RestoreSettings { mode: Mode::Mirror }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct UndoSettings {
    pub keep_last: u32,
    pub keep_days: u32,
}

impl Default for UndoSettings {
    fn default() -> Self {
        UndoSettings {
            keep_last: 10,
            keep_days: 30,
        }
    }
}

/// The file `cellar init` writes: every setting, with its default and an
/// explanation.
pub const DEFAULT_TOML: &str = r#"# cellar settings, shared by every machine that uses this cellar.
# The format is described in docs/FORMAT.md in the cellar sources.
format_version = 1

[history]
# Keep older versions of each entry when saving.
enabled   = false
# With history enabled: how many versions to keep per entry (0 = unlimited)...
keep_last = 10
# ...and for how many days (0 = no time limit). The current version is always kept.
keep_days = 0

[compression]
# zstd level, 1 (fastest) to 19 (smallest).
level = 3

[limits]
# Warn when a single file is larger than this.
warn_file_size  = "50MiB"
# Refuse files larger than this unless --force is given.
max_file_size   = "1GiB"
# Warn when an entry is larger than this in total.
warn_entry_size = "200MiB"

[restore]
# Default restore mode for new entries:
#   "mirror"  the destination becomes an exact copy (extra files are removed, into undo)
#   "merge"   stored files are written, nothing else is touched
mode = "mirror"

[undo]
# Restores whose previous contents are kept in .state/undo (machine-local)...
keep_last = 10
# ...for at most this many days (0 = no time limit).
keep_days = 30
"#;

impl Settings {
    pub fn parse(text: &str) -> Result<Self> {
        let s: Settings =
            toml::from_str(text).map_err(|e| Error::usage(format!("invalid cellar.toml: {e}")))?;
        s.validate()?;
        Ok(s)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text =
            std::fs::read_to_string(path).ctx(|| format!("cannot read {}", path.display()))?;
        Self::parse(&text).map_err(|e| e.context(path.display()))
    }

    fn validate(&self) -> Result<()> {
        if self.format_version != FORMAT_VERSION {
            return Err(Error::usage(format!(
                "cellar.toml has format_version {}, this cellar understands {FORMAT_VERSION}",
                self.format_version
            ))
            .with_hint("upgrade cellar"));
        }
        if !(1..=19).contains(&self.compression.level) {
            return Err(Error::usage(format!(
                "compression.level must be between 1 and 19, not {}",
                self.compression.level
            )));
        }
        if self.limits.max_file_size.0 == 0 {
            return Err(Error::usage("limits.max_file_size must not be 0"));
        }
        Ok(())
    }
}

/// System-wide pointer written by the NixOS module.
pub const SYSTEM_CONFIG: &str = "/etc/cellar/config.toml";
pub const DEFAULT_DIR: &str = "/etc/nixos/cellar";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SystemConfig {
    path: PathBuf,
}

/// Where the cellar is, by precedence (FORMAT §11).
pub fn locate(flag: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = flag {
        return Ok(p.to_path_buf());
    }
    if let Some(p) = std::env::var_os("CELLAR_DIR").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(p));
    }
    match std::fs::read_to_string(SYSTEM_CONFIG) {
        Ok(text) => {
            let c: SystemConfig = toml::from_str(&text)
                .map_err(|e| Error::msg(format!("invalid {SYSTEM_CONFIG}: {e}")))?;
            Ok(c.path)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(PathBuf::from(DEFAULT_DIR)),
        Err(e) => Err(Error::msg(format!("cannot read {SYSTEM_CONFIG}")).with_source(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_file_is_valid_and_matches_defaults() {
        let s = Settings::parse(DEFAULT_TOML).expect("valid");
        assert!(!s.history.enabled);
        assert_eq!(s.compression.level, 3);
        assert_eq!(s.limits.warn_file_size, ByteSize(50 << 20));
        assert_eq!(s.restore.mode, Mode::Mirror);
        assert_eq!(s.undo.keep_days, 30);
    }

    #[test]
    fn minimal_and_invalid() {
        assert!(Settings::parse("format_version = 1").is_ok());
        assert!(Settings::parse("format_version = 2").is_err());
        assert!(Settings::parse("format_version = 1\n[history]\nenable = true").is_err());
        assert!(Settings::parse("format_version = 1\n[compression]\nlevel = 22").is_err());
    }
}
