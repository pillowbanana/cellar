//! Root paths (FORMAT §5.1): absolute, or relative to a user's home.

use std::ffi::OsStr;
use std::fmt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use crate::error::{Context, Error, Result};
use crate::users;

/// Where a root lives, in the portable form stored in the cellar.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RootPath {
    /// `/etc/ssh/sshd_config`
    Abs(PathBuf),
    /// `~alice/.config/myapp`: `rel` is non-empty and relative.
    Home { user: String, rel: PathBuf },
}

/// Directories no root may live under.
const FORBIDDEN_PREFIXES: [&str; 5] = ["/nix", "/proc", "/sys", "/dev", "/run"];

impl RootPath {
    /// Parse the stored form. Strict: the string must already be normalised.
    pub fn parse(s: &str) -> Result<Self> {
        let bad = |why: &str| Error::usage(format!("invalid root path {s:?}: {why}"));
        if let Some(rest) = s.strip_prefix('~') {
            let (user, rel) = rest
                .split_once('/')
                .ok_or_else(|| bad("expected ~user/path"))?;
            if !users::valid_user_name(user) {
                return Err(bad("invalid user name"));
            }
            check_components(rel, false).map_err(bad)?;
            Ok(RootPath::Home {
                user: user.to_owned(),
                rel: PathBuf::from(rel),
            })
        } else if let Some(rest) = s.strip_prefix('/') {
            check_components(rest, false).map_err(bad)?;
            Ok(RootPath::Abs(PathBuf::from(s)))
        } else {
            Err(bad("must start with / or ~user/"))
        }
    }

    /// The absolute location on this machine.
    pub fn resolve(&self) -> Result<PathBuf> {
        match self {
            RootPath::Abs(p) => Ok(p.clone()),
            RootPath::Home { user, rel } => {
                let info = users::user_by_name(user).ok_or_else(|| {
                    Error::msg(format!("user {user:?} does not exist on this machine"))
                        .with_hint("create the user, or restore on a machine where it exists")
                })?;
                Ok(info.home.join(rel))
            }
        }
    }

    /// For home roots: the home directory, which must exist before restoring.
    pub fn home_dir(&self) -> Option<PathBuf> {
        match self {
            RootPath::Abs(_) => None,
            RootPath::Home { user, .. } => users::user_by_name(user).map(|u| u.home),
        }
    }

    /// Short form for the given viewer: `~/x` for their own home.
    pub fn display_for(&self, viewer: &str) -> String {
        match self {
            RootPath::Home { user, rel } if user == viewer => format!("~/{}", rel.display()),
            other => other.to_string(),
        }
    }

    /// Turn a path typed by the user into a root (FORMAT §5.1): make it
    /// absolute, resolve symlinks in the parent directories but not in the
    /// final component, and use the home-relative form when it lies in the
    /// home of its owner or of the invoking user. Returns the root and its
    /// real absolute location. The path must exist.
    pub fn from_live(input: &Path) -> Result<(RootPath, PathBuf)> {
        let abs = if input.is_absolute() {
            input.to_path_buf()
        } else {
            std::env::current_dir()
                .ctx(|| "cannot read the current directory".into())?
                .join(input)
        };
        let lexical = lexical_normalize(&abs);
        let (parent, name) = match (lexical.parent(), lexical.file_name()) {
            (Some(p), Some(n)) => (p, n),
            _ => return Err(Error::usage(format!("{} cannot be a root", abs.display()))),
        };
        let real_parent =
            std::fs::canonicalize(parent).ctx(|| format!("cannot resolve {}", parent.display()))?;
        let real = real_parent.join(name);
        let md =
            std::fs::symlink_metadata(&real).ctx(|| format!("cannot access {}", real.display()))?;
        if real.to_str().is_none() {
            return Err(Error::usage(format!(
                "{} is not valid UTF-8; such roots are not supported",
                real.display()
            )));
        }

        let mut candidates = vec![users::user_name(md.uid())];
        candidates.push(users::invoking_user());
        candidates.push(users::current_user());
        for user in candidates {
            let Some(info) = users::user_by_name(&user) else {
                continue;
            };
            let Ok(home) = std::fs::canonicalize(&info.home) else {
                continue;
            };
            if let Ok(rel) = real.strip_prefix(&home) {
                if rel.as_os_str().is_empty() {
                    return Err(Error::usage(format!(
                        "refusing to store a whole home directory ({})",
                        real.display()
                    )));
                }
                return Ok((
                    RootPath::Home {
                        user: info.name,
                        rel: rel.to_path_buf(),
                    },
                    real,
                ));
            }
        }
        Ok((RootPath::Abs(real.clone()), real))
    }
}

impl fmt::Display for RootPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RootPath::Abs(p) => write!(f, "{}", p.display()),
            RootPath::Home { user, rel } => write!(f, "~{user}/{}", rel.display()),
        }
    }
}

/// Check that `s` is a sequence of normal components separated by single
/// slashes. `allow_empty` permits the empty string.
fn check_components(s: &str, allow_empty: bool) -> std::result::Result<(), &'static str> {
    if s.is_empty() {
        return if allow_empty {
            Ok(())
        } else {
            Err("empty path")
        };
    }
    for c in s.split('/') {
        match c {
            "" => return Err("empty component (repeated or trailing '/')"),
            "." | ".." => return Err("'.' and '..' are not allowed"),
            _ if c.contains('\0') => return Err("NUL byte"),
            _ => {}
        }
    }
    Ok(())
}

/// Remove `.` and resolve `..` lexically.
fn lexical_normalize(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::RootDir => out.push("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(n) => out.push(n),
            Component::Prefix(_) => {}
        }
    }
    out
}

/// Reject roots that must never be stored (FORMAT §5.1). `cellar_dir` must
/// be canonical.
pub fn check_allowed(real: &Path, cellar_dir: &Path) -> Result<()> {
    if real == Path::new("/") {
        return Err(Error::usage("/ cannot be a root"));
    }
    for p in FORBIDDEN_PREFIXES {
        if real.starts_with(p) {
            return Err(Error::usage(format!(
                "{} is under {p}, which cellar never stores",
                real.display()
            )));
        }
    }
    if real.starts_with(cellar_dir) {
        return Err(Error::usage(format!(
            "{} is inside the cellar itself",
            real.display()
        )));
    }
    if cellar_dir.starts_with(real) {
        return Err(Error::usage(format!(
            "{} contains the cellar ({})",
            real.display(),
            cellar_dir.display()
        )));
    }
    if let Ok(md) = std::fs::symlink_metadata(real)
        && md.file_type().is_symlink()
        && let Ok(target) = std::fs::canonicalize(real)
        && target.starts_with("/nix/store")
    {
        return Err(Error::usage(format!(
            "{} is a link into the Nix store, managed by NixOS",
            real.display()
        ))
        .with_hint("declare it in your NixOS configuration instead"));
    }
    Ok(())
}

/// Whether two absolute paths overlap (one contains the other).
pub fn overlaps(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

/// Split an absolute path into parent and final name.
pub fn split(abs: &Path) -> Result<(&Path, &OsStr)> {
    match (abs.parent(), abs.file_name()) {
        (Some(p), Some(n)) => Ok((p, n)),
        _ => Err(Error::msg(format!(
            "{} has no parent directory",
            abs.display()
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_forms() {
        assert_eq!(
            RootPath::parse("/etc/x").ok(),
            Some(RootPath::Abs("/etc/x".into()))
        );
        assert_eq!(
            RootPath::parse("~alice/.config/myapp").ok(),
            Some(RootPath::Home {
                user: "alice".into(),
                rel: ".config/myapp".into()
            })
        );
        for bad in [
            "etc",
            "/",
            "/etc/",
            "/etc//x",
            "/etc/../x",
            "~alice",
            "~alice/",
            "~/x",
            "~-x/y",
            "/a/./b",
        ] {
            assert!(RootPath::parse(bad).is_err(), "{bad} should be rejected");
        }
    }

    #[test]
    fn display_round_trip() {
        for s in ["/etc/x", "~alice/a/b"] {
            assert_eq!(
                RootPath::parse(s).map(|r| r.to_string()).ok().as_deref(),
                Some(s)
            );
        }
        let r = RootPath::parse("~alice/a").ok();
        assert_eq!(r.map(|r| r.display_for("alice")).as_deref(), Some("~/a"));
    }

    #[test]
    fn allowed_roots() {
        let cellar = Path::new("/etc/nixos/cellar");
        assert!(check_allowed(Path::new("/"), cellar).is_err());
        assert!(check_allowed(Path::new("/nix/store/x"), cellar).is_err());
        assert!(check_allowed(Path::new("/etc/nixos"), cellar).is_err());
        assert!(check_allowed(Path::new("/etc/nixos/cellar/objects"), cellar).is_err());
        assert!(check_allowed(Path::new("/etc/nixos-other"), cellar).is_ok());
        assert!(overlaps(Path::new("/a/b"), Path::new("/a")));
        assert!(!overlaps(Path::new("/a/bc"), Path::new("/a/b")));
    }
}
