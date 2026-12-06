//! Error type shared by the whole crate.
//!
//! Every error carries a [`Kind`], which decides the process exit code, a
//! human message that says what cellar was doing, an optional hint that says
//! what the user can do about it, and the underlying cause.

use std::fmt;

/// Broad classes of failure, each with its own exit code (see `cli::exit`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Anything without a more specific class.
    Error,
    /// The request itself is invalid (bad name, unknown entry, bad flag mix).
    Usage,
    /// Damaged data was found in the cellar.
    Corrupt,
    /// Another cellar process holds the lock.
    Busy,
    /// The operation needs the master key and the cellar is locked.
    Locked,
    /// The user declined a confirmation.
    Cancelled,
}

#[derive(Debug)]
pub struct Error {
    kind: Kind,
    msg: String,
    hint: Option<String>,
    source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

impl Error {
    pub fn new(kind: Kind, msg: impl Into<String>) -> Self {
        Error {
            kind,
            msg: msg.into(),
            hint: None,
            source: None,
        }
    }

    pub fn msg(msg: impl Into<String>) -> Self {
        Self::new(Kind::Error, msg)
    }

    pub fn usage(msg: impl Into<String>) -> Self {
        Self::new(Kind::Usage, msg)
    }

    pub fn corrupt(msg: impl Into<String>) -> Self {
        Self::new(Kind::Corrupt, msg)
    }

    pub fn locked(msg: impl Into<String>) -> Self {
        Self::new(Kind::Locked, msg).with_hint("run `cellar unlock` first, or pass --key-file")
    }

    pub fn cancelled() -> Self {
        Self::new(Kind::Cancelled, "cancelled")
    }

    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    pub fn with_source(mut self, source: impl std::error::Error + Send + Sync + 'static) -> Self {
        self.source = Some(Box::new(source));
        self
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }

    pub fn hint(&self) -> Option<&str> {
        self.hint.as_deref()
    }

    /// Prefix the message with what the caller was doing, keeping kind and hint.
    pub fn context(mut self, what: impl fmt::Display) -> Self {
        self.msg = format!("{what}: {}", self.msg);
        self
    }

    /// True for "no such file or directory" coming from the OS.
    pub fn is_not_found(&self) -> bool {
        self.io_kind() == Some(std::io::ErrorKind::NotFound)
    }

    fn io_kind(&self) -> Option<std::io::ErrorKind> {
        let src = self.source.as_deref()?;
        if let Some(e) = src.downcast_ref::<std::io::Error>() {
            return Some(e.kind());
        }
        if let Some(e) = src.downcast_ref::<rustix::io::Errno>() {
            return Some(std::io::Error::from(*e).kind());
        }
        None
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.msg)?;
        let mut cur: Option<&(dyn std::error::Error + 'static)> =
            self.source.as_deref().map(|e| e as _);
        while let Some(e) = cur {
            write!(f, ": {e}")?;
            cur = e.source();
        }
        Ok(())
    }
}

impl std::error::Error for Error {}

/// Attach a description of what was being done to a foreign error.
pub trait Context<T> {
    fn ctx(self, what: impl FnOnce() -> String) -> Result<T>;
}

impl<T, E> Context<T> for std::result::Result<T, E>
where
    E: std::error::Error + Send + Sync + 'static,
{
    fn ctx(self, what: impl FnOnce() -> String) -> Result<T> {
        self.map_err(|e| Error::msg(what()).with_source(e))
    }
}

/// Shorthand for building an error and returning it.
#[macro_export]
macro_rules! bail {
    ($($arg:tt)*) => {
        return Err($crate::error::Error::msg(format!($($arg)*)))
    };
}
