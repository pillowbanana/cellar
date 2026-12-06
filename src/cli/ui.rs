//! Terminal output and prompts.

use std::io::{BufRead, IsTerminal, Write};

use age::secrecy::SecretString;

use crate::error::{Error, Result};
use crate::ops::diff::{Change, ChangeKind};

fn color() -> bool {
    std::io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none()
}

fn paint(code: &str, s: &str) -> String {
    if color() {
        format!("\x1b[{code}m{s}\x1b[0m")
    } else {
        s.to_owned()
    }
}

pub fn error(msg: &str) {
    eprintln!("{} {msg}", paint("1;31", "error:"));
}

pub fn warn(msg: &str) {
    eprintln!("{} {msg}", paint("1;33", "warning:"));
}

pub fn hint(msg: &str) {
    eprintln!("{} {msg}", paint("2", "hint:"));
}

pub fn note(msg: &str) {
    eprintln!("{} {msg}", paint("1;36", "note:"));
}

pub fn ok(msg: &str) {
    println!("{} {msg}", paint("1;32", "✓"));
}

pub fn bold(s: &str) -> String {
    if std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none() {
        format!("\x1b[1m{s}\x1b[0m")
    } else {
        s.to_owned()
    }
}

pub fn dim(s: &str) -> String {
    if std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none() {
        format!("\x1b[2m{s}\x1b[0m")
    } else {
        s.to_owned()
    }
}

pub fn interactive() -> bool {
    std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
}

/// Ask a yes/no question; default no. Without a terminal, fails with a hint
/// to pass --yes.
pub fn confirm(question: &str) -> Result<bool> {
    if !interactive() {
        return Err(
            Error::usage("this needs confirmation and there is no terminal to ask on")
                .with_hint("pass --yes to proceed without asking"),
        );
    }
    eprint!("{question} [y/N] ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| Error::msg("cannot read the answer").with_source(e))?;
    Ok(matches!(line.trim(), "y" | "Y" | "yes" | "YES" | "Yes"))
}

/// Read a passphrase from the terminal, or one line from stdin.
pub fn passphrase(prompt: &str, from_stdin: bool) -> Result<SecretString> {
    let s =
        if from_stdin {
            let mut line = String::new();
            std::io::stdin()
                .lock()
                .read_line(&mut line)
                .map_err(|e| Error::msg("cannot read the passphrase").with_source(e))?;
            line.trim_end_matches(['\n', '\r']).to_owned()
        } else {
            if !std::io::stdin().is_terminal() {
                return Err(Error::locked(
                    "a passphrase is needed and there is no terminal to ask on",
                )
                .with_hint("run `cellar unlock` first, or pass --key-file or --passphrase-stdin"));
            }
            rpassword::prompt_password(prompt)
                .map_err(|e| Error::msg("cannot read the passphrase").with_source(e))?
        };
    Ok(SecretString::from(s))
}

/// Ask for a new passphrase twice.
pub fn new_passphrase(from_stdin: bool) -> Result<SecretString> {
    use age::secrecy::ExposeSecret;
    let a = passphrase("New passphrase: ", from_stdin)?;
    crate::crypto::check_passphrase(&a)?;
    if from_stdin {
        return Ok(a);
    }
    let b = passphrase("Repeat it: ", false)?;
    if a.expose_secret() != b.expose_secret() {
        return Err(Error::usage("the passphrases do not match"));
    }
    Ok(a)
}

fn change_line(c: &Change, verbs: (&str, &str, &str)) -> String {
    let (add, rem, modi) = verbs;
    let (sym, code, verb) = match c.kind {
        ChangeKind::Added => ("+", "32", add),
        ChangeKind::Removed => ("-", "31", rem),
        ChangeKind::Modified => ("~", "33", modi),
    };
    let what = c
        .aspects
        .map(|a| format!(" ({})", a.describe()))
        .unwrap_or_default();
    let slash = if c.node == "dir" && c.path != "." {
        "/"
    } else {
        ""
    };
    let sym = if std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none() {
        format!("\x1b[{code}m{sym}\x1b[0m")
    } else {
        sym.to_owned()
    };
    format!("      {sym} {}{slash}  {}{what}", c.path, dim(verb))
}

/// Print changes, at most `limit` lines (0 = all).
pub fn changes(list: &[Change], verbs: (&str, &str, &str), limit: usize) {
    let n = if limit == 0 {
        list.len()
    } else {
        list.len().min(limit)
    };
    for c in &list[..n] {
        println!("{}", change_line(c, verbs));
    }
    if n < list.len() {
        println!(
            "      {}",
            dim(&format!("… and {} more (use --verbose)", list.len() - n))
        );
    }
}
