//! Spotting likely secrets in plain (unencrypted) entries.
//!
//! Heuristics only: their job is to stop the obvious mistakes (an SSH key, a
//! `.env` file, a token in a config) before they land in a git repository in
//! clear. A miss is possible; a false alarm costs one `--force`.

/// File names that are secrets by convention.
fn name_hit(name: &[u8]) -> Option<&'static str> {
    let n = std::str::from_utf8(name).ok()?;
    let lower = n.to_ascii_lowercase();
    if lower == ".env" || lower.starts_with(".env.") {
        if lower.ends_with(".example") || lower.ends_with(".sample") || lower.ends_with(".template")
        {
            return None;
        }
        return Some("environment file (.env)");
    }
    match lower.as_str() {
        "id_rsa" | "id_dsa" | "id_ecdsa" | "id_ecdsa_sk" | "id_ed25519" | "id_ed25519_sk" => {
            return Some("SSH private key");
        }
        ".netrc" | "_netrc" => return Some("netrc credentials"),
        ".pgpass" => return Some("PostgreSQL password file"),
        ".git-credentials" => return Some("git credentials"),
        "credentials" | "credentials.json" => return Some("credentials file"),
        ".npmrc" | ".pypirc" => return Some("package registry credentials"),
        _ => {}
    }
    for (ext, what) in [
        (".pem", "PEM key or certificate"),
        (".key", "private key"),
        (".p12", "PKCS#12 key store"),
        (".pfx", "PKCS#12 key store"),
        (".jks", "Java key store"),
        (".keystore", "key store"),
        (".kdbx", "KeePass database"),
    ] {
        if lower.ends_with(ext) {
            return Some(what);
        }
    }
    None
}

/// Directory names whose contents are secrets by convention.
fn dir_hit(component: &[u8]) -> Option<&'static str> {
    match component {
        b".ssh" => Some("SSH directory"),
        b".gnupg" => Some("GnuPG directory"),
        b".aws" => Some("AWS credentials directory"),
        _ => None,
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Token prefixes followed by at least `min` token characters.
fn token_hit(head: &[u8], prefix: &[u8], min: usize) -> bool {
    let tokch = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-';
    let mut i = 0;
    while let Some(pos) = head[i..].windows(prefix.len()).position(|w| w == prefix) {
        let start = i + pos + prefix.len();
        if head[start..].iter().take_while(|b| tokch(b)).count() >= min {
            return true;
        }
        i = start;
        if i >= head.len() {
            break;
        }
    }
    false
}

fn aws_key_hit(head: &[u8]) -> bool {
    head.windows(20).any(|w| {
        w.starts_with(b"AKIA")
            && w[4..]
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    })
}

/// Content signatures of private keys and well-known tokens.
fn content_hit(head: &[u8]) -> Option<&'static str> {
    if contains(head, b"-----BEGIN") && contains(head, b"PRIVATE KEY") {
        return Some("private key");
    }
    if contains(head, b"-----BEGIN PGP PRIVATE KEY BLOCK-----") {
        return Some("PGP private key");
    }
    if aws_key_hit(head) {
        return Some("AWS access key");
    }
    for (prefix, min, what) in [
        (&b"ghp_"[..], 30, "GitHub token"),
        (b"github_pat_", 30, "GitHub token"),
        (b"gho_", 30, "GitHub token"),
        (b"glpat-", 20, "GitLab token"),
        (b"xoxb-", 20, "Slack token"),
        (b"xoxp-", 20, "Slack token"),
        (b"sk-ant-", 30, "Anthropic API key"),
        (b"sk-proj-", 30, "OpenAI API key"),
        (b"AGE-SECRET-KEY-", 40, "age secret key"),
    ] {
        if token_hit(head, prefix, min) {
            return Some(what);
        }
    }
    None
}

/// Why `rel` (a path relative to a root, plus the root's own name) with the
/// given first bytes looks like a secret, if it does.
pub fn check(root_name: &[u8], rel: &[u8], head: &[u8]) -> Option<&'static str> {
    let full: Vec<&[u8]> = std::iter::once(root_name)
        .chain(rel.split(|&b| b == b'/').filter(|c| !c.is_empty()))
        .collect();
    if let Some(last) = full.last()
        && let Some(why) = name_hit(last)
    {
        return Some(why);
    }
    for c in &full[..full.len().saturating_sub(1)] {
        if let Some(why) = dir_hit(c) {
            return Some(why);
        }
    }
    content_hit(head)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert!(check(b"proj", b".env", b"").is_some());
        assert!(check(b"proj", b".env.local", b"").is_some());
        assert!(check(b"proj", b".env.example", b"").is_none());
        assert!(check(b".env", b"", b"").is_some());
        assert!(check(b"ssh", b"id_ed25519", b"").is_some());
        assert!(check(b"ssh", b"id_ed25519.pub", b"").is_none());
        assert!(check(b"home", b".ssh/config", b"").is_some());
        assert!(check(b"x", b"server.key", b"").is_some());
        assert!(check(b"myapp", b"settings.toml", b"[ui]\ntheme = \"dark\"\n").is_none());
    }

    #[test]
    fn contents() {
        assert!(check(b"x", b"a", b"-----BEGIN OPENSSH PRIVATE KEY-----\nabc").is_some());
        assert!(
            check(
                b"x",
                b"a",
                b"token = \"ghp_abcdefghijklmnopqrstuvwxyz0123456789\""
            )
            .is_some()
        );
        assert!(check(b"x", b"a", b"key=AKIAABCDEFGHIJKLMNOP").is_some());
        assert!(check(b"x", b"a", b"ghp_short").is_none());
        assert!(check(b"x", b"a", b"just text about -----BEGIN things").is_none());
    }
}
