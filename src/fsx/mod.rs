//! Filesystem primitives. Everything that touches the disk goes through here.

pub mod atomic;
pub mod creds;
pub mod space;
pub mod tree;

/// Owner applied to files cellar creates inside the cellar when running as
/// root (FORMAT §2), so the user's git keeps working.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Owner {
    pub uid: u32,
    pub gid: u32,
}

/// 16 random hex characters, for unique temporary names.
pub fn random_suffix() -> String {
    let mut b = [0u8; 8];
    // getrandom only fails if the OS has no entropy source at all; fall back
    // to the clock and pid, which is still unique enough for a temp name
    // (O_EXCL catches the rest).
    if getrandom::fill(&mut b).is_err() {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let mix = t ^ (u128::from(std::process::id()) << 64);
        b = (mix as u64).to_le_bytes();
    }
    crate::hash::hex(&b)
}
