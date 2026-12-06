//! Encryption of entries (FORMAT §7.2, §8).
//!
//! * A random 32-byte master key per cellar.
//! * Wrapped by age, once per unlock method (`keys/*.age`).
//! * Subkeys derived with BLAKE3: `data_key` (XChaCha20-Poly1305) and `id_key`
//!   (keyed object ids).
//! * Cached in the kernel user keyring by `cellar unlock`, never on disk.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use age::secrecy::{ExposeSecret, SecretString};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::error::{Context, Error, Result};
use crate::fsx::atomic::{TmpDir, write_atomic};
use crate::hash::Hash;

pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

/// The master key and its derived subkeys. Zeroed on drop.
pub struct Keys {
    master: Zeroizing<[u8; 32]>,
    data: Zeroizing<[u8; 32]>,
    id: Zeroizing<[u8; 32]>,
    key_id: Hash,
}

impl Clone for Keys {
    fn clone(&self) -> Self {
        Keys::from_master(*self.master)
    }
}

impl std::fmt::Debug for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Keys({})", self.key_id.short(12))
    }
}

pub fn key_id_of(master: &[u8; 32]) -> Hash {
    Hash(blake3::derive_key("cellar v1 key id", master))
}

impl Keys {
    pub fn from_master(master: [u8; 32]) -> Self {
        let master = Zeroizing::new(master);
        Keys {
            data: Zeroizing::new(blake3::derive_key("cellar v1 data key", &*master)),
            id: Zeroizing::new(blake3::derive_key("cellar v1 object id key", &*master)),
            key_id: key_id_of(&master),
            master,
        }
    }

    pub fn generate() -> Result<Self> {
        let mut m = [0u8; 32];
        getrandom::fill(&mut m).map_err(|e| Error::msg(format!("no randomness available: {e}")))?;
        Ok(Self::from_master(m))
    }

    pub fn id_key(&self) -> &[u8; 32] {
        &self.id
    }

    pub fn key_id(&self) -> Hash {
        self.key_id
    }

    fn master(&self) -> &[u8; 32] {
        &self.master
    }

    /// Encrypt: returns `nonce ‖ ciphertext ‖ tag`.
    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce)
            .map_err(|e| Error::msg(format!("no randomness available: {e}")))?;
        let cipher = XChaCha20Poly1305::new_from_slice(&*self.data)
            .map_err(|_| Error::msg("invalid data key length"))?;
        let ct = cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| Error::msg("encryption failed"))?;
        let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Decrypt `nonce ‖ ciphertext ‖ tag`; `None` if it does not authenticate.
    pub fn open(&self, aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
        if sealed.len() < NONCE_LEN + TAG_LEN {
            return None;
        }
        let (nonce, ct) = sealed.split_at(NONCE_LEN);
        let nonce: [u8; NONCE_LEN] = nonce.try_into().ok()?;
        let cipher = XChaCha20Poly1305::new_from_slice(&*self.data).ok()?;
        cipher
            .decrypt(&XNonce::from(nonce), Payload { msg: ct, aad })
            .ok()
    }
}

/// The `keys/` directory of a cellar.
#[derive(Debug, Clone)]
pub struct KeyStore {
    dir: PathBuf,
}

const PASSPHRASE_FILE: &str = "passphrase.age";
const KEY_ID_FILE: &str = "key-id";
pub const MIN_PASSPHRASE: usize = 8;

impl KeyStore {
    pub fn new(dir: PathBuf) -> Self {
        KeyStore { dir }
    }

    pub fn exists(&self) -> bool {
        self.dir.join(KEY_ID_FILE).is_file()
    }

    pub fn key_id(&self) -> Result<Hash> {
        let p = self.dir.join(KEY_ID_FILE);
        let s = std::fs::read_to_string(&p).ctx(|| format!("cannot read {}", p.display()))?;
        Hash::from_hex(s.trim())
            .ok_or_else(|| Error::corrupt(format!("{} is damaged", p.display())))
    }

    /// Generate the master key and protect it with a passphrase.
    pub fn create(
        &self,
        tmp: &TmpDir,
        passphrase: &SecretString,
        owner: Option<crate::fsx::Owner>,
    ) -> Result<Keys> {
        if self.exists() {
            return Err(Error::usage("this cellar already has an encryption key"));
        }
        check_passphrase(passphrase)?;
        crate::fsx::atomic::mkdirs(&self.dir, 0o755, owner)?;
        let keys = Keys::generate()?;
        self.write_passphrase(tmp, &keys, passphrase)?;
        write_atomic(
            tmp,
            &self.dir.join(KEY_ID_FILE),
            0o644,
            format!("{}\n", keys.key_id()).as_bytes(),
        )?;
        Ok(keys)
    }

    fn write_passphrase(&self, tmp: &TmpDir, keys: &Keys, passphrase: &SecretString) -> Result<()> {
        let enc = age::Encryptor::with_user_passphrase(passphrase.clone());
        let wrapped = wrap(enc, keys.master())?;
        write_atomic(tmp, &self.dir.join(PASSPHRASE_FILE), 0o644, &wrapped)
    }

    pub fn change_passphrase(&self, tmp: &TmpDir, keys: &Keys, new: &SecretString) -> Result<()> {
        check_passphrase(new)?;
        self.write_passphrase(tmp, keys, new)
    }

    pub fn unlock_with_passphrase(&self, passphrase: &SecretString) -> Result<Keys> {
        let p = self.dir.join(PASSPHRASE_FILE);
        let bytes = std::fs::read(&p).ctx(|| format!("cannot read {}", p.display()))?;
        let id = age::scrypt::Identity::new(passphrase.clone());
        let master = unwrap(&bytes, &id)
            .map_err(|_| Error::new(crate::error::Kind::Locked, "wrong passphrase"))?;
        self.checked(master)
    }

    /// Try every key-file wrapping with the identity in `identity_file`.
    pub fn unlock_with_key_file(&self, identity_file: &Path) -> Result<Keys> {
        let text = std::fs::read_to_string(identity_file)
            .ctx(|| format!("cannot read key file {}", identity_file.display()))?;
        let identity = parse_identity(&text).ok_or_else(|| {
            Error::usage(format!(
                "{} is not an age identity file",
                identity_file.display()
            ))
        })?;
        for (_, path) in self.key_files()? {
            let bytes = std::fs::read(&path).ctx(|| format!("cannot read {}", path.display()))?;
            if let Ok(master) = unwrap(&bytes, &identity) {
                return self.checked(master);
            }
        }
        Err(Error::new(
            crate::error::Kind::Locked,
            format!("{} does not unlock this cellar", identity_file.display()),
        ))
    }

    fn checked(&self, master: [u8; 32]) -> Result<Keys> {
        let keys = Keys::from_master(master);
        if keys.key_id() != self.key_id()? {
            return Err(Error::corrupt(
                "the unwrapped key does not match keys/key-id (stale or foreign key file)",
            ));
        }
        Ok(keys)
    }

    /// `(label, path)` of every key-file wrapping.
    pub fn key_files(&self) -> Result<Vec<(String, PathBuf)>> {
        let mut out = Vec::new();
        let rd = match std::fs::read_dir(&self.dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
            Err(e) => {
                return Err(
                    Error::msg(format!("cannot read {}", self.dir.display())).with_source(e)
                );
            }
        };
        for ent in rd {
            let ent = ent.ctx(|| format!("cannot read {}", self.dir.display()))?;
            let name = ent.file_name().to_string_lossy().into_owned();
            if let Some(label) = name
                .strip_prefix("file-")
                .and_then(|n| n.strip_suffix(".age"))
            {
                out.push((label.to_owned(), ent.path()));
            }
        }
        out.sort();
        Ok(out)
    }

    /// Wrap the master key for the identity in `identity_file`, generating
    /// that identity (mode 0600) if the file does not exist yet.
    pub fn add_key_file(
        &self,
        tmp: &TmpDir,
        keys: &Keys,
        label: &str,
        identity_file: &Path,
    ) -> Result<bool> {
        if !valid_label(label) {
            return Err(Error::usage(format!(
                "invalid key label {label:?} (use lowercase letters, digits, '-' and '_')"
            )));
        }
        let dest = self.dir.join(format!("file-{label}.age"));
        if dest.exists() {
            return Err(Error::usage(format!(
                "a key file labelled {label:?} already exists"
            )));
        }
        let (identity, created) = if identity_file.exists() {
            let text = std::fs::read_to_string(identity_file)
                .ctx(|| format!("cannot read {}", identity_file.display()))?;
            let id = parse_identity(&text).ok_or_else(|| {
                Error::usage(format!(
                    "{} is not an age identity file",
                    identity_file.display()
                ))
            })?;
            (id, false)
        } else {
            let id = age::pq::Identity::generate();
            let text = format!(
                "# cellar key file: unlocks the cellar's encryption key. Keep it secret.\n# public key: {}\n{}\n",
                id.to_public(),
                id.to_string().expose_secret()
            );
            write_secret_file(identity_file, text.as_bytes())?;
            (id, true)
        };
        let recipient = identity.to_public();
        let enc =
            age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
                .map_err(|e| Error::msg(format!("cannot prepare encryption: {e}")))?;
        let wrapped = wrap(enc, keys.master())?;
        write_atomic(tmp, &dest, 0o644, &wrapped)?;
        Ok(created)
    }

    pub fn remove_key_file(&self, label: &str) -> Result<()> {
        let p = self.dir.join(format!("file-{label}.age"));
        std::fs::remove_file(&p).ctx(|| format!("cannot remove key file {label:?}"))?;
        crate::fsx::atomic::fsync_dir(&self.dir)
    }
}

fn valid_label(l: &str) -> bool {
    !l.is_empty()
        && l.len() <= 32
        && l.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

pub fn check_passphrase(p: &SecretString) -> Result<()> {
    if p.expose_secret().chars().count() < MIN_PASSPHRASE {
        return Err(Error::usage(format!(
            "the passphrase must have at least {MIN_PASSPHRASE} characters"
        )));
    }
    Ok(())
}

fn wrap(enc: age::Encryptor, master: &[u8; 32]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut w = enc
        .wrap_output(&mut out)
        .map_err(|e| Error::msg("cannot wrap the key").with_source(e))?;
    w.write_all(master).ctx(|| "cannot wrap the key".into())?;
    w.finish().ctx(|| "cannot wrap the key".into())?;
    Ok(out)
}

fn unwrap(bytes: &[u8], identity: &dyn age::Identity) -> std::result::Result<[u8; 32], ()> {
    let dec = age::Decryptor::new_buffered(bytes).map_err(|_| ())?;
    let mut r = dec.decrypt(std::iter::once(identity)).map_err(|_| ())?;
    let mut buf = Zeroizing::new(Vec::new());
    r.read_to_end(&mut buf).map_err(|_| ())?;
    buf.as_slice().try_into().map_err(|_| ())
}

fn parse_identity(text: &str) -> Option<age::pq::Identity> {
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))?
        .parse()
        .ok()
}

fn write_secret_file(path: &Path, data: &[u8]) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .ctx(|| format!("cannot create {}", path.display()))?;
    f.write_all(data)
        .ctx(|| format!("cannot write {}", path.display()))?;
    f.sync_all()
        .ctx(|| format!("cannot write {}", path.display()))
}

/// Kernel keyring cache (FORMAT §8).
pub mod keyring {
    use linux_keyutils::{KeyPermissionsBuilder, KeyRing, KeyRingIdentifier, Permission};

    use super::{Hash, Keys};
    use crate::error::{Error, Result};

    fn description(key_id: &Hash) -> String {
        format!("cellar:{}", key_id.short(16))
    }

    fn ring() -> Result<KeyRing> {
        if std::env::var_os("CELLAR_NO_KEYRING").is_some() {
            return Err(Error::msg(
                "the kernel keyring is disabled (CELLAR_NO_KEYRING)",
            ));
        }
        KeyRing::from_special_id(KeyRingIdentifier::User, true)
            .map_err(|e| Error::msg(format!("kernel keyring unavailable: {e}")))
    }

    pub fn store(keys: &Keys, timeout_secs: usize) -> Result<()> {
        let ring = ring()?;
        let key = ring
            .add_key(&description(&keys.key_id()), keys.master())
            .map_err(|e| Error::msg(format!("cannot store the key in the keyring: {e}")))?;
        // Readable by the same user's other processes (other terminals, the
        // TUI, the watcher), never by other users. Root can read it anyway.
        let perms = KeyPermissionsBuilder::builder()
            .posessor(Permission::ALL)
            .user(Permission::VIEW | Permission::READ | Permission::SEARCH)
            .build();
        let _ = key.set_perms(perms);
        key.set_timeout(timeout_secs)
            .map_err(|e| Error::msg(format!("cannot set the keyring timeout: {e}")))
    }

    pub fn load(key_id: &Hash) -> Option<Keys> {
        let key = ring().ok()?.search(&description(key_id)).ok()?;
        let mut buf = zeroize::Zeroizing::new([0u8; 32]);
        let n = key.read(&mut *buf).ok()?;
        if n != 32 {
            return None;
        }
        let keys = Keys::from_master(*buf);
        (keys.key_id() == *key_id).then_some(keys)
    }

    pub fn forget(key_id: &Hash) -> bool {
        match ring()
            .ok()
            .and_then(|r| r.search(&description(key_id)).ok())
        {
            Some(k) => k.invalidate().is_ok(),
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open() {
        let k = Keys::generate().expect("rng");
        let s = k.seal(b"aad", b"secret").expect("seal");
        assert_eq!(k.open(b"aad", &s).as_deref(), Some(&b"secret"[..]));
        assert_eq!(k.open(b"other", &s), None);
        let mut t = s.clone();
        t[30] ^= 1;
        assert_eq!(k.open(b"aad", &t), None);
    }

    #[test]
    fn subkeys_differ() {
        let k = Keys::from_master([1; 32]);
        assert_ne!(*k.data, *k.id);
        assert_eq!(k.key_id(), Keys::from_master([1; 32]).key_id());
    }
}
