//! Content-addressed objects (FORMAT §7).

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::crypto::{Keys, NONCE_LEN, TAG_LEN};
use crate::error::{Context, Error, Result};
use crate::fsx::atomic::{TmpDir, mkdirs};
use crate::hash::Hash;

pub const MAGIC: [u8; 8] = *b"CELLAR\0O";
pub const VERSION: u8 = 1;
pub const HEADER_LEN: usize = 24;
pub const FLAG_ZSTD: u8 = 1;
pub const FLAG_ENCRYPTED: u8 = 2;
/// Largest chunk plaintext (FORMAT §7.1, §7.2).
pub const MAX_PLAIN: usize = 8 << 20;
/// Largest possible object file; anything bigger is rejected unread.
pub const MAX_OBJECT_FILE: u64 = (HEADER_LEN + NONCE_LEN + MAX_PLAIN + TAG_LEN) as u64;
/// zstd window limit (FORMAT §7.3).
pub const WINDOW_LOG_MAX: u32 = 23;

/// Chunking parameters (FORMAT §7.1).
pub const CHUNK_MIN: usize = 512 << 10;
pub const CHUNK_AVG: usize = 2 << 20;
pub const CHUNK_MAX: usize = 8 << 20;

/// Why an object could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObjectError {
    Missing,
    Damaged(String),
    /// Encrypted and no key was given (the header itself is fine).
    NeedsKey,
}

impl std::fmt::Display for ObjectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ObjectError::Missing => f.write_str("missing"),
            ObjectError::Damaged(why) => write!(f, "damaged ({why})"),
            ObjectError::NeedsKey => f.write_str("encrypted (locked)"),
        }
    }
}

/// Counters reported by saves.
#[derive(Debug, Default, Clone, Copy)]
pub struct PutStats {
    pub new_objects: u64,
    pub reused_objects: u64,
    pub repaired_objects: u64,
    pub bytes_written: u64,
}

/// A directory of objects: the cellar's `objects/`, or an undo record's.
#[derive(Debug, Clone)]
pub struct ObjectStore {
    dir: PathBuf,
    tmp: TmpDir,
    level: i32,
}

impl ObjectStore {
    pub fn new(dir: PathBuf, tmp: TmpDir, level: i32) -> Self {
        ObjectStore { dir, tmp, level }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn path_of(&self, id: &Hash) -> PathBuf {
        let h = id.to_hex();
        self.dir.join(&h[..2]).join(&h[2..])
    }

    /// The id a chunk gets in this store with these keys.
    pub fn id_of(chunk: &[u8], keys: Option<&Keys>) -> Hash {
        match keys {
            Some(k) => Hash::keyed(k.id_key(), chunk),
            None => Hash::of(chunk),
        }
    }

    /// Store a chunk; returns its id. An existing object with that id is
    /// validated and reused, or replaced if damaged (G2).
    pub fn put(&self, chunk: &[u8], keys: Option<&Keys>, stats: &mut PutStats) -> Result<Hash> {
        if chunk.len() > MAX_PLAIN {
            return Err(Error::msg(
                "internal error: chunk larger than the format allows",
            ));
        }
        let id = Self::id_of(chunk, keys);
        let dest = self.path_of(&id);
        let mut repairing = false;
        match self.read(&id, keys) {
            Ok(_) => {
                stats.reused_objects += 1;
                return Ok(id);
            }
            Err(ObjectError::Missing) => {}
            Err(ObjectError::Damaged(_)) => repairing = true,
            Err(ObjectError::NeedsKey) => {
                return Err(Error::msg(
                    "internal error: object store used without its key",
                ));
            }
        }

        let bytes = encode(chunk, &id, keys, self.level)?;
        let mut tmp = self.tmp.create()?;
        let tpath = tmp.path().to_path_buf();
        tmp.file()
            .write_all(&bytes)
            .ctx(|| format!("cannot write {}", tpath.display()))?;
        tmp.sync()?;
        drop(bytes);
        // Read back what reached the disk and check it decodes to the chunk.
        read_file(&tpath, &id, keys).map_err(|e| {
            Error::corrupt(format!(
                "an object failed verification right after being written ({e}); the disk may be failing"
            ))
        })?;
        if let Some(parent) = dest.parent() {
            mkdirs(parent, 0o755, self.tmp.owner())?;
        }
        crate::fault::point("object-before-rename");
        tmp.commit(&dest, 0o444)?;
        stats.bytes_written += std::fs::metadata(&dest).map(|m| m.len()).unwrap_or(0);
        if repairing {
            stats.repaired_objects += 1;
        } else {
            stats.new_objects += 1;
        }
        Ok(id)
    }

    /// Read and validate an object (FORMAT §7.4), returning its plaintext.
    pub fn read(&self, id: &Hash, keys: Option<&Keys>) -> Result<Vec<u8>, ObjectError> {
        read_file(&self.path_of(id), id, keys)
    }

    /// Like [`read`](Self::read) but as a crate error.
    pub fn get(&self, id: &Hash, keys: Option<&Keys>) -> Result<Vec<u8>> {
        self.read(id, keys).map_err(|e| match e {
            ObjectError::NeedsKey => Error::locked("an encrypted object needs the key"),
            other => Error::corrupt(format!("object {} is {other}", id.short(16)))
                .with_hint("run `cellar verify` to see what is affected"),
        })
    }

    pub fn exists(&self, id: &Hash) -> bool {
        self.path_of(id).is_file()
    }

    /// Every object id present in this store, plus files that are not
    /// objects (by path).
    pub fn scan(&self) -> Result<(Vec<Hash>, Vec<PathBuf>)> {
        let mut ids = Vec::new();
        let mut strays = Vec::new();
        let rd = match std::fs::read_dir(&self.dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((ids, strays)),
            Err(e) => {
                return Err(
                    Error::msg(format!("cannot read {}", self.dir.display())).with_source(e)
                );
            }
        };
        for ent in rd {
            let ent = ent.ctx(|| format!("cannot read {}", self.dir.display()))?;
            let prefix = ent.file_name().to_string_lossy().into_owned();
            let p = ent.path();
            if prefix.len() != 2 || !p.is_dir() {
                strays.push(p);
                continue;
            }
            for sub in std::fs::read_dir(&p).ctx(|| format!("cannot read {}", p.display()))? {
                let sub = sub.ctx(|| format!("cannot read {}", p.display()))?;
                let rest = sub.file_name().to_string_lossy().into_owned();
                match Hash::from_hex(&format!("{prefix}{rest}")) {
                    Some(h) if h.to_hex() == format!("{prefix}{rest}") => ids.push(h),
                    _ => strays.push(sub.path()),
                }
            }
        }
        ids.sort();
        Ok((ids, strays))
    }

    /// Delete an object (garbage collection). Missing is fine.
    pub fn remove(&self, id: &Hash) -> Result<()> {
        let p = self.path_of(id);
        match std::fs::remove_file(&p) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(Error::msg(format!("cannot remove {}", p.display())).with_source(e));
            }
        }
        if let Some(parent) = p.parent() {
            // Drop the fan-out directory once empty; ignore "not empty".
            let _ = std::fs::remove_dir(parent);
        }
        Ok(())
    }
}

fn header(flags: u8, plain_len: usize) -> [u8; HEADER_LEN] {
    let mut h = [0u8; HEADER_LEN];
    h[..8].copy_from_slice(&MAGIC);
    h[8] = VERSION;
    h[9] = flags;
    h[16..24].copy_from_slice(&(plain_len as u64).to_le_bytes());
    h
}

fn aad(h: &[u8; HEADER_LEN], id: &Hash) -> [u8; HEADER_LEN + 32] {
    let mut a = [0u8; HEADER_LEN + 32];
    a[..HEADER_LEN].copy_from_slice(h);
    a[HEADER_LEN..].copy_from_slice(id.as_bytes());
    a
}

fn encode(chunk: &[u8], id: &Hash, keys: Option<&Keys>, level: i32) -> Result<Vec<u8>> {
    let compressed = compress(chunk, level);
    let (mut flags, payload): (u8, &[u8]) = match &compressed {
        Some(c) => (FLAG_ZSTD, c),
        None => (0, chunk),
    };
    if keys.is_some() {
        flags |= FLAG_ENCRYPTED;
    }
    let h = header(flags, chunk.len());
    let mut out = Vec::with_capacity(HEADER_LEN + NONCE_LEN + payload.len() + TAG_LEN);
    out.extend_from_slice(&h);
    match keys {
        Some(k) => out.extend_from_slice(&k.seal(&aad(&h, id), payload)?),
        None => out.extend_from_slice(payload),
    }
    Ok(out)
}

/// zstd-compress if that makes the chunk smaller; `None` otherwise.
fn compress(chunk: &[u8], level: i32) -> Option<Vec<u8>> {
    use zstd::stream::raw::CParameter;
    if chunk.len() < 64 {
        return None;
    }
    let mut c = zstd::bulk::Compressor::new(level).ok()?;
    c.set_parameter(CParameter::WindowLog(WINDOW_LOG_MAX))
        .ok()?;
    c.set_parameter(CParameter::ContentSizeFlag(true)).ok()?;
    let mut out = Vec::with_capacity(chunk.len() - 1);
    // A destination one byte smaller than the input: if the frame does not
    // fit, compression does not pay and the chunk is stored raw.
    match c.compress_to_buffer(chunk, &mut out) {
        Ok(_) if out.len() < chunk.len() => Some(out),
        _ => None,
    }
}

fn decompress(data: &[u8], plain_len: usize) -> Result<Vec<u8>, String> {
    use zstd::stream::raw::DParameter;
    let mut d = zstd::bulk::Decompressor::new().map_err(|e| e.to_string())?;
    d.set_parameter(DParameter::WindowLogMax(WINDOW_LOG_MAX))
        .map_err(|e| e.to_string())?;
    let mut out = Vec::with_capacity(plain_len);
    d.decompress_to_buffer(data, &mut out)
        .map_err(|e| format!("zstd: {e}"))?;
    Ok(out)
}

fn read_file(path: &Path, id: &Hash, keys: Option<&Keys>) -> Result<Vec<u8>, ObjectError> {
    let f = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(ObjectError::Missing),
        Err(e) => return Err(ObjectError::Damaged(format!("cannot open: {e}"))),
    };
    let len = f
        .metadata()
        .map_err(|e| ObjectError::Damaged(format!("cannot stat: {e}")))?
        .len();
    if len > MAX_OBJECT_FILE {
        return Err(ObjectError::Damaged(format!(
            "file too large ({len} bytes)"
        )));
    }
    let mut bytes = Vec::with_capacity(len as usize);
    f.take(MAX_OBJECT_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| ObjectError::Damaged(format!("cannot read: {e}")))?;
    decode(&bytes, id, keys)
}

/// Validate and decode an object's bytes (FORMAT §7.4).
pub fn decode(bytes: &[u8], id: &Hash, keys: Option<&Keys>) -> Result<Vec<u8>, ObjectError> {
    let bad = |why: &str| Err(ObjectError::Damaged(why.to_owned()));
    if bytes.len() < HEADER_LEN {
        return bad("truncated header");
    }
    let h: [u8; HEADER_LEN] = bytes[..HEADER_LEN]
        .try_into()
        .map_err(|_| ObjectError::Damaged("header".into()))?;
    if h[..8] != MAGIC {
        return bad("bad magic");
    }
    if h[8] != VERSION {
        return bad("unknown object version");
    }
    let flags = h[9];
    if flags & !(FLAG_ZSTD | FLAG_ENCRYPTED) != 0 || h[10..16].iter().any(|&b| b != 0) {
        return bad("unknown flags or reserved bytes set");
    }
    let plain_len = u64::from_le_bytes(
        h[16..24]
            .try_into()
            .map_err(|_| ObjectError::Damaged("header".into()))?,
    );
    if plain_len > MAX_PLAIN as u64 {
        return bad("declared length too large");
    }
    let plain_len = plain_len as usize;
    let body = &bytes[HEADER_LEN..];

    let opened;
    let payload: &[u8] = if flags & FLAG_ENCRYPTED != 0 {
        let Some(k) = keys else {
            return Err(ObjectError::NeedsKey);
        };
        opened = k
            .open(&aad(&h, id), body)
            .ok_or_else(|| ObjectError::Damaged("does not authenticate".into()))?;
        &opened
    } else {
        if keys.is_some() {
            return bad("expected an encrypted object");
        }
        body
    };

    let plain = if flags & FLAG_ZSTD != 0 {
        decompress(payload, plain_len).map_err(ObjectError::Damaged)?
    } else {
        payload.to_vec()
    };
    if plain.len() != plain_len {
        return bad("length mismatch");
    }
    if ObjectStore::id_of(&plain, keys) != *id {
        return bad("content does not match its id");
    }
    Ok(plain)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(dir: &Path) -> ObjectStore {
        let tmp = dir.join("tmp");
        std::fs::create_dir_all(&tmp).expect("mkdir");
        ObjectStore::new(dir.join("objects"), TmpDir::new(tmp, None), 3)
    }

    #[test]
    fn round_trip_plain_and_encrypted() {
        let d = tempfile::tempdir().expect("tmp");
        let s = store(d.path());
        let k = Keys::generate().expect("rng");
        let data = b"hello hello hello hello hello hello hello hello hello hello hello".repeat(100);
        let mut st = PutStats::default();
        for keys in [None, Some(&k)] {
            let id = s.put(&data, keys, &mut st).expect("put");
            assert_eq!(s.read(&id, keys).expect("read"), data);
            let again = s.put(&data, keys, &mut st).expect("put");
            assert_eq!(id, again);
        }
        assert_eq!(st.new_objects, 2);
        assert_eq!(st.reused_objects, 2);
    }

    #[test]
    fn compression_only_when_smaller() {
        let mut rnd = vec![0u8; 4096];
        getrandom::fill(&mut rnd).expect("rng");
        assert!(compress(&rnd, 3).is_none());
        assert!(compress(&[0u8; 4096], 3).is_some());
    }

    #[test]
    fn corruption_is_detected_and_repaired() {
        let d = tempfile::tempdir().expect("tmp");
        let s = store(d.path());
        let data = vec![42u8; 10_000];
        let mut st = PutStats::default();
        let id = s.put(&data, None, &mut st).expect("put");
        let p = s.path_of(&id);
        let mut bytes = std::fs::read(&p).expect("read");
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        let mut perm = std::fs::metadata(&p).expect("md").permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perm.set_readonly(false);
        std::fs::set_permissions(&p, perm).expect("chmod");
        std::fs::write(&p, &bytes).expect("write");
        assert!(matches!(s.read(&id, None), Err(ObjectError::Damaged(_))));
        s.put(&data, None, &mut st).expect("repair");
        assert_eq!(st.repaired_objects, 1);
        assert_eq!(s.read(&id, None).expect("read"), data);
    }

    #[test]
    fn locked_and_wrong_key() {
        let d = tempfile::tempdir().expect("tmp");
        let s = store(d.path());
        let k = Keys::generate().expect("rng");
        let k2 = Keys::generate().expect("rng");
        let mut st = PutStats::default();
        let id = s.put(b"secret data", Some(&k), &mut st).expect("put");
        assert_eq!(s.read(&id, None), Err(ObjectError::NeedsKey));
        assert!(matches!(
            s.read(&id, Some(&k2)),
            Err(ObjectError::Damaged(_))
        ));
    }

    #[test]
    fn oversized_declared_length_rejected() {
        let mut h = header(0, 0).to_vec();
        h[16..24].copy_from_slice(&((MAX_PLAIN as u64) + 1).to_le_bytes());
        assert!(matches!(
            decode(&h, &Hash::of(b""), None),
            Err(ObjectError::Damaged(_))
        ));
    }
}
