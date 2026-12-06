# cellar on-disk format — version 1

This document is the contract between every cellar binary and every cellar
directory. Anything not described here is not part of the format. A reader that
meets something it does not understand (an unknown `format_version`, an unknown
flag bit, an unknown node type) must refuse to operate rather than guess.

Companion document: [GUARANTEES.md](GUARANTEES.md) explains what the format is
for — which failures it survives and which it does not.

---

## 1. Concepts

| Term          | Meaning |
|---------------|---------|
| **cellar**    | The directory that holds everything, e.g. `/etc/nixos/cellar`. Meant to be tracked by git. |
| **entry**     | A named group of one or more **roots** that are saved and restored together (e.g. `myapp`). |
| **root**      | One file or directory on the live system that belongs to an entry (e.g. `~/.config/myapp`). |
| **snapshot**  | An immutable record of the exact contents of every root of an entry at one moment. |
| **version**   | A snapshot that is listed in its entry's history. The last version is the **current** one. |
| **object**    | An immutable, content-addressed blob holding one **chunk** of file data (or of a sealed tree). |
| **live**      | The real files at the roots' original locations. |

Data flows in two directions only:

* **save**: live → new objects + new snapshot → appended to the entry's versions;
* **restore**: a snapshot (the current one unless another is chosen) → live.

---

## 2. Directory layout

```
cellar/
├── cellar.toml                 settings shared by every machine          (tracked)
├── .gitignore                  contains "/.state/"                        (tracked)
├── entries/
│   └── <entry>.toml            entry definition + version list            (tracked)
├── snapshots/
│   └── <entry>/
│       └── <snapshot-id>.json  immutable snapshot manifest                (tracked)
├── objects/
│   └── <id[0..2]>/
│       └── <id[2..64]>         immutable object, mode 0444                (tracked)
├── keys/                       only once an encrypted entry exists        (tracked)
│   ├── key-id                  fingerprint of the master key
│   ├── passphrase.age          master key wrapped with the passphrase
│   └── file-<label>.age        master key wrapped for a key file (optional)
└── .state/                     machine-local, never tracked
    ├── lock                    advisory lock file (flock)
    ├── tmp/                    staging area for files being written
    ├── undo/                   previous live contents replaced by restores
    ├── cache/                  hash cache used by status/check
    └── sync.json               which snapshot each entry was last synced to here
```

Rules:

* `cellar init` creates `cellar.toml`, `.gitignore`, `entries/`, `snapshots/`,
  `objects/` and `.state/`. Other directories are created on demand.
* Files under `objects/` and `snapshots/` are **never modified** once written.
  They are only ever created (atomically) or deleted (by garbage collection).
* Every file outside `.state/` that cellar writes is written atomically (§9).
* `.state/` must live on the same filesystem as `objects/` so that a staged
  object can be moved into place with `rename(2)`. It does, by construction.
* When cellar runs as root, every file and directory it creates inside the
  cellar is `chown`ed to the owner of the cellar directory, so that the user's
  own git can keep managing the tree.

---

## 3. Names, hashes and identifiers

### 3.1 Entry names

```
^[a-z0-9][a-z0-9_-]{0,63}$
```

Lowercase only: an entry name is also a file name, and must not collide on a
case-insensitive filesystem or be able to express a path (`.`, `..`, `/`).

### 3.2 Hash function

BLAKE3 with 256-bit output, written as 64 lowercase hex characters.

### 3.3 Object ids

* Plain entries: `id = BLAKE3(chunk_plaintext)`.
* Encrypted entries: `id = BLAKE3_keyed(id_key, chunk_plaintext)` where
  `id_key` is derived from the master key (§8). Keyed ids reveal nothing about
  the content to someone without the key, and still deduplicate.

### 3.4 Snapshot ids

```
<UTC timestamp>-<digest>        e.g. 20261205T174012Z-9f2c4e0d1a7b3c5e8f6a2d4b1c3e5f7a
```

* timestamp: `YYYYMMDDTHHMMSSZ`, the moment the snapshot was created;
* digest: the first 128 bits (32 hex characters) of `BLAKE3(file bytes)` of
  the snapshot file itself.

Snapshot ids therefore sort chronologically and are self-verifying: renaming,
truncating or altering a snapshot file is detected by recomputing the digest.

---

## 4. `cellar.toml`

```toml
format_version = 1

[history]
enabled   = false     # keep older versions of each entry
keep_last = 10        # 0 = unlimited; only used when enabled
keep_days = 0         # 0 = unlimited; only used when enabled

[compression]
level = 3             # zstd level, 1..=19

[limits]
warn_file_size  = "50MiB"   # warn when a single file is larger
max_file_size   = "1GiB"    # refuse larger files unless --force
warn_entry_size = "200MiB"  # warn when an entry's total size is larger

[restore]
mode = "mirror"       # default mode for new entries: "mirror" | "merge"

[undo]
keep_last = 10        # restores whose previous contents are kept in .state/undo
keep_days = 30        # and for at most this many days; 0 = no time limit
```

All keys are optional except `format_version`; missing keys take the defaults
shown. Unknown keys are an error (they are most likely typos).

Sizes accept `B`, `KiB`, `MiB`, `GiB`, `TiB` suffixes.

---

## 5. `entries/<name>.toml`

```toml
format_version = 1
description = "settings of myapp"
encrypted   = false
mode        = "mirror"          # "mirror" | "merge"
created     = "2026-12-05T17:40:12Z"

# Oldest first. The last element is the current version. Empty until the
# first save. Every element must name an existing snapshot file.
versions = [
  "20261205T174012Z-9f2c4e0d1a7b3c5e8f6a2d4b1c3e5f7a",
]

[[roots]]
path    = "~alice/.config/myapp"
exclude = ["*.log", "/cache/"]

[[roots]]
path = "~alice/.local/state/myapp/bookmarks"
```

* The entry name is the file name; it is not repeated inside.
* `versions` is the **commit point** of the entry (§9): a snapshot that exists
  on disk but is not listed here is garbage and will be collected.
* `roots` is the *definition*: what the next save will capture. What was
  actually captured lives in each snapshot. Restores always use the snapshot,
  never the definition.
* `encrypted` cannot be changed after the first save without re-saving the
  entry (cellar does that explicitly with a confirmation).

### 5.1 Root paths

A root path is either

* **absolute**: `/etc/ssh/sshd_config`, or
* **home-relative**: `~user/rest/of/path` — resolved at restore time against
  the home directory of `user` *on the machine doing the restore*. This keeps
  entries portable across machines where the uid or the home location differ.

Paths are stored normalised: no `.` or `..` components, no repeated or trailing
`/`. When a root is added, symlinks in its *parent* directories are resolved
and the resulting real location is stored (the user is told when this changes
the path). The final component is never followed: a root that is a symlink is
stored as a symlink.

A root is rejected when it

* is `/`, or lies under `/nix`, `/proc`, `/sys`, `/dev` or `/run`;
* is the cellar directory, lies inside it, or contains it;
* overlaps (contains or is contained by) another root of the same entry.

A root that overlaps a root of *another* entry is accepted with a warning,
because restoring both is order-dependent.

A root that is a symlink into `/nix/store` (typical for files NixOS manages in
`/etc`) is rejected with a hint to declare it in the NixOS config instead.

### 5.2 Exclusions

`exclude` uses gitignore syntax, relative to the root (a leading `/` anchors a
pattern at the root). It only applies to directory roots. The root itself
cannot be excluded.

---

## 6. Snapshot files — `snapshots/<entry>/<id>.json`

UTF-8 JSON, written in a canonical layout so that git diffs between versions
are meaningful: keys in the order shown below, 2-space indentation for the
outer structure, and **one node per line** inside `nodes`.

```json
{
  "format": "cellar-snapshot",
  "format_version": 1,
  "entry": "myapp",
  "created": "2026-12-05T17:40:12.123456789Z",
  "host": "laptop",
  "user": "alice",
  "parent": "20261204T090000Z-1b2c3d4e5f60718293a4b5c6d7e8f901",
  "origin": null,
  "encrypted": false,
  "objects": [
    "3f9a1c…",
    "a07be2…"
  ],
  "stats": { "files": 2, "dirs": 2, "symlinks": 1, "bytes": 18234 },
  "roots": [
    {
      "path": "~alice/.config/myapp",
      "exclude": ["*.log", "/cache/"],
      "nodes": [
        {"path": "", "type": "dir", "mode": "0755", "user": "alice", "group": "users", "mtime": 1733420412000000000},
        {"path": "plugins", "type": "dir", "mode": "0755", "user": "alice", "group": "users", "mtime": 1733420412000000000},
        {"path": "plugins/helper.lua", "type": "symlink", "user": "alice", "group": "users", "mtime": 1733420412000000000, "target": "../../shared/helper.lua"},
        {"path": "theme.toml", "type": "file", "mode": "0644", "user": "alice", "group": "users", "mtime": 1733420412000000000, "size": 1234, "hash": "c0ffee…", "chunks": ["3f9a1c…"]},
        {"path": "settings.toml", "type": "file", "mode": "0644", "user": "alice", "group": "users", "mtime": 1733420412000000000, "size": 17000, "hash": "be7a11…", "chunks": ["a07be2…"]}
      ]
    }
  ]
}
```

### 6.1 Header fields

| Field            | Meaning |
|------------------|---------|
| `format`         | Always `"cellar-snapshot"`. |
| `format_version` | `1`. |
| `entry`          | Entry name; must match the directory the file lives in. |
| `created`        | RFC 3339 UTC timestamp with nanoseconds. |
| `host`, `user`   | Informational: where and by whom the snapshot was taken. |
| `parent`         | The entry's current version when this snapshot was taken, or `null`. |
| `origin`         | Set when the snapshot was created by `checkout` of an older version: that version's id. Otherwise `null`. |
| `encrypted`      | Whether `roots`/`stats` are sealed (§6.4). |
| `objects`        | Every object this snapshot references, sorted, without duplicates. Always in clear, so that garbage collection never needs a key. |
| `stats`          | Totals over all roots. Absent when encrypted. |
| `roots`          | One element per root. Absent when encrypted. |

### 6.2 Nodes

Nodes are listed in byte-wise lexicographic order of `path`. The root itself
is the node with `path = ""`. Every node's parent directory is also a node.

| `type`    | Required fields |
|-----------|-----------------|
| `dir`     | `mode`, `user`, `group`, `mtime` |
| `file`    | `mode`, `user`, `group`, `mtime`, `size`, `hash`, `chunks` |
| `symlink` | `user`, `group`, `mtime`, `target` |

* `mode`: the permission bits as a 4-digit octal string, **masked with
  `01777`**. setuid and setgid are never stored nor restored (§GUARANTEES).
* `user`, `group`: names, not numbers. A numeric id that has no name on the
  saving machine is stored as `"#1234"`.
* `mtime`: nanoseconds since the Unix epoch, signed 64-bit.
* `size`: byte length of the file.
* `hash`: BLAKE3 of the whole file content. Checked after every restore.
* `chunks`: object ids, in order; their plaintexts concatenated are the file.
  An empty file has `"chunks": []`.
* `target`: the symlink's target, verbatim, never followed.

Other file types (sockets, FIFOs, devices) are not stored; save skips them
with a warning. Hard links are stored as independent files (with a warning).
Extended attributes and ACLs are not stored in format version 1.

### 6.3 Non-UTF-8 names

Unix file names are bytes. When a `path` or `target` is not valid UTF-8, the
field is replaced by `path_hex` / `target_hex`, holding the raw bytes in
lowercase hex. Exactly one of the two forms is present.

### 6.4 Encrypted snapshots

When `encrypted` is `true`, `stats` and `roots` are replaced by

```json
  "sealed": ["5e7d…", "91aa…"]
```

The plaintexts of the listed objects, concatenated, are the canonical JSON
`{"stats": …, "roots": […]}` with exactly the structure above. The sealed
object ids also appear in `objects`.

What stays visible without the key: the entry name, its root paths (in the
entry file), the number of versions, their timestamps, host and user, and the
number and sizes of objects. File names, file contents, permissions and owners
are not visible.

---

## 7. Objects — `objects/<id[0..2]>/<id[2..64]>`

### 7.1 Chunking

Files are cut into chunks with FastCDC (2020 variant):

| Parameter | Value   |
|-----------|---------|
| minimum   | 512 KiB |
| average   | 2 MiB   |
| maximum   | 8 MiB   |

A file smaller than the minimum is a single chunk. Content-defined boundaries
mean that an edit in the middle of a large file only produces new objects for
the chunks around the edit. The parameters affect deduplication only; a reader
does not need them.

### 7.2 Binary layout

All integers little-endian.

```
offset  size  field
     0     8  magic        "CELLAR\0O"  (43 45 4C 4C 41 52 00 4F)
     8     1  version      1
     9     1  flags        bit 0: payload is zstd-compressed
                           bit 1: payload is encrypted
                           bits 2..7: must be 0
    10     6  reserved     must be 0
    16     8  plain_len    length of the chunk plaintext, ≤ 8 MiB
    24     …  body
```

**Plain object** (bit 1 clear): `body` is the payload — the zstd frame if bit 0
is set, the raw chunk otherwise.

**Encrypted object** (bit 1 set):

```
    24    24  nonce        random, XChaCha20-Poly1305
    48     …  ciphertext   payload encrypted, followed by the 16-byte tag
```

with `key = data_key` (§8) and associated data
`header[0..24] ‖ object_id (32 raw bytes)`. Binding the header and the id
means an object can be neither altered nor swapped for another undetected.

### 7.3 Compression

* One zstd frame per object, with the content size field present.
* Writers must not use a window larger than 8 MiB (`window_log ≤ 23`);
  readers must refuse frames that ask for more. This bounds the memory needed
  to *read* a cellar, whatever machine wrote it.
* The payload is stored compressed only if that is smaller than the raw chunk.
  An object is therefore never larger than its chunk plus 24 bytes (plain) or
  plus 64 bytes (encrypted).

### 7.4 Validation

Reading an object succeeds only if all of these hold:

1. magic, version, flags and reserved bytes are as specified;
2. `plain_len ≤ 8 MiB`;
3. decryption (if any) authenticates;
4. decompression (if any) yields exactly `plain_len` bytes;
5. the (keyed) BLAKE3 of the plaintext equals the object's id, taken from
   its path.

---

## 8. Encryption keys — `keys/`

Only present once an encrypted entry exists.

* The **master key** is 32 random bytes generated by cellar on first use.
* Each unlock method is a separate [age](https://age-encryption.org) file
  whose plaintext is the master key (age does not allow a passphrase and a
  public key in the same file):

  | File               | Unlocked by |
  |--------------------|-------------|
  | `passphrase.age`   | the passphrase (age scrypt recipient) — always present |
  | `file-<label>.age` | an age identity file (post-quantum hybrid ML-KEM-768 + X25519, `cellar key add`), e.g. for unattended restores |

  Adding or removing an unlock method, or changing the passphrase, writes or
  deletes one of these files only — no object is re-encrypted.
* `key-id` holds `hex(BLAKE3_derive_key("cellar v1 key id", master_key))`. A
  wrapped key that unwraps to a master key with another id is rejected, so a
  stale or foreign key file is detected instead of silently producing
  garbage.
* Subkeys are derived with BLAKE3's key derivation mode:

  | Subkey     | Context string               |
  |------------|------------------------------|
  | `data_key` | `"cellar v1 data key"`       |
  | `id_key`   | `"cellar v1 object id key"`  |

* `cellar unlock` caches the master key in the kernel user keyring with a
  timeout; it is never written to disk in clear.

---

## 9. Atomic writes and commit order

**Atomic file write** (used for every file cellar writes):

1. create a uniquely named file in `.state/tmp/` (`O_EXCL`, mode 0600);
2. write the content; `fsync` the file;
3. for objects: re-read the file and validate it (§7.4);
4. set the final mode; `rename(2)` it to its destination;
5. `fsync` the destination directory.

**Commit order for a save:**

1. take the exclusive lock (`.state/lock`);
2. remove leftovers in `.state/tmp/` (safe: we hold the lock);
3. write every new object (existing objects are re-validated, not trusted);
4. write the snapshot file;
5. rewrite `entries/<name>.toml` with the new id appended to `versions`
   — **this is the commit point**;
6. apply history retention (drop ids from `versions`, again atomically),
   then delete unreferenced snapshots and objects;
7. update `.state/sync.json`.

A crash before step 5 leaves the previous state untouched plus some garbage;
a crash after it leaves the new state plus some garbage. Garbage (snapshots not
listed in any entry, objects not referenced by any listed snapshot) is removed
by `cellar gc` and by any later save of the same entry.

---

## 10. Machine-local state — `.state/`

Never tracked by git, never copied to the Nix store, safe to delete (cellar
only loses the information below).

### 10.1 `sync.json`

```json
{
  "format_version": 1,
  "machine_id": "<contents of /etc/machine-id>",
  "entries": {
    "myapp": { "snapshot": "20261205T174012Z-9f2c…", "at": "2026-12-05T17:40:12Z", "how": "save" }
  }
}
```

The snapshot each entry was last saved from or restored to *on this machine*.
`status` uses it to tell "changed here" from "changed in the cellar" (pulled
from another machine). If `machine_id` does not match the running machine (the
directory was copied rather than cloned), the file is ignored.

### 10.2 `undo/`

```
undo/<undo-id>/
├── undo.json        what was replaced, and the tree of the previous contents
└── objects/         objects holding the previous contents (§7)
```

`<undo-id>` is `<UTC timestamp>-<entry>-<6 random hex>`. Before a restore replaces anything,
the previous live contents of every root it touches are captured exactly like
a save does — chunked, verified, and **encrypted when the entry is
encrypted** — but into this private object directory instead of the cellar's
`objects/`. `undo.json` has the shape of a snapshot (§6), with `"format": "cellar-undo"`,
no `parent`/`origin`, and two more fields:

```json
  "restored": "<snapshot id that was restored, or undo:<undo-id>>",
  "absent": ["~alice/new/root"]
```

`absent` lists roots that did not exist before the restore (undoing removes
them). For an encrypted entry the tree is sealed (§6.4) and undoing needs the
key; nothing from an encrypted entry is ever kept in clear.

`cellar undo` applies a record with the same atomic mechanism as a restore,
and first captures what it replaces into a new undo record, so an undo can be
undone too. Records beyond `[undo] keep_last` or older than `keep_days` are
deleted; `cellar undo --clear` deletes all of them. `undo/` is mode 0700.

### 10.3 `cache/`

`cache/<entry>.json` holds the tree (§6, in clear) of the snapshot the entry
was last synced to on this machine — the one named in `sync.json`. `status`
compares live files against it to tell local changes from changes that came
with the cellar, even after history retention deleted that snapshot, and
without the key for encrypted entries (file names and hashes are visible in
this local file; contents are not). Missing or damaged cache files only make
`status` less precise. Mode 0700.

---

## 11. Locating the cellar

In order of precedence:

1. `--cellar <dir>` on the command line;
2. the `CELLAR_DIR` environment variable;
3. `path` in `/etc/cellar/config.toml` (written by the NixOS module, and
   therefore also seen by `sudo cellar`, which drops the environment);
4. `/etc/nixos/cellar`.

---

## 12. Compatibility

* Readers refuse a `format_version` they do not know.
* A future format version will come with a `cellar migrate` command that
  rewrites a cellar in place, atomically per file, and never deletes the old
  data until the new data has been verified.
