# What cellar guarantees — and what it does not

cellar's first priority is that it never loses or corrupts data: not the data
in the cellar, and not the live files it restores over. This document states
exactly what that means, so that every part of the implementation can be held
to it and every test can point at the guarantee it checks.

The on-disk details referred to below are in [FORMAT.md](FORMAT.md).

---

## 1. Guarantees

### G1 — Every change to the cellar is atomic

A save, a checkout, a removal or a history prune is either fully applied or
not applied at all. A crash, a power cut, a full disk or a killed process at
any instant leaves the cellar in the state before the operation or the state
after it, plus garbage that `cellar gc` removes. Never a mix.

*How:* immutable objects and snapshots written with temp-file + `fsync` +
`rename` + directory `fsync`; a single commit point per operation (the
rewrite of `entries/<name>.toml`); deletions only after the commit.

### G2 — What is stored is exactly what was read

Every object is re-read from disk and validated (header, decryption,
decompression, hash) before it becomes part of a snapshot. Objects that
already exist (deduplication) are re-validated too, not trusted.

If a live file changes while it is being saved (size, mtime or ctime differ
before and after reading it), cellar reads it again, up to 3 times, then
aborts the save naming the file. A snapshot never contains a file that was
torn by a concurrent writer.

### G3 — What is restored is exactly what was stored

Every byte written to the live system is checked against the snapshot (each
chunk's id, then each file's whole-file hash) **before** it becomes visible at
its final path. A cellar with a corrupt object refuses to restore the entries
that use it; it never writes damaged data.

### G4 — Restores replace atomically

In `mirror` mode each root is assembled in full next to its destination (a
sibling directory on the same filesystem), verified, and then swapped with the
old one using `renameat2(RENAME_EXCHANGE)`. At every instant the destination
holds either the complete old version or the complete new one.

On filesystems that lack `RENAME_EXCHANGE` (FUSE, some network filesystems)
cellar warns and falls back to two renames: old → a sibling name, staged →
destination. Between them the destination briefly does not exist, but no data
is ever missing — it is in place, at the sibling name, and in the undo record
(G5).

In `merge` mode each file is replaced atomically on its own; the set of files
as a whole is not.

### G5 — A restore never destroys anything

Before a restore replaces or deletes anything, the previous contents are
captured into `.state/undo/` with the same verified, chunked format as the
cellar itself — and encrypted when the entry is encrypted, so a restore never
leaves secrets in clear outside their original location. `cellar undo` puts
them back (atomically, as in G4), after capturing what it replaces in turn.
Records are kept per `[undo] keep_last` and `keep_days`; `cellar undo --clear`
removes them all.

### G6 — Memory use does not depend on file size

All data is streamed. The largest buffer is one chunk (8 MiB by format), plus
its compressed form, plus the compressor state. Peak memory at the default
compression level is a few tens of MiB whether the file is 1 KiB or 100 GiB.

*Reading* a cellar (restore, verify, status) needs even less, because the
format forbids zstd windows over 8 MiB: a cellar written on a large machine
can always be restored on a small one.

### G7 — Disk space is checked before writing

Before a save, cellar estimates the space the new objects need (an upper
bound: the size of the changed files) and compares it with the free space on
the cellar's filesystem. Before a restore, it does the same for each
destination filesystem (the staged copy must fit next to the old one).

* not enough space → the operation is refused before anything is written;
* enough, but less than the reserve (5 % of the filesystem or 1 GiB, whichever
  is smaller) would remain → warning, and a confirmation when interactive.

If the disk still fills up mid-operation (another process wrote meanwhile), G1
applies: the operation is abandoned and its temporary files removed.

### G8 — Running as root cannot be turned against the system

A restore running as root (`sudo cellar restore`, or the NixOS service) writes
into user-owned directories **with that user's credentials**, never as root.

Rule: walking a destination path from `/` downwards, the effective identity
starts as root and switches to the owner of the first directory not owned by
root. It never switches back, and switching to a second, different user aborts
the restore. A user who plants a symlink in their own home can therefore only
redirect writes to places they could already write.

The final component of a destination is never followed: a symlink at the
destination is replaced, not written through.

setuid and setgid bits are never stored and never restored, so write access
to the cellar (or to the git repository holding it) cannot be turned into a
setuid binary.

### G9 — One writer at a time

Every operation that writes to the cellar or to the live system holds an
exclusive `flock` on `.state/lock`; read-only operations hold a shared one.
The CLI, the TUI, the watcher and the NixOS service can run at the same time
without interfering. A second writer waits briefly, then exits with a clear
"cellar is busy" error.

### G10 — Corruption is detected, not propagated

`cellar verify` checks every snapshot digest, every object (§7.4 of the
format) and every reference, and reports what is damaged and which entries
and versions it affects. Restore and save perform the same checks on the
objects they touch. Silent corruption of a byte anywhere in `objects/` or
`snapshots/` cannot go unnoticed.

### G11 — Encrypted entries are confidential and tamper-evident

File names, contents, permissions and owners of an encrypted entry are
readable only with the master key (XChaCha20-Poly1305, keys wrapped with age).
Any modification of an encrypted object or sealed tree is detected at
decryption. The metadata that remains visible is listed in FORMAT.md §6.4.

### G12 — Saving never touches live files

Save, add, status, check, diff and verify only read the live system. The only
operations that modify live files are restore and undo, and both show what
they will create, overwrite and delete before doing it (unless `--yes`).

---

## 2. Non-guarantees

These are limits of what is possible or deliberately out of scope. cellar
documents them and warns where it can.

* **No point-in-time snapshot of a whole directory.** Each file is captured
  consistently (G2), but files of a directory being actively modified are read
  one after another, not at the same instant. Doing better requires filesystem
  snapshots (btrfs, zfs), which cellar does not depend on. Close the program
  before saving its configuration if it writes to it constantly.
* **Not stored in format 1:** extended attributes, ACLs, hard-link identity,
  sockets, FIFOs, device nodes, setuid/setgid bits.
* **Ownership needs root.** A restore not running as root cannot give files an
  owner other than the invoking user; cellar warns and refuses destinations
  owned by someone else.
* **Git keeps everything.** Pruning history or removing an entry deletes it
  from the cellar directory, not from the git history of the repository that
  tracks it. Only rewriting git history does that.
* **The Nix store gets a copy.** When the cellar is inside a git-tracked flake
  (as in `/etc/nixos`), `nixos-rebuild` copies every tracked file into
  `/nix/store`, which every local user can read. Plain entries are therefore
  readable by local users once committed; encrypted entries stay encrypted.
  Old copies remain until `nix-collect-garbage`.
* **No protection against root.** Someone who is root on the machine while
  the cellar is unlocked can read the master key from the keyring.
* **Forgetting the passphrase is final.** Without the passphrase and without
  an added key file, encrypted entries cannot be recovered by anyone.
* **Durability on unusual filesystems.** G1 relies on `fsync` and `rename`
  behaving as POSIX specifies. On FUSE filesystems (sshfs, for example) this
  is weaker; cellar warns when the cellar or a destination lives on one.

---

## 3. Threat model

| Event                                         | Outcome |
|-----------------------------------------------|---------|
| Power cut / crash / `kill -9` during save      | Previous state intact (G1). |
| Power cut / crash during restore               | Each root is old or new, never partial (G4); replaced data in undo (G5). |
| Disk full during save or restore               | Refused up front if foreseeable (G7); otherwise abandoned cleanly (G1). |
| File modified while being saved                | Re-read, or save aborted (G2). |
| Bit rot / bad git merge in `objects/`          | Detected by every read and by `verify`; never restored (G3, G10). |
| Snapshot file edited or truncated              | Digest mismatch; refused (G10). |
| Restore on a machine with little RAM           | Bounded memory (G6). |
| Malicious symlink in a user's home             | Writes stay within that user's permissions (G8). |
| Attacker with write access to the repository   | Could already change the NixOS config (root). cellar still never restores setuid bits (G8). |
| Attacker with read access to the repository    | Reads plain entries; encrypted entries confidential (G11). |
| Two cellar processes at once                   | Serialised by the lock (G9). |
| Wrong entry restored by mistake                | `cellar undo` (G5). |
| Wrong version saved by mistake                 | Previous versions, if history is enabled; otherwise only git history. |

---

## 4. How the guarantees are tested

Every guarantee has tests that name it. In particular:

* **fault injection**: the write paths have numbered failure points; the test
  suite aborts at each one in turn and checks that the cellar validates and
  holds exactly the old or the new state (G1, G4);
* **corruption**: flip a byte in an object, a snapshot, an entry file; expect
  `verify` to report it and restore to refuse (G3, G10);
* **memory**: save and restore a multi-gigabyte generated file under a hard
  memory limit (G6);
* **concurrency**: competing writers (G9);
* **symlink attacks**: planted symlinks at every level of a destination (G8);
* **NixOS VM tests**: the service restores with correct ownership, never as
  root inside a home directory (G8), and does nothing unless configured.
