# cellar

Keep chosen files and directories in a verified store next to your NixOS
configuration, and put them back — by hand, on boot, or on every rebuild.

NixOS rebuilds your system from `configuration.nix`, but not the state your
programs keep in their own files: an editor's settings, a file manager's
bookmarks, a game's config, `/etc/something.conf` that no module covers.
cellar keeps copies of exactly the paths you choose in a directory that
lives (and is versioned) with your NixOS config, and restores them to where
they came from. A clone of your config on a new machine brings them along.

```console
$ cellar add myapp ~/.config/myapp -x '*.log'
✓ myapp: saved 6 file(s), 14.2 KiB — 6 new object(s), 5.1 KiB written

$ cellar status
● myapp  modified here
    ~/.config/myapp
      ~ settings.toml  changed on disk (content)

$ cellar restore myapp
myapp version 2026-12-05 17:40:12 (9f2c4e0d), mirror
  ~/.config/myapp  → /home/alice/.config/myapp
      ~ settings.toml  overwrite (content)
Restore? [y/N] y
✓ myapp: restored ~/.config/myapp
  undo with: cellar undo 20261205T181502Z-myapp-3c91aa
```

Run `cellar` with no arguments for the interactive interface.

## What it guarantees

Safety comes first. The short version (details in
[docs/GUARANTEES.md](docs/GUARANTEES.md)):

* **Atomic.** A crash, a power cut or a full disk at any moment leaves the
  cellar in the state before or after an operation, never in between. A
  restore swaps each directory in one step (`renameat2(RENAME_EXCHANGE)`).
* **Verified.** Every byte written to the cellar is read back and checked;
  every byte restored is checked against its hash before it becomes visible.
  Damaged data is reported, never restored.
* **Nothing is lost.** Whatever a restore replaces is kept first; `cellar
  undo` puts it back (and can itself be undone).
* **Bounded memory.** Files are streamed in chunks of at most 8 MiB; a
  multi-gigabyte file needs a few tens of MiB, and any cellar can be
  restored on a small machine.
* **Disk space is checked** before anything is written, with warnings when
  it gets low.
* **Safe as root.** Restores into a user's home are written with that user's
  credentials, so a planted symlink cannot redirect them; setuid bits are
  never stored.
* **Small in git.** Files are split into content-addressed, compressed
  objects: changing one line of one file adds one small object, and
  identical files are stored once.

The on-disk format is specified in [docs/FORMAT.md](docs/FORMAT.md).

## Install

cellar is a flake with a package, an overlay and a NixOS module. Add it to
the flake of your NixOS configuration (replace `<owner>` with the GitHub
account that hosts the repository):

```nix
{
  inputs.cellar.url = "github:<owner>/cellar";
  outputs = { nixpkgs, cellar, ... }: {
    nixosConfigurations.host = nixpkgs.lib.nixosSystem {
      modules = [
        cellar.nixosModules.default
        { nixpkgs.overlays = [ cellar.overlays.default ]; }
        ./configuration.nix
      ];
    };
  };
}
```

Then, in your configuration:

```nix
services.cellar = {
  enable = true;
  path = "/etc/nixos/cellar";   # a string, never ./cellar
};
```

and create the cellar once:

```console
$ cellar init
```

## Usage

| Command | |
|---|---|
| `cellar add <entry> <path>... [-x PATTERN] [--encrypt]` | add paths to an entry (created if new) and save it |
| `cellar save [entry...]` | save the live state of entries (default: all) |
| `cellar restore [entry...] [-v VERSION] [--mode merge]` | put entries back; shows what changes and asks |
| `cellar status` (`check`) | compare live files with the cellar; exit code 3 if anything drifted |
| `cellar diff <entry> [-v VERSION]` | file-level differences |
| `cellar list`, `cellar show <entry>` | what is in the cellar |
| `cellar rm <entry> [path...]` | remove an entry, or some of its paths (live files untouched) |
| `cellar set <entry> [--description] [--mode] [--encrypt\|--decrypt]` | change an entry |
| `cellar history <entry>` | versions (when history is enabled) |
| `cellar checkout <entry> <version>` | make an older version current (as a new version) |
| `cellar prune <entry> [version...]` | drop versions |
| `cellar undo [id] [--list] [--clear]` | undo a restore |
| `cellar verify` | check the integrity of the whole cellar |
| `cellar gc` | delete unreferenced data (normally automatic) |
| `cellar unlock`, `lock`, `passwd`, `key add/rm/list` | encryption |
| `cellar watch` | the drift watcher (normally run by the NixOS module) |
| `cellar completions <shell>` | bash, zsh, fish, elvish, nushell (installed by the package) |

Every command accepts `--json` for scripts. Versions can be given as a full
id, a unique prefix, or `~N` (N versions back).

### Entries

An entry is a named group of files and directories saved and restored
together — `myapp` might hold `~/.config/myapp` and `~/.local/state/myapp`.
Paths in your home are stored as `~user/...` and restored to that user's
home on whatever machine you are on.

Exclusions use gitignore syntax, relative to each path: `-x '*.log' -x
'/cache/'`. Excluded files are not saved, and a restore leaves them alone.

### Restore modes

* `mirror` (default): the destination becomes an exact copy; files that are
  not in the cellar are removed (into the undo record).
* `merge`: stored files are written; nothing else is touched.

Set per entry (`--mode` on `add`, or `cellar set`), the default for new
entries in `cellar.toml`, or override per run with `restore --mode`.

### History

Off by default: each save replaces the previous version. Turn it on in
`cellar.toml`:

```toml
[history]
enabled   = true
keep_last = 10     # versions per entry (0 = unlimited)
keep_days = 0      # and/or by age (0 = no limit)
```

`cellar history myapp` lists versions, `cellar restore myapp -v ~2` restores an
older one, `cellar checkout myapp ~2` makes it the current version again.

### Encryption

Per entry: `cellar add ssh ~/.ssh --encrypt`. The first encrypted entry asks
for a passphrase, which protects one master key for the whole cellar.

* `cellar unlock` keeps the key in the kernel keyring for 15 minutes;
  `cellar lock` forgets it.
* File names, contents, permissions and owners of encrypted entries are
  never written in clear — not in the cellar, and not in undo records.
* `cellar key add <label> <file>` creates an age key file that can unlock
  the cellar too — keep it somewhere safe as a backup of the passphrase, or
  give it to the NixOS module for unattended restores.
* **Without the passphrase or a key file, encrypted entries cannot be
  recovered by anyone.**

Plain entries are checked for things that look like secrets (`.env` files,
SSH keys, private keys, API tokens); cellar asks before saving them in clear.

### The interactive interface

`cellar` (or `cellar tui`): entries on the left with their state, details on
the right (paths, history, changes).

| Key | |
|---|---|
| `↑↓` `j k` | move |
| `Enter` `→`, `Esc` `←` | into the details, back |
| `Tab` `1 2 3` | paths / history / changes |
| `s` `r` | save / restore (in History: restore the selected version) |
| `a` `d` `x` | add, delete entry, remove the selected path |
| `c` | make the selected version current (History) |
| `u` | undo the last restore |
| `U` `L` | unlock / lock |
| `?` `q` | help, quit |

## The NixOS module

```nix
services.cellar = {
  enable = true;
  path = "/etc/nixos/cellar";

  # Restore automatically? Empty (the default) = only when you ask.
  restoreOn = [ ];          # "boot" and/or "switch"
  entries = [ ];            # which entries; empty = all
  keyFile = null;           # age key file for encrypted entries

  watch = {
    enable = false;         # notify when live files drift from the cellar
    user = null;            # only for this user (null = everyone)
    interval = 300;         # full rescan period; changes are seen at once
    notify = true;          # desktop notifications (with Save / Restore buttons)
  };
};
```

* `"boot"` runs a oneshot service after local filesystems are mounted.
* `"switch"` restores during `nixos-rebuild switch`/`test` activation, with
  the output in the rebuild log.
* Encrypted entries are skipped (with a warning) unless `keyFile` is set.

The watcher uses inotify (about 6 MiB of memory) and only reads; acting on a
notification runs `cellar save` / `cellar restore` for that entry.

## A note on the Nix store

When the cellar is inside a git-tracked flake (like `/etc/nixos`),
`nixos-rebuild` copies the tracked files — the cellar included — into
`/nix/store`, which every local user can read. Encrypted entries stay
encrypted there; plain ones are readable by local users. That is also why
`services.cellar.path` is a string: a Nix path (`./cellar`) would copy the
cellar into the store on every evaluation.

## Development

```sh
nix develop          # cargo, rustc, clippy, rustfmt, rust-analyzer
cargo test           # unit and end-to-end tests (crash injection included)
nix flake check      # package + tests, NixOS VM test, clippy -D warnings, rustfmt
```

Files that git does not track yet are invisible to `nix build .`; use
`nix build path:.` until they are added.

The test suite injects a crash at every write step (`CELLAR_TEST_FAULT`),
corrupts objects and snapshots, saves and restores a 400 MiB file under a
256 MiB memory limit, and checks symlink attacks; the VM test checks boot and
switch restores, ownership, and that root cannot be tricked into writing
outside a user's home.

## License

The Unlicense.
