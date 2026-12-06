#![allow(clippy::unwrap_used)]
//! End-to-end tests of the `cellar` binary. Each test builds its own sandbox
//! in a temporary directory and never touches anything outside it. Test names
//! mention the guarantee (docs/GUARANTEES.md) they check.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const PASS: &str = "correct horse battery staple";

struct Env {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    cellar: PathBuf,
}

impl Env {
    fn new() -> Env {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = fs::canonicalize(tmp.path()).expect("canonical");
        let cellar = root.join("cellar");
        let env = Env {
            _tmp: tmp,
            root,
            cellar,
        };
        env.ok(&["init"]);
        env
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_cellar"));
        c.args(args)
            .env("CELLAR_DIR", &self.cellar)
            .env("CELLAR_NO_KEYRING", "1")
            .env("NO_COLOR", "1")
            .env_remove("CELLAR_TEST_FAULT")
            .stdin(Stdio::null());
        c
    }

    fn run(&self, args: &[&str]) -> Output {
        self.cmd(args).output().expect("run cellar")
    }

    fn run_stdin(&self, args: &[&str], input: &str) -> Output {
        let mut c = self.cmd(args);
        c.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = c.spawn().expect("spawn");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(input.as_bytes())
            .expect("write");
        child.wait_with_output().expect("wait")
    }

    fn ok(&self, args: &[&str]) -> String {
        let o = self.run(args);
        assert!(
            o.status.success(),
            "cellar {args:?} failed:\n{}{}",
            text(&o.stdout),
            text(&o.stderr)
        );
        text(&o.stdout)
    }

    fn fault(&self, point: &str, args: &[&str]) -> Output {
        self.cmd(args)
            .env("CELLAR_TEST_FAULT", point)
            .output()
            .expect("run cellar")
    }

    fn json(&self, args: &[&str]) -> serde_json::Value {
        let mut a = vec!["--json"];
        a.extend_from_slice(args);
        let o = self.run(&a);
        serde_json::from_slice(&o.stdout).unwrap_or_else(|e| {
            panic!(
                "bad JSON from {args:?}: {e}\n{}{}",
                text(&o.stdout),
                text(&o.stderr)
            )
        })
    }
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn code(o: &Output) -> Option<i32> {
    o.status.code()
}

fn write(p: &Path, content: &str) {
    if let Some(d) = p.parent() {
        fs::create_dir_all(d).expect("mkdir");
    }
    fs::write(p, content).expect("write");
}

/// Relative path → (kind, content or target, mode) of a whole tree.
fn snapshot_tree(root: &Path) -> BTreeMap<String, (String, Vec<u8>, u32)> {
    fn walk(base: &Path, p: &Path, out: &mut BTreeMap<String, (String, Vec<u8>, u32)>) {
        let md = fs::symlink_metadata(p).expect("stat");
        let rel = p
            .strip_prefix(base)
            .expect("prefix")
            .to_string_lossy()
            .into_owned();
        let mode = md.permissions().mode() & 0o7777;
        if md.file_type().is_symlink() {
            out.insert(
                rel,
                (
                    "link".into(),
                    fs::read_link(p)
                        .expect("readlink")
                        .to_string_lossy()
                        .into_owned()
                        .into_bytes(),
                    0,
                ),
            );
        } else if md.is_dir() {
            out.insert(rel, ("dir".into(), Vec::new(), mode));
            let mut names: Vec<_> = fs::read_dir(p)
                .expect("readdir")
                .map(|e| e.expect("entry").path())
                .collect();
            names.sort();
            for c in names {
                walk(base, &c, out);
            }
        } else {
            out.insert(rel, ("file".into(), fs::read(p).expect("read"), mode));
        }
    }
    let mut out = BTreeMap::new();
    if fs::symlink_metadata(root).is_ok() {
        walk(root, root, &mut out);
    }
    out
}

fn grep_tree(dir: &Path, needle: &[u8]) -> Vec<PathBuf> {
    let mut hits = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).expect("readdir").flatten() {
            let p = e.path();
            let md = fs::symlink_metadata(&p).expect("stat");
            if md.is_dir() {
                stack.push(p);
            } else if md.is_file() {
                let c = fs::read(&p).unwrap_or_default();
                if c.windows(needle.len()).any(|w| w == needle) {
                    hits.push(p);
                }
            }
        }
    }
    hits
}

fn sample(env: &Env) -> PathBuf {
    let cfg = env.path("home/cfg");
    write(&cfg.join("a.txt"), "alpha\n");
    write(&cfg.join("sub/b.txt"), "beta\n");
    write(&cfg.join("cache/junk"), "junk\n");
    symlink("a.txt", cfg.join("link")).expect("symlink");
    fs::set_permissions(cfg.join("sub/b.txt"), fs::Permissions::from_mode(0o600)).expect("chmod");
    cfg
}

#[test]
fn round_trip_save_modify_restore() {
    let env = Env::new();
    let cfg = sample(&env);
    env.ok(&["add", "cfg", cfg.to_str().unwrap(), "-x", "/cache/"]);
    let saved = snapshot_tree(&cfg);

    write(&cfg.join("a.txt"), "changed\n");
    fs::remove_file(cfg.join("sub/b.txt")).unwrap();
    write(&cfg.join("extra.txt"), "new\n");
    let o = env.run(&["status"]);
    assert_eq!(code(&o), Some(3), "drift must exit 3");
    assert!(text(&o.stdout).contains("modified here"));

    env.ok(&["restore", "cfg", "-y"]);
    let mut restored = snapshot_tree(&cfg);
    assert_eq!(
        restored.remove("cache/junk"),
        saved.get("cache/junk").cloned(),
        "excluded files survive a mirror restore"
    );
    let mut expected = saved.clone();
    expected.remove("cache/junk");
    restored.remove("cache");
    expected.remove("cache");
    assert_eq!(restored, expected);
    assert_eq!(code(&env.run(&["status"])), Some(0));
}

#[test]
fn g5_undo_puts_back_and_can_be_redone() {
    let env = Env::new();
    let cfg = sample(&env);
    env.ok(&["add", "cfg", cfg.to_str().unwrap()]);
    write(&cfg.join("a.txt"), "local edit\n");
    write(&cfg.join("only-local"), "x\n");
    let before = snapshot_tree(&cfg);
    env.ok(&["restore", "cfg", "-y"]);
    assert_ne!(snapshot_tree(&cfg), before);
    env.ok(&["undo", "-y"]);
    assert_eq!(snapshot_tree(&cfg), before);
    // Undoing the undo restores the cellar's version again.
    env.ok(&["undo", "-y"]);
    assert_eq!(fs::read_to_string(cfg.join("a.txt")).unwrap(), "alpha\n");
    assert!(!cfg.join("only-local").exists());
    assert!(env.ok(&["undo", "--list"]).contains("cfg"));
    env.ok(&["undo", "--clear", "-y"]);
    assert!(env.ok(&["undo", "--list"]).contains("no undo records"));
}

#[test]
fn restore_creates_missing_root_and_undo_removes_it() {
    let env = Env::new();
    let f = env.path("etc/app.conf");
    write(&f, "setting = 1\n");
    env.ok(&["add", "app", f.to_str().unwrap()]);
    fs::remove_dir_all(env.path("etc")).unwrap();
    env.ok(&["restore", "app", "-y"]);
    assert_eq!(fs::read_to_string(&f).unwrap(), "setting = 1\n");
    env.ok(&["undo", "-y"]);
    assert!(
        !f.exists(),
        "undo of a restore that created a root removes it"
    );
}

#[test]
fn merge_mode_keeps_extra_files() {
    let env = Env::new();
    let cfg = sample(&env);
    env.ok(&["add", "cfg", cfg.to_str().unwrap(), "--mode", "merge"]);
    write(&cfg.join("extra.txt"), "keep me\n");
    write(&cfg.join("a.txt"), "edited\n");
    env.ok(&["restore", "cfg", "-y"]);
    assert_eq!(fs::read_to_string(cfg.join("a.txt")).unwrap(), "alpha\n");
    assert_eq!(
        fs::read_to_string(cfg.join("extra.txt")).unwrap(),
        "keep me\n"
    );
}

#[test]
fn g8_symlink_at_destination_is_replaced_not_followed() {
    let env = Env::new();
    let cfg = sample(&env);
    let outside = env.path("outside.txt");
    write(&outside, "do not touch\n");
    for mode in ["mirror", "merge"] {
        env.ok(&["add", mode, cfg.to_str().unwrap(), "--mode", mode]);
        fs::remove_file(cfg.join("a.txt")).unwrap();
        symlink(&outside, cfg.join("a.txt")).unwrap();
        env.ok(&["restore", mode, "-y"]);
        assert_eq!(
            fs::read_to_string(&outside).unwrap(),
            "do not touch\n",
            "{mode}: wrote through a symlink"
        );
        assert!(
            !fs::symlink_metadata(cfg.join("a.txt"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_to_string(cfg.join("a.txt")).unwrap(), "alpha\n");
        env.ok(&["rm", mode, "-y"]);
    }
}

#[test]
fn g1_crash_during_save_leaves_old_or_new_state() {
    for point in [
        "object-before-rename",
        "save-after-objects",
        "save-after-snapshot",
        "save-after-commit",
    ] {
        let env = Env::new();
        let cfg = sample(&env);
        env.ok(&["add", "cfg", cfg.to_str().unwrap()]);
        let v1 = env.json(&["show", "cfg"])["current"].clone();
        write(&cfg.join("a.txt"), "version two\n");
        let o = env.fault(point, &["save", "cfg"]);
        assert!(!o.status.success(), "{point}: the fault did not trigger");
        assert!(text(&o.stderr).contains("injected fault"), "{point}");
        // The cellar must verify, and hold v1 or v2 exactly.
        env.ok(&["verify"]);
        let cur = env.json(&["show", "cfg"])["current"].clone();
        let expected = if point == "save-after-commit" {
            "version two\n"
        } else {
            "alpha\n"
        };
        if point == "save-after-commit" {
            assert_ne!(cur, v1, "{point}");
        } else {
            assert_eq!(cur, v1, "{point}");
        }
        write(&cfg.join("a.txt"), "scribble\n");
        env.ok(&["restore", "cfg", "-y"]);
        assert_eq!(
            fs::read_to_string(cfg.join("a.txt")).unwrap(),
            expected,
            "{point}"
        );
        // And keep working: the next save succeeds and cleans the garbage.
        write(&cfg.join("a.txt"), "version three\n");
        env.ok(&["save", "cfg"]);
        let v = env.json(&["verify"]);
        assert_eq!(v["garbage_objects"], 0, "{point}: {v}");
        assert_eq!(v["garbage_snapshots"], 0, "{point}: {v}");
    }
}

#[test]
fn g4_crash_during_restore_leaves_old_or_new_tree() {
    for point in [
        "restore-after-undo",
        "restore-before-swap",
        "restore-after-swap",
    ] {
        let env = Env::new();
        let cfg = sample(&env);
        env.ok(&["add", "cfg", cfg.to_str().unwrap()]);
        let stored = snapshot_tree(&cfg);
        write(&cfg.join("a.txt"), "local\n");
        write(&cfg.join("new/deep.txt"), "local\n");
        let local = snapshot_tree(&cfg);
        let o = env.fault(point, &["restore", "cfg", "-y"]);
        assert!(!o.status.success(), "{point}: the fault did not trigger");
        let now = snapshot_tree(&cfg);
        assert!(
            now == stored || now == local,
            "{point}: destination is a mix of old and new"
        );
        // Run again: completes, and cleans up staging leftovers.
        env.ok(&["restore", "cfg", "-y"]);
        assert_eq!(snapshot_tree(&cfg), stored, "{point}");
        let leftovers: Vec<_> = fs::read_dir(cfg.parent().unwrap())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(".cellar-"))
            .collect();
        assert!(leftovers.is_empty(), "{point}: leftovers {leftovers:?}");
    }
}

fn flip_last_byte(p: &Path) {
    fs::set_permissions(p, fs::Permissions::from_mode(0o644)).unwrap();
    let mut b = fs::read(p).unwrap();
    let n = b.len() - 1;
    b[n] ^= 0x55;
    fs::write(p, b).unwrap();
}

fn object_files(cellar: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for d in fs::read_dir(cellar.join("objects")).unwrap().flatten() {
        for f in fs::read_dir(d.path()).unwrap().flatten() {
            out.push(f.path());
        }
    }
    out.sort();
    out
}

#[test]
fn g3_g10_corrupt_object_is_detected_never_restored_and_repaired() {
    let env = Env::new();
    let f = env.path("data/file.bin");
    write(&f, &"0123456789".repeat(1000));
    env.ok(&["add", "data", f.to_str().unwrap()]);
    let objs = object_files(&env.cellar);
    assert_eq!(objs.len(), 1);
    flip_last_byte(&objs[0]);
    assert_eq!(code(&env.run(&["verify"])), Some(4));

    write(&f, "local content\n");
    let o = env.run(&["restore", "data", "-y"]);
    assert!(!o.status.success());
    assert_eq!(
        fs::read_to_string(&f).unwrap(),
        "local content\n",
        "a failed restore must not touch the destination"
    );

    // Saving the original content again repairs the object.
    write(&f, &"0123456789".repeat(1000));
    let r = env.json(&["save", "data"]);
    assert_eq!(r[0]["repaired_objects"], 1, "{r}");
    env.ok(&["verify"]);
}

#[test]
fn g10_edited_snapshot_is_detected() {
    let env = Env::new();
    let cfg = sample(&env);
    env.ok(&["add", "cfg", cfg.to_str().unwrap()]);
    let snap = fs::read_dir(env.cellar.join("snapshots/cfg"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::set_permissions(&snap, fs::Permissions::from_mode(0o644)).unwrap();
    let s = fs::read_to_string(&snap)
        .unwrap()
        .replace("\"0644\"", "\"0666\"");
    fs::write(&snap, s).unwrap();
    assert_eq!(code(&env.run(&["verify"])), Some(4));
    assert!(!env.run(&["restore", "cfg", "-y"]).status.success());
}

#[test]
fn g11_encrypted_entry_stays_confidential_including_undo() {
    let env = Env::new();
    let secret = env.path("secret");
    write(&secret.join("token"), "SUPERSECRETVALUE-1234\n");
    let o = env.run_stdin(
        &[
            "--passphrase-stdin",
            "add",
            "sec",
            secret.to_str().unwrap(),
            "--encrypt",
        ],
        &format!("{PASS}\n"),
    );
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert!(
        grep_tree(&env.cellar, b"SUPERSECRETVALUE").is_empty(),
        "plaintext leaked into the cellar"
    );
    assert!(
        grep_tree(&env.cellar, b"token")
            .iter()
            .all(|p| p.starts_with(env.cellar.join(".state/cache"))),
        "file names leaked"
    );

    // Locked: status says so, restore refuses without a terminal.
    assert!(
        env.ok(&["status"]).contains("in sync"),
        "cached tree lets status work while locked"
    );
    write(&secret.join("token"), "LOCALCHANGE\n");
    assert_eq!(code(&env.run(&["restore", "sec", "-y"])), Some(6));

    // Wrong passphrase.
    let o = env.run_stdin(
        &["--passphrase-stdin", "restore", "sec", "-y"],
        "wrong passphrase!!\n",
    );
    assert_eq!(code(&o), Some(6));

    let o = env.run_stdin(
        &["--passphrase-stdin", "restore", "sec", "-y"],
        &format!("{PASS}\n"),
    );
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert_eq!(
        fs::read_to_string(secret.join("token")).unwrap(),
        "SUPERSECRETVALUE-1234\n"
    );
    // The undo record of an encrypted entry is encrypted too.
    assert!(
        grep_tree(&env.cellar.join(".state/undo"), b"LOCALCHANGE").is_empty(),
        "undo kept a secret in clear"
    );

    // A key file unlocks too.
    let kf = env.path("key.txt");
    let o = env.run_stdin(
        &[
            "--passphrase-stdin",
            "key",
            "add",
            "test",
            kf.to_str().unwrap(),
        ],
        &format!("{PASS}\n"),
    );
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert_eq!(
        fs::metadata(&kf).unwrap().permissions().mode() & 0o777,
        0o600
    );
    write(&secret.join("token"), "AGAIN\n");
    env.ok(&["--key-file", kf.to_str().unwrap(), "restore", "sec", "-y"]);
    assert_eq!(
        fs::read_to_string(secret.join("token")).unwrap(),
        "SUPERSECRETVALUE-1234\n"
    );
    env.ok(&["--key-file", kf.to_str().unwrap(), "verify"]);

    // Decrypt and encrypt again; content survives.
    env.ok(&[
        "--key-file",
        kf.to_str().unwrap(),
        "set",
        "sec",
        "--decrypt",
        "-y",
    ]);
    env.ok(&[
        "--key-file",
        kf.to_str().unwrap(),
        "set",
        "sec",
        "--encrypt",
        "-y",
    ]);
    assert!(grep_tree(&env.cellar.join("objects"), b"SUPERSECRETVALUE").is_empty());
    assert!(grep_tree(&env.cellar.join("snapshots"), b"SUPERSECRETVALUE").is_empty());
    write(&secret.join("token"), "X\n");
    env.ok(&["--key-file", kf.to_str().unwrap(), "restore", "sec", "-y"]);
    assert_eq!(
        fs::read_to_string(secret.join("token")).unwrap(),
        "SUPERSECRETVALUE-1234\n"
    );
}

#[test]
fn secrets_in_plain_entries_need_force() {
    let env = Env::new();
    let proj = env.path("proj");
    write(&proj.join(".env"), "API_KEY=abc\n");
    write(&proj.join("main.rs"), "fn main() {}\n");
    let o = env.run(&["add", "proj", proj.to_str().unwrap()]);
    assert!(!o.status.success());
    assert!(text(&o.stderr).contains(".env"));
    assert!(
        !env.cellar.join("entries/proj.toml").exists(),
        "nothing may be committed"
    );
    env.ok(&["add", "proj", proj.to_str().unwrap(), "--force"]);
}

#[test]
fn size_limits_need_force() {
    let env = Env::new();
    let toml = env.cellar.join("cellar.toml");
    let s = fs::read_to_string(&toml)
        .unwrap()
        .replace("max_file_size   = \"1GiB\"", "max_file_size   = \"1KiB\"");
    fs::write(&toml, s).unwrap();
    let f = env.path("big.bin");
    write(&f, &"x".repeat(4096));
    assert!(
        !env.run(&["add", "big", f.to_str().unwrap()])
            .status
            .success()
    );
    env.ok(&["add", "big", f.to_str().unwrap(), "--force"]);
}

#[test]
fn history_checkout_prune_and_three_way_status() {
    let env = Env::new();
    let toml = env.cellar.join("cellar.toml");
    let s = fs::read_to_string(&toml)
        .unwrap()
        .replace("enabled   = false", "enabled   = true");
    fs::write(&toml, s).unwrap();
    let f = env.path("notes.txt");
    write(&f, "v1\n");
    env.ok(&["add", "notes", f.to_str().unwrap()]);
    write(&f, "v2\n");
    env.ok(&["save", "notes"]);
    write(&f, "v3\n");
    env.ok(&["save", "notes"]);
    let h = env.json(&["history", "notes"]);
    assert_eq!(h.as_array().unwrap().len(), 3);

    // Restoring an older version makes the cellar "newer" than this machine.
    env.ok(&["restore", "notes", "-v", "~2", "-y"]);
    assert_eq!(fs::read_to_string(&f).unwrap(), "v1\n");
    let st = env.json(&["status", "notes"]);
    assert_eq!(st[0]["state"], "outdated", "{st}");
    write(&f, "local\n");
    let st = env.json(&["status", "notes"]);
    assert_eq!(st[0]["state"], "conflict", "{st}");

    // Checkout copies v1 as the new current version.
    env.ok(&["checkout", "notes", "~2"]);
    assert_eq!(env.json(&["history", "notes"]).as_array().unwrap().len(), 4);
    env.ok(&["restore", "notes", "-y"]);
    assert_eq!(fs::read_to_string(&f).unwrap(), "v1\n");
    let n = env.json(&["prune", "notes", "~1"]);
    assert_eq!(n["dropped"], 1);
    env.ok(&["verify"]);
}

#[test]
fn history_disabled_keeps_one_version_and_collects_garbage() {
    let env = Env::new();
    let f = env.path("f.txt");
    write(&f, "one\n");
    env.ok(&["add", "f", f.to_str().unwrap()]);
    write(&f, "two\n");
    env.ok(&["save", "f"]);
    assert_eq!(env.json(&["history", "f"]).as_array().unwrap().len(), 1);
    assert_eq!(object_files(&env.cellar).len(), 1);
    assert_eq!(
        fs::read_dir(env.cellar.join("snapshots/f"))
            .unwrap()
            .count(),
        1
    );
}

#[test]
fn unchanged_save_creates_no_version() {
    let env = Env::new();
    let cfg = sample(&env);
    env.ok(&["add", "cfg", cfg.to_str().unwrap()]);
    let r = env.json(&["save", "cfg"]);
    assert!(r[0]["snapshot"].is_null(), "{r}");
}

#[test]
fn large_file_is_chunked_and_deduplicated() {
    let env = Env::new();
    let f = env.path("big.bin");
    // 24 MiB of pseudo-random (incompressible) data.
    let mut data = vec![0u8; 24 << 20];
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    for b in &mut data {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = x as u8;
    }
    fs::write(&f, &data).unwrap();
    let r = env.json(&["add", "big", f.to_str().unwrap()]);
    let first = r["new_objects"].as_u64().unwrap();
    assert!(first >= 3, "24 MiB should span several chunks, got {first}");
    let biggest = object_files(&env.cellar)
        .iter()
        .map(|p| fs::metadata(p).unwrap().len())
        .max()
        .unwrap();
    assert!(
        biggest <= (8 << 20) + 64,
        "object larger than the format allows"
    );
    // Change a few bytes in the middle: only the chunks around them are new.
    data[12 << 20] ^= 0xff;
    fs::write(&f, &data).unwrap();
    let r = env.json(&["save", "big"]);
    let second = r[0]["new_objects"].as_u64().unwrap();
    assert!(second <= 2, "an edit in the middle rewrote {second} chunks");
    fs::write(&f, b"gone").unwrap();
    env.ok(&["restore", "big", "-y"]);
    assert_eq!(fs::read(&f).unwrap(), data);
}

#[test]
fn g6_memory_stays_bounded_for_big_files() {
    let env = Env::new();
    let f = env.path("huge.bin");
    {
        let mut out = fs::File::create(&f).unwrap();
        let block: Vec<u8> = (0..(1 << 20))
            .map(|i: u32| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
            .collect();
        for i in 0..400u32 {
            let mut b = block.clone();
            b[0] = i as u8;
            b[1] = (i >> 8) as u8;
            out.write_all(&b).unwrap();
        }
    }
    let bin = env!("CARGO_BIN_EXE_cellar");
    // 400 MiB file, 256 MiB of address space: fails if anything holds the file.
    let script = format!(
        "ulimit -v 262144 && exec '{bin}' add huge '{}' --force && exec true",
        f.display()
    );
    let o = Command::new("sh")
        .arg("-c")
        .arg(&script)
        .env("CELLAR_DIR", &env.cellar)
        .env("CELLAR_NO_KEYRING", "1")
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "save under a memory limit failed: {}",
        text(&o.stderr)
    );
    fs::write(&f, b"x").unwrap();
    let script = format!("ulimit -v 262144 && exec '{bin}' restore huge -y");
    let o = Command::new("sh")
        .arg("-c")
        .arg(&script)
        .env("CELLAR_DIR", &env.cellar)
        .env("CELLAR_NO_KEYRING", "1")
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "restore under a memory limit failed: {}",
        text(&o.stderr)
    );
    assert_eq!(fs::metadata(&f).unwrap().len(), 400 << 20);
}

#[test]
fn g9_second_writer_gets_busy() {
    let env = Env::new();
    let cfg = sample(&env);
    env.ok(&["add", "cfg", cfg.to_str().unwrap()]);
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(env.cellar.join(".state/lock"))
        .unwrap();
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::LockExclusive).unwrap();
    let o = env.run(&["save", "cfg"]);
    assert_eq!(code(&o), Some(5), "{}", text(&o.stderr));
    drop(lock);
    env.ok(&["save", "cfg"]);
}

#[test]
fn rm_paths_and_entries_never_touch_live_files() {
    let env = Env::new();
    let a = env.path("a.txt");
    let b = env.path("b.txt");
    write(&a, "a\n");
    write(&b, "b\n");
    env.ok(&["add", "two", a.to_str().unwrap(), b.to_str().unwrap()]);
    env.ok(&["rm", "two", b.to_str().unwrap()]);
    let show = env.json(&["show", "two"]);
    assert_eq!(show["roots"].as_array().unwrap().len(), 1);
    env.ok(&["rm", "two", "-y"]);
    assert!(a.exists() && b.exists());
    assert!(env.ok(&["list"]).contains("empty"));
    let v = env.json(&["verify"]);
    assert_eq!(v["garbage_objects"], 0);
}

#[test]
fn rejects_dangerous_roots() {
    let env = Env::new();
    assert!(
        !env.run(&["add", "x", env.cellar.to_str().unwrap()])
            .status
            .success()
    );
    assert!(
        !env.run(&["add", "x", env.root.to_str().unwrap()])
            .status
            .success(),
        "a root containing the cellar"
    );
    assert!(!env.run(&["add", "x", "/proc/self/status"]).status.success());
    assert!(
        !env.run(&["add", "Bad", env.root.join("cellar.toml").to_str().unwrap()])
            .status
            .success()
    );
    let cfg = sample(&env);
    env.ok(&["add", "cfg", cfg.to_str().unwrap()]);
    assert!(
        !env.run(&["add", "cfg", cfg.join("sub").to_str().unwrap()])
            .status
            .success(),
        "overlapping roots"
    );
}

#[test]
fn non_utf8_names_round_trip() {
    use std::os::unix::ffi::OsStrExt;
    let env = Env::new();
    let d = env.path("weird");
    fs::create_dir_all(&d).unwrap();
    let name = std::ffi::OsStr::from_bytes(b"caf\xe9.txt");
    fs::write(d.join(name), "bytes").unwrap();
    env.ok(&["add", "weird", d.to_str().unwrap()]);
    fs::remove_file(d.join(name)).unwrap();
    env.ok(&["restore", "weird", "-y"]);
    assert_eq!(fs::read(d.join(name)).unwrap(), b"bytes");
}

#[test]
fn gc_dry_run_and_list_json() {
    let env = Env::new();
    let cfg = sample(&env);
    env.ok(&["add", "cfg", cfg.to_str().unwrap(), "-d", "my config"]);
    let l = env.json(&["list"]);
    assert_eq!(l[0]["entry"], "cfg");
    assert_eq!(l[0]["description"], "my config");
    let g = env.json(&["gc", "-n"]);
    assert_eq!(g["objects"], 0);
}

#[test]
fn watcher_notices_drift_and_recovery() {
    let env = Env::new();
    let cfg = sample(&env);
    env.ok(&["add", "cfg", cfg.to_str().unwrap()]);
    let mut child = env
        .cmd(&["watch", "--no-notify", "--interval", "60"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(1500));
    write(&cfg.join("a.txt"), "drift\n");
    std::thread::sleep(std::time::Duration::from_millis(3500));
    env.ok(&["restore", "cfg", "-y"]);
    std::thread::sleep(std::time::Duration::from_millis(3500));
    child.kill().unwrap();
    let out = child.wait_with_output().unwrap();
    let log = text(&out.stderr);
    let modified = log
        .find("cfg: modified here")
        .unwrap_or_else(|| panic!("no drift seen:\n{log}"));
    assert!(
        log[modified..].contains("cfg: in sync"),
        "no recovery seen:\n{log}"
    );
}
