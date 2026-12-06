//! The drift watcher (`cellar watch`).
//!
//! Watches every directory of every entry with inotify, so a change is seen
//! within a couple of seconds; then re-checks only that entry. A full rescan
//! every `interval` seconds is the safety net for anything inotify cannot
//! report (queue overflow, the watch limit, filesystems without events).
//! It only reads: saving or restoring happens when the user clicks an action
//! on the notification, by running `cellar` itself.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use inotify::{EventMask, Inotify, WatchDescriptor, WatchMask};

use crate::error::{Context, Error, Result};
use crate::ops::scan::enable_hash_cache;
use crate::ops::status::{self, EntryStatus, State};
use crate::store::Cellar;

/// Quiet time after the last event before an entry is re-checked.
const DEBOUNCE: Duration = Duration::from_secs(2);

fn log(msg: &str) {
    // systemd adds the timestamp in the journal.
    eprintln!("{msg}");
}

struct Watcher<'a> {
    cellar: &'a Cellar,
    notify: bool,
    inotify: Inotify,
    /// Which entry each watch belongs to (`None` = the cellar's entries/).
    watches: HashMap<WatchDescriptor, Option<String>>,
    paths: HashMap<WatchDescriptor, PathBuf>,
    last: BTreeMap<String, State>,
    dirty: BTreeMap<String, Instant>,
    reload_at: Option<Instant>,
    limit_warned: bool,
}

const MASK: WatchMask = WatchMask::CLOSE_WRITE
    .union(WatchMask::CREATE)
    .union(WatchMask::DELETE)
    .union(WatchMask::MOVED_FROM)
    .union(WatchMask::MOVED_TO)
    .union(WatchMask::ATTRIB)
    .union(WatchMask::DELETE_SELF)
    .union(WatchMask::MOVE_SELF)
    .union(WatchMask::DONT_FOLLOW)
    .union(WatchMask::ONLYDIR);

impl Watcher<'_> {
    fn add_watch(&mut self, dir: &Path, entry: Option<&str>) {
        match self.inotify.watches().add(dir, MASK) {
            Ok(wd) => {
                self.watches.insert(wd.clone(), entry.map(str::to_owned));
                self.paths.insert(wd, dir.to_path_buf());
            }
            Err(e) if e.raw_os_error() == Some(28) => {
                if !self.limit_warned {
                    log(
                        "inotify watch limit reached (fs.inotify.max_user_watches); some changes will only be seen by the periodic rescan",
                    );
                    self.limit_warned = true;
                }
            }
            Err(_) => {}
        }
    }

    /// Watch `dir` and every directory below it (not following symlinks).
    fn add_tree(&mut self, dir: &Path, entry: &str) {
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            self.add_watch(&d, Some(entry));
            if let Ok(rd) = std::fs::read_dir(&d) {
                for e in rd.flatten() {
                    if e.file_type().is_ok_and(|t| t.is_dir()) {
                        stack.push(e.path());
                    }
                }
            }
        }
    }

    /// (Re)build every watch from the current entries.
    fn setup(&mut self) {
        for wd in self.watches.keys().cloned().collect::<Vec<_>>() {
            let _ = self.inotify.watches().remove(wd);
        }
        self.watches.clear();
        self.paths.clear();
        self.add_watch(&self.cellar.root().join("entries"), None);
        let names = self.cellar.entry_names().unwrap_or_default();
        self.last.retain(|n, _| names.contains(n));
        for name in names {
            let Ok(def) = self.cellar.load_entry(&name) else {
                continue;
            };
            for r in &def.roots {
                let Ok(abs) = r.root_path().and_then(|p| p.resolve()) else {
                    continue;
                };
                if abs.is_dir() && !abs.is_symlink() {
                    self.add_tree(&abs, &name);
                } else {
                    // A file root, or a missing one: watch the closest
                    // existing parent for it to appear or change.
                    let parent =
                        crate::fsx::space::nearest_existing(abs.parent().unwrap_or(Path::new("/")));
                    self.add_watch(&parent, Some(&name));
                }
            }
        }
    }

    fn check(&mut self, name: &str) {
        let keys = self.cellar.cached_keys();
        let st: EntryStatus = match self.cellar.lock(false) {
            Ok(_l) => status::entry_status(self.cellar, name, keys.as_ref()),
            Err(_) => {
                // Busy: try again shortly.
                self.dirty
                    .insert(name.to_owned(), Instant::now() + DEBOUNCE);
                return;
            }
        };
        let before = self.last.insert(name.to_owned(), st.state);
        if before == Some(st.state) {
            return;
        }
        let changes: usize = st.roots.iter().map(|r| r.changes.len()).sum();
        log(&format!(
            "{name}: {}{}",
            st.state.label(),
            if changes > 0 {
                format!(" ({changes} change(s))")
            } else {
                String::new()
            }
        ));
        if let Some(e) = &st.error {
            log(&format!("{name}: {e}"));
        }
        // The first check after start only notifies about real drift.
        if self.notify
            && st.state.is_drift()
            && st.state != State::Error
            && st.state != State::Unsaved
        {
            notify(name, &st);
        }
    }

    fn handle_events(&mut self) -> Result<()> {
        let mut buf = vec![0u8; 64 * 1024];
        let events: Vec<(WatchDescriptor, EventMask, Option<std::ffi::OsString>)> =
            match self.inotify.read_events(&mut buf) {
                Ok(evs) => evs
                    .map(|e| (e.wd, e.mask, e.name.map(|n| n.to_os_string())))
                    .collect(),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(()),
                Err(e) => return Err(Error::msg("cannot read inotify events").with_source(e)),
            };
        let soon = Instant::now() + DEBOUNCE;
        for (wd, mask, name) in events {
            if mask.contains(EventMask::Q_OVERFLOW) {
                log("inotify queue overflowed; rescanning everything");
                for n in self.cellar.entry_names().unwrap_or_default() {
                    self.dirty.insert(n, soon);
                }
                continue;
            }
            let Some(owner) = self.watches.get(&wd).cloned() else {
                continue;
            };
            match owner {
                None => self.reload_at = Some(soon),
                Some(entry) => {
                    if mask.contains(EventMask::ISDIR)
                        && (mask.contains(EventMask::CREATE) || mask.contains(EventMask::MOVED_TO))
                        && let (Some(base), Some(n)) = (self.paths.get(&wd).cloned(), name)
                    {
                        self.add_tree(&base.join(n), &entry);
                    }
                    if mask.intersects(
                        EventMask::IGNORED | EventMask::DELETE_SELF | EventMask::MOVE_SELF,
                    ) {
                        // A watched directory went away or was swapped (a
                        // restore replaces roots atomically): rebuild.
                        self.watches.remove(&wd);
                        self.paths.remove(&wd);
                        self.reload_at = Some(soon);
                    }
                    self.dirty.insert(entry, soon);
                }
            }
        }
        Ok(())
    }
}

fn notify(entry: &str, st: &EntryStatus) {
    let body = match st.state {
        State::Modified => "Files changed since they were last saved.",
        State::Outdated => "The cellar has a newer version than the files on disk.",
        State::Conflict => "Both the files on disk and the cellar changed.",
        State::Missing => "The files are missing from disk.",
        State::Differs => "The files on disk differ from the cellar.",
        _ => "Needs attention.",
    };
    let entry = entry.to_owned();
    let state = st.state;
    std::thread::spawn(move || {
        let mut n = notify_rust::Notification::new();
        n.appname("cellar")
            .summary(&format!("cellar: {entry} — {}", state.label()))
            .body(body)
            .icon("drive-harddisk");
        if matches!(state, State::Modified | State::Differs | State::Conflict) {
            n.action("save", "Save");
        }
        if !matches!(state, State::Modified) {
            n.action("restore", "Restore");
        }
        n.action("ignore", "Ignore");
        match n.show() {
            Ok(handle) => handle.wait_for_action(|action| match action {
                "save" => run_self(&["save", &entry], &entry, "saved"),
                "restore" => run_self(&["restore", "--yes", &entry], &entry, "restored"),
                _ => {}
            }),
            Err(e) => log(&format!("cannot show a notification: {e}")),
        }
    });
}

/// Run an action by running cellar itself, and report the outcome.
fn run_self(args: &[&str], entry: &str, done: &str) {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("cellar"));
    let (summary, body) = match std::process::Command::new(exe)
        .args(args)
        .env("NO_COLOR", "1")
        .output()
    {
        Ok(o) if o.status.success() => (format!("cellar: {entry} {done}"), String::new()),
        Ok(o) => (
            format!("cellar: could not {} {entry}", args[0]),
            String::from_utf8_lossy(&o.stderr)
                .lines()
                .take(6)
                .collect::<Vec<_>>()
                .join("\n"),
        ),
        Err(e) => (
            format!("cellar: could not {} {entry}", args[0]),
            e.to_string(),
        ),
    };
    log(&format!("{summary} {body}"));
    let _ = notify_rust::Notification::new()
        .appname("cellar")
        .summary(&summary)
        .body(&body)
        .show();
}

pub fn run(cellar: &Cellar, interval: u64, notify: bool) -> Result<u8> {
    enable_hash_cache();
    let inotify = Inotify::init().ctx(|| "cannot initialise inotify".into())?;
    let mut w = Watcher {
        cellar,
        notify,
        inotify,
        watches: HashMap::new(),
        paths: HashMap::new(),
        last: BTreeMap::new(),
        dirty: BTreeMap::new(),
        reload_at: None,
        limit_warned: false,
    };
    w.setup();
    log(&format!(
        "watching {} directories for {}",
        w.watches.len(),
        cellar.root().display()
    ));
    let interval = Duration::from_secs(interval.max(10));
    let mut next_scan = Instant::now();
    loop {
        let now = Instant::now();
        if now >= next_scan {
            w.setup();
            for n in cellar.entry_names().unwrap_or_default() {
                w.check(&n);
            }
            next_scan = now + interval;
        }
        if w.reload_at.is_some_and(|t| t <= now) {
            w.reload_at = None;
            w.setup();
            for n in cellar.entry_names().unwrap_or_default() {
                w.dirty.insert(n, now);
            }
        }
        let due: Vec<String> = w
            .dirty
            .iter()
            .filter(|(_, t)| **t <= now)
            .map(|(n, _)| n.clone())
            .collect();
        for n in due {
            w.dirty.remove(&n);
            w.check(&n);
        }
        // Sleep until the next deadline or an event.
        let next = w
            .dirty
            .values()
            .copied()
            .chain(w.reload_at)
            .chain(std::iter::once(next_scan))
            .min()
            .unwrap_or(next_scan);
        let wait = next
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(50));
        let mut fds = [rustix::event::PollFd::new(
            &w.inotify,
            rustix::event::PollFlags::IN,
        )];
        let ts = rustix::event::Timespec {
            tv_sec: wait.as_secs() as i64,
            tv_nsec: i64::from(wait.subsec_nanos()),
        };
        match rustix::event::poll(&mut fds, Some(&ts)) {
            Ok(n) if n > 0 => w.handle_events()?,
            Ok(_) | Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(Error::msg("poll failed").with_source(std::io::Error::from(e))),
        }
    }
}
