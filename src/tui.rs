//! Interactive interface.
//!
//! A list of entries with their state on the left, details on the right
//! (paths, history, changes), and single-key actions. Every destructive
//! action shows what it will do and asks first. The operations are the same
//! ones the CLI uses.

use std::path::PathBuf;
use std::sync::mpsc;
use std::time::Duration;

use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Flex, Layout, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{
    Block, BorderType, Clear, List, ListItem, ListState, Paragraph, Tabs, Wrap,
};
use ratatui::{DefaultTerminal, Frame};

use age::secrecy::{ExposeSecret, SecretString};

use crate::cli::{Ctx, exit};
use crate::crypto::{Keys, keyring};
use crate::error::{Error, Kind, Result};
use crate::ops::diff::{Change, ChangeKind};
use crate::ops::history::VersionInfo;
use crate::ops::status::{EntryStatus, State};
use crate::ops::{history, restore, save, status, undo};
use crate::store::Cellar;
use crate::store::entry::{EntryDef, check_name};
use crate::units::human;
use crate::users;

pub(crate) fn run(ctx: &Ctx) -> Result<u8> {
    if !crate::cli::ui::interactive() {
        use clap::CommandFactory;
        let _ = crate::cli::Cli::command().print_help();
        return Ok(exit::OK);
    }
    let cellar = match ctx.open() {
        Ok(c) => Some(c),
        Err(e) if e.kind() == Kind::Usage && !ctx.dir.join("cellar.toml").exists() => None,
        Err(e) => return Err(e),
    };
    let mut app = App::new(cellar, ctx);
    let mut terminal = ratatui::init();
    let res = app.main_loop(&mut terminal);
    ratatui::restore();
    res.map(|()| exit::OK)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Paths,
    History,
    Changes,
}

impl Tab {
    const ALL: [Tab; 3] = [Tab::Paths, Tab::History, Tab::Changes];
    fn index(self) -> usize {
        Tab::ALL.iter().position(|t| *t == self).unwrap_or(0)
    }
    fn title(self) -> &'static str {
        match self {
            Tab::Paths => "Paths",
            Tab::History => "History",
            Tab::Changes => "Changes",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Focus {
    Entries,
    Detail,
}

/// Something to do once the user confirms (or unlocks).
#[derive(Debug, Clone)]
enum Action {
    Init,
    Save {
        entry: String,
    },
    Restore {
        entry: String,
        version: Option<String>,
    },
    RemoveEntry(String),
    RemoveRoot {
        entry: String,
        root: String,
    },
    Undo(String),
    Checkout {
        entry: String,
        version: String,
    },
    Add {
        entry: String,
        paths: Vec<PathBuf>,
        exclude: Vec<String>,
        encrypt: bool,
        force: bool,
    },
}

#[derive(Debug, Clone, Copy)]
enum InputKind {
    Add,
    Unlock,
    NewPassphrase,
}

#[derive(Debug, Clone)]
struct Field {
    label: &'static str,
    value: String,
    secret: bool,
    hint: &'static str,
}

#[derive(Debug)]
enum Dialog {
    Confirm {
        title: String,
        body: Vec<Line<'static>>,
        action: Action,
    },
    Message {
        title: String,
        body: Vec<Line<'static>>,
        error: bool,
    },
    Input {
        title: String,
        fields: Vec<Field>,
        focus: usize,
        kind: InputKind,
    },
    Help,
}

#[derive(Debug, Default)]
struct Row {
    name: String,
    def: Option<EntryDef>,
    status: Option<EntryStatus>,
    history: Option<Vec<VersionInfo>>,
}

struct App<'c> {
    ctx: &'c Ctx,
    cellar: Option<Cellar>,
    rows: Vec<Row>,
    list: ListState,
    tab: Tab,
    focus: Focus,
    detail: ListState,
    scroll: u16,
    dialog: Option<Dialog>,
    /// Action waiting for the key (after an unlock or a new passphrase).
    pending: Option<Action>,
    keys: Option<Keys>,
    message: Option<(String, bool)>,
    status_rx: Option<mpsc::Receiver<(u64, String, EntryStatus)>>,
    generation: u64,
    quit: bool,
}

fn state_style(s: Option<State>) -> (Color, &'static str) {
    match s {
        None => (Color::DarkGray, "…"),
        Some(State::InSync) => (Color::Green, "in sync"),
        Some(State::Modified) => (Color::Yellow, "modified here"),
        Some(State::Outdated) => (Color::Cyan, "cellar is newer"),
        Some(State::Differs) => (Color::Yellow, "differs"),
        Some(State::Conflict) => (Color::Red, "conflict"),
        Some(State::Missing) => (Color::Red, "missing"),
        Some(State::Error) => (Color::Red, "error"),
        Some(State::Unsaved) => (Color::DarkGray, "not saved"),
        Some(State::Locked) => (Color::DarkGray, "locked"),
    }
}

fn expand(input: &str) -> PathBuf {
    if let Some(rest) = input.strip_prefix("~/")
        && let Some(u) = users::user_by_name(&users::invoking_user())
    {
        return u.home.join(rest);
    }
    PathBuf::from(input)
}

fn change_lines(changes: &[Change], verbs: (&str, &str, &str), limit: usize) -> Vec<Line<'static>> {
    let mut out = Vec::new();
    for c in changes.iter().take(limit) {
        let (sym, color, verb) = match c.kind {
            ChangeKind::Added => ("+", Color::Green, verbs.0),
            ChangeKind::Removed => ("-", Color::Red, verbs.1),
            ChangeKind::Modified => ("~", Color::Yellow, verbs.2),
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
        out.push(Line::from(vec![
            Span::styled(format!("  {sym} "), Style::new().fg(color).bold()),
            Span::raw(format!("{}{slash}", c.path)),
            Span::styled(format!("  {verb}{what}"), Style::new().dark_gray()),
        ]));
    }
    if changes.len() > limit {
        out.push(Line::from(format!("  … and {} more", changes.len() - limit)).dark_gray());
    }
    out
}

impl<'c> App<'c> {
    fn new(cellar: Option<Cellar>, ctx: &'c Ctx) -> Self {
        let mut app = App {
            ctx,
            keys: None,
            cellar,
            rows: Vec::new(),
            list: ListState::default(),
            tab: Tab::Paths,
            focus: Focus::Entries,
            detail: ListState::default(),
            scroll: 0,
            dialog: None,
            pending: None,
            message: None,
            status_rx: None,
            generation: 0,
            quit: false,
        };
        match &app.cellar {
            None => {
                app.dialog = Some(Dialog::Confirm {
                    title: "No cellar yet".into(),
                    body: vec![
                        Line::from(format!("There is no cellar at {}.", ctx.dir.display())),
                        Line::from(""),
                        Line::from("Create an empty one there?"),
                    ],
                    action: Action::Init,
                });
            }
            Some(c) => {
                app.keys = match &ctx.key_file {
                    Some(f) => c.keystore().unlock_with_key_file(f).ok(),
                    None => c.cached_keys(),
                };
                app.reload();
            }
        }
        app
    }

    // ── data ────────────────────────────────────────────────────────────────

    fn reload(&mut self) {
        let Some(cellar) = &self.cellar else {
            return;
        };
        let selected = self.selected_name();
        self.rows = cellar
            .entry_names()
            .unwrap_or_default()
            .into_iter()
            .map(|name| Row {
                def: cellar.load_entry(&name).ok(),
                name,
                ..Row::default()
            })
            .collect();
        let idx = selected
            .and_then(|s| self.rows.iter().position(|r| r.name == s))
            .unwrap_or(0);
        self.list.select(if self.rows.is_empty() {
            None
        } else {
            Some(idx)
        });
        self.detail.select(Some(0));
        self.refresh_status();
    }

    fn refresh_status(&mut self) {
        let Some(cellar) = self.cellar.clone() else {
            return;
        };
        self.generation += 1;
        let generation = self.generation;
        let names: Vec<String> = self.rows.iter().map(|r| r.name.clone()).collect();
        let keys = self.keys.clone();
        let (tx, rx) = mpsc::channel();
        self.status_rx = Some(rx);
        for r in &mut self.rows {
            r.status = None;
            r.history = None;
        }
        std::thread::spawn(move || {
            for n in names {
                let st = match cellar.lock(false) {
                    Ok(_l) => status::entry_status(&cellar, &n, keys.as_ref()),
                    Err(e) => {
                        let mut s = status::entry_status(&cellar, &n, None);
                        s.state = State::Error;
                        s.error = Some(e.to_string());
                        s
                    }
                };
                if tx.send((generation, n, st)).is_err() {
                    return;
                }
            }
        });
    }

    fn poll_status(&mut self) {
        let Some(rx) = &self.status_rx else {
            return;
        };
        while let Ok((g, name, st)) = rx.try_recv() {
            if g != self.generation {
                continue;
            }
            if let Some(r) = self.rows.iter_mut().find(|r| r.name == name) {
                r.status = Some(st);
            }
        }
    }

    fn selected(&self) -> Option<&Row> {
        self.list.selected().and_then(|i| self.rows.get(i))
    }

    fn selected_name(&self) -> Option<String> {
        self.selected().map(|r| r.name.clone())
    }

    fn ensure_history(&mut self) {
        let Some(cellar) = &self.cellar else {
            return;
        };
        if let Some(i) = self.list.selected()
            && let Some(r) = self.rows.get_mut(i)
            && r.history.is_none()
        {
            r.history = history::list(cellar, &r.name).ok();
        }
    }

    fn info(&mut self, msg: impl Into<String>) {
        self.message = Some((msg.into(), false));
    }

    fn fail(&mut self, title: &str, e: &Error) {
        let mut body = vec![Line::from(e.to_string())];
        if let Some(h) = e.hint() {
            body.push(Line::from(""));
            body.push(Line::from(format!("hint: {h}")).dark_gray());
        }
        self.dialog = Some(Dialog::Message {
            title: title.into(),
            body,
            error: true,
        });
    }

    /// The key, or ask for it (remembering what to do next).
    fn need_keys(&mut self, then: Action) -> Option<Keys> {
        if let Some(k) = &self.keys {
            return Some(k.clone());
        }
        let Some(cellar) = &self.cellar else {
            return None;
        };
        if let Some(k) = cellar.cached_keys() {
            self.keys = Some(k.clone());
            return Some(k);
        }
        self.pending = Some(then);
        if cellar.keystore().exists() {
            self.open_unlock();
        } else {
            self.dialog = Some(Dialog::Input {
                title: "Choose a passphrase for encrypted entries".into(),
                fields: vec![
                    Field {
                        label: "Passphrase",
                        value: String::new(),
                        secret: true,
                        hint: "at least 8 characters",
                    },
                    Field {
                        label: "Repeat",
                        value: String::new(),
                        secret: true,
                        hint: "without it (or a key file) encrypted entries cannot be recovered",
                    },
                ],
                focus: 0,
                kind: InputKind::NewPassphrase,
            });
        }
        None
    }

    fn open_unlock(&mut self) {
        self.dialog = Some(Dialog::Input {
            title: "Unlock the cellar".into(),
            fields: vec![Field {
                label: "Passphrase",
                value: String::new(),
                secret: true,
                hint: "kept in the kernel keyring for 15 minutes",
            }],
            focus: 0,
            kind: InputKind::Unlock,
        });
    }

    // ── actions ─────────────────────────────────────────────────────────────

    fn start_save(&mut self, entry: String, force: bool) {
        let Some(cellar) = self.cellar.clone() else {
            return;
        };
        let res = (|| -> Result<Option<Dialog>> {
            let _l = cellar.lock(false)?;
            let def = cellar.load_entry(&entry)?;
            let pf = save::preflight(&cellar, &def)?;
            Ok(self.preflight_dialog(
                &pf,
                def.encrypted,
                force,
                Action::Save {
                    entry: entry.clone(),
                },
            ))
        })();
        match res {
            Ok(Some(d)) => self.dialog = Some(d),
            Ok(None) => self.perform(Action::Save { entry }),
            Err(e) => self.fail("Cannot save", &e),
        }
    }

    /// A dialog when the preflight needs attention, `None` when it is clean.
    fn preflight_dialog(
        &self,
        pf: &save::Preflight,
        encrypted: bool,
        force: bool,
        forced: Action,
    ) -> Option<Dialog> {
        if !pf.blockers.is_empty() {
            let mut body: Vec<Line<'static>> = pf
                .blockers
                .iter()
                .map(|b| Line::from(b.clone()).red())
                .collect();
            body.extend(pf.warnings.iter().map(|w| Line::from(w.clone()).yellow()));
            return Some(Dialog::Message {
                title: "Cannot save".into(),
                body,
                error: true,
            });
        }
        let secrets = !encrypted && !pf.secrets.is_empty();
        if force || (pf.forceable.is_empty() && !secrets) {
            return None;
        }
        let mut body = Vec::new();
        for f in &pf.forceable {
            body.push(Line::from(f.clone()).yellow());
        }
        if secrets {
            body.push(
                Line::from("These look like secrets, and this entry is not encrypted:").yellow(),
            );
            for (p, why) in pf.secrets.iter().take(10) {
                body.push(Line::from(format!("  {p}  ({why})")));
            }
            body.push(Line::from(""));
            body.push(
                Line::from("Consider encrypting the entry (cellar set <entry> --encrypt).")
                    .dark_gray(),
            );
        }
        for w in &pf.warnings {
            body.push(Line::from(w.clone()).dark_gray());
        }
        body.push(Line::from(""));
        body.push(Line::from("Save anyway?"));
        Some(Dialog::Confirm {
            title: "Check before saving".into(),
            body,
            action: forced,
        })
    }

    fn start_restore(&mut self, entry: String, version: Option<String>) {
        let Some(cellar) = self.cellar.clone() else {
            return;
        };
        let encrypted = cellar
            .load_entry(&entry)
            .map(|d| d.encrypted)
            .unwrap_or(false);
        let keys = if encrypted {
            match self.need_keys(Action::Restore {
                entry: entry.clone(),
                version: version.clone(),
            }) {
                Some(k) => Some(k),
                None => return,
            }
        } else {
            None
        };
        let res = (|| {
            let _l = cellar.lock(false)?;
            restore::plan(&cellar, &entry, version.as_deref(), None, keys.as_ref())
        })();
        let plan = match res {
            Ok(p) => p,
            Err(e) => return self.fail("Cannot restore", &e),
        };
        let mut body: Vec<Line<'static>> = vec![Line::from(vec![
            Span::raw("Version "),
            Span::raw(plan.snapshot.when()).bold(),
            Span::raw(format!(", {} mode", plan.mode.as_str())).dark_gray(),
        ])];
        for r in &plan.roots {
            body.push(Line::from(""));
            body.push(Line::from(r.path.clone()).bold());
            if r.changes.is_empty() {
                body.push(Line::from("  already matches").dark_gray());
            } else {
                body.extend(change_lines(
                    &r.changes,
                    ("create", "delete (kept in undo)", "overwrite"),
                    12,
                ));
            }
        }
        for w in &plan.warnings {
            body.push(Line::from(w.clone()).yellow());
        }
        if !plan.blockers.is_empty() {
            body.extend(plan.blockers.iter().map(|b| Line::from(b.clone()).red()));
            self.dialog = Some(Dialog::Message {
                title: format!("Cannot restore {entry}"),
                body,
                error: true,
            });
            return;
        }
        if !plan.has_changes() {
            self.info(format!("{entry} already matches the cellar"));
            return;
        }
        body.push(Line::from(""));
        body.push(Line::from("Everything replaced is kept for `undo` (u)."));
        self.dialog = Some(Dialog::Confirm {
            title: format!("Restore {entry}?"),
            body,
            action: Action::Restore { entry, version },
        });
    }

    fn start_undo(&mut self) {
        let Some(cellar) = self.cellar.clone() else {
            return;
        };
        let res = (|| -> Result<Option<undo::UndoRecord>> {
            let _l = cellar.lock(false)?;
            match undo::latest(&cellar)? {
                Some(id) => Ok(Some(undo::load(&cellar, &id)?)),
                None => Ok(None),
            }
        })();
        match res {
            Ok(None) => self.info("there is nothing to undo"),
            Ok(Some(rec)) => {
                let mut body = vec![
                    Line::from(format!("Put back what {} looked like before", rec.entry)),
                    Line::from(format!("{} was restored:", rec.restored)),
                    Line::from(""),
                ];
                if let Some(t) = &rec.tree {
                    body.extend(t.roots.iter().map(|r| Line::from(format!("  {}", r.path))));
                }
                body.extend(
                    rec.absent
                        .iter()
                        .map(|a| Line::from(format!("  {a} (will be removed)"))),
                );
                body.push(Line::from(""));
                body.push(Line::from("This undo can itself be undone.").dark_gray());
                self.dialog = Some(Dialog::Confirm {
                    title: "Undo the last restore?".into(),
                    body,
                    action: Action::Undo(rec.id),
                });
            }
            Err(e) => self.fail("Cannot undo", &e),
        }
    }

    fn perform(&mut self, action: Action) {
        let Some(cellar) = self.cellar.clone() else {
            if let Action::Init = action {
                match Cellar::init(&self.ctx.dir) {
                    Ok(c) => {
                        self.cellar = Some(c);
                        self.info("created an empty cellar; press a to add an entry");
                        self.reload();
                    }
                    Err(e) => self.fail("Cannot create the cellar", &e),
                }
            }
            return;
        };
        let needs_key = |entry: &str| {
            cellar
                .load_entry(entry)
                .map(|d| d.encrypted)
                .unwrap_or(false)
        };
        let keys = match &action {
            Action::Save { entry, .. } | Action::RemoveRoot { entry, .. } if needs_key(entry) => {
                match self.need_keys(action.clone()) {
                    Some(k) => Some(k),
                    None => return,
                }
            }
            Action::Restore { entry, .. } if needs_key(entry) => {
                match self.need_keys(action.clone()) {
                    Some(k) => Some(k),
                    None => return,
                }
            }
            Action::Add { encrypt: true, .. } => match self.need_keys(action.clone()) {
                Some(k) => Some(k),
                None => return,
            },
            Action::Undo(id) => {
                let enc = undo::load(&cellar, id)
                    .map(|r| r.encrypted)
                    .unwrap_or(false);
                if enc {
                    match self.need_keys(action.clone()) {
                        Some(k) => Some(k),
                        None => return,
                    }
                } else {
                    None
                }
            }
            _ => None,
        };
        let res: Result<String> = (|| {
            let _l = cellar.lock(true)?;
            match &action {
                Action::Init => Ok(String::new()),
                Action::Save { entry, .. } => {
                    let def = cellar.load_entry(entry)?;
                    let r = save::execute(&cellar, entry, def, keys.as_ref(), Vec::new())?;
                    Ok(match r.snapshot {
                        Some(_) => {
                            format!("{entry}: saved {} file(s), {}", r.files, human(r.bytes))
                        }
                        None => format!("{entry}: unchanged, nothing to save"),
                    })
                }
                Action::Restore { entry, version } => {
                    let plan =
                        restore::plan(&cellar, entry, version.as_deref(), None, keys.as_ref())?;
                    let r = restore::execute(&cellar, &plan, keys.as_ref())?;
                    let mut m = format!("{entry}: restored");
                    if let Some(w) = r.warnings.first() {
                        m.push_str(&format!(" (warning: {w})"));
                    }
                    Ok(m)
                }
                Action::RemoveEntry(entry) => {
                    save::remove_entry(&cellar, entry)?;
                    Ok(format!(
                        "{entry} removed from the cellar (live files untouched)"
                    ))
                }
                Action::RemoveRoot { entry, root } => {
                    save::remove_roots(&cellar, entry, &[PathBuf::from(root)], keys.as_ref())?;
                    Ok(format!(
                        "{root} removed from {entry} (live files untouched)"
                    ))
                }
                Action::Undo(id) => {
                    let r = undo::apply(&cellar, id, keys.as_ref())?;
                    Ok(format!("undone ({}); press u again to redo", r.entry))
                }
                Action::Checkout { entry, version } => {
                    history::checkout(&cellar, entry, version)?;
                    Ok(format!(
                        "{entry}: that version is now current; press r to apply it to disk"
                    ))
                }
                Action::Add {
                    entry,
                    paths,
                    exclude,
                    encrypt,
                    force,
                } => {
                    let base = if cellar.has_entry(entry) {
                        cellar.load_entry(entry)?
                    } else {
                        EntryDef::new(cellar.settings.restore.mode, *encrypt, String::new())
                    };
                    let (def, _notes) = save::add_roots(&cellar, base, paths, exclude)?;
                    let pf = save::preflight(&cellar, &def)?;
                    if !pf.can_proceed(*force) {
                        return Err(Error::new(Kind::Cancelled, "needs confirmation"));
                    }
                    let r = save::execute(&cellar, entry, def, keys.as_ref(), Vec::new())?;
                    Ok(format!(
                        "{entry}: saved {} file(s), {}",
                        r.files,
                        human(r.bytes)
                    ))
                }
            }
        })();
        match res {
            Ok(msg) => {
                self.info(msg);
                self.reload();
            }
            Err(e) if e.kind() == Kind::Cancelled => {
                // Add needs a confirmation: show the preflight.
                if let Action::Add {
                    entry,
                    paths,
                    exclude,
                    encrypt,
                    ..
                } = &action
                {
                    let dlg = (|| -> Result<Option<Dialog>> {
                        let base = if cellar.has_entry(entry) {
                            cellar.load_entry(entry)?
                        } else {
                            EntryDef::new(cellar.settings.restore.mode, *encrypt, String::new())
                        };
                        let (def, _) = save::add_roots(&cellar, base, paths, exclude)?;
                        let pf = save::preflight(&cellar, &def)?;
                        Ok(self.preflight_dialog(
                            &pf,
                            *encrypt,
                            false,
                            Action::Add {
                                entry: entry.clone(),
                                paths: paths.clone(),
                                exclude: exclude.clone(),
                                encrypt: *encrypt,
                                force: true,
                            },
                        ))
                    })();
                    match dlg {
                        Ok(Some(d)) => self.dialog = Some(d),
                        Ok(None) => {}
                        Err(e) => self.fail("Cannot add", &e),
                    }
                }
            }
            Err(e) => self.fail("Something went wrong", &e),
        }
    }

    fn submit_input(&mut self, kind: InputKind, fields: Vec<Field>) {
        match kind {
            InputKind::Add => {
                let entry = fields[0].value.trim().to_owned();
                if let Err(e) = check_name(&entry) {
                    return self.fail("Invalid name", &e);
                }
                let paths: Vec<PathBuf> = fields[1].value.split_whitespace().map(expand).collect();
                if paths.is_empty() {
                    return self.fail("Nothing to add", &Error::usage("give at least one path"));
                }
                let exclude: Vec<String> = fields[2]
                    .value
                    .split_whitespace()
                    .map(str::to_owned)
                    .collect();
                let encrypt = matches!(fields[3].value.trim(), "y" | "yes" | "Y");
                self.perform(Action::Add {
                    entry,
                    paths,
                    exclude,
                    encrypt,
                    force: false,
                });
            }
            InputKind::Unlock => {
                let Some(cellar) = &self.cellar else { return };
                let p = SecretString::from(fields[0].value.clone());
                match cellar.keystore().unlock_with_passphrase(&p) {
                    Ok(k) => {
                        if let Err(e) = keyring::store(&k, 900) {
                            self.info(format!("unlocked for this session only ({e})"));
                        } else {
                            self.info("unlocked for 15 minutes");
                        }
                        self.keys = Some(k);
                        self.refresh_status();
                        if let Some(a) = self.pending.take() {
                            self.resume(a);
                        }
                    }
                    Err(e) => self.fail("Cannot unlock", &e),
                }
            }
            InputKind::NewPassphrase => {
                let Some(cellar) = self.cellar.clone() else {
                    return;
                };
                let a = SecretString::from(fields[0].value.clone());
                if a.expose_secret() != fields[1].value {
                    return self.fail(
                        "Passphrases differ",
                        &Error::usage("the two passphrases do not match"),
                    );
                }
                match cellar
                    .lock(true)
                    .and_then(|_l| cellar.keystore().create(cellar.tmp(), &a, cellar.owner()))
                {
                    Ok(k) => {
                        let _ = keyring::store(&k, 900);
                        self.keys = Some(k);
                        if let Some(a) = self.pending.take() {
                            self.resume(a);
                        }
                    }
                    Err(e) => self.fail("Cannot set up encryption", &e),
                }
            }
        }
    }

    /// Continue an action interrupted by an unlock.
    fn resume(&mut self, a: Action) {
        match a {
            Action::Restore { entry, version } => self.start_restore(entry, version),
            other => self.perform(other),
        }
    }

    // ── input ───────────────────────────────────────────────────────────────

    fn on_key(&mut self, k: KeyEvent) {
        if k.modifiers.contains(KeyModifiers::CONTROL) && k.code == KeyCode::Char('c') {
            self.quit = true;
            return;
        }
        if let Some(d) = self.dialog.take() {
            self.on_dialog_key(d, k);
            return;
        }
        let entry = self.selected_name();
        match k.code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Esc if self.focus == Focus::Detail => self.focus = Focus::Entries,
            KeyCode::Esc => self.quit = true,
            KeyCode::Char('?') | KeyCode::F(1) => self.dialog = Some(Dialog::Help),
            KeyCode::Up | KeyCode::Char('k') => self.move_cursor(-1),
            KeyCode::Down | KeyCode::Char('j') => self.move_cursor(1),
            KeyCode::Enter | KeyCode::Right | KeyCode::Char('l')
                if self.focus == Focus::Entries =>
            {
                self.focus = Focus::Detail;
                self.detail.select(Some(0));
            }
            KeyCode::Left | KeyCode::Char('h') => self.focus = Focus::Entries,
            KeyCode::Tab => self.set_tab(Tab::ALL[(self.tab.index() + 1) % 3]),
            KeyCode::BackTab => self.set_tab(Tab::ALL[(self.tab.index() + 2) % 3]),
            KeyCode::Char('1') => self.set_tab(Tab::Paths),
            KeyCode::Char('2') => self.set_tab(Tab::History),
            KeyCode::Char('3') => self.set_tab(Tab::Changes),
            KeyCode::Char('R') | KeyCode::F(5) => {
                self.reload();
                self.info("refreshed");
            }
            KeyCode::Char('a') => {
                self.dialog = Some(Dialog::Input {
                    title: "Add to the cellar".into(),
                    fields: vec![
                        Field {
                            label: "Entry",
                            value: entry.clone().unwrap_or_default(),
                            secret: false,
                            hint: "existing name to add to it, or a new one (a-z 0-9 - _)",
                        },
                        Field {
                            label: "Paths",
                            value: String::new(),
                            secret: false,
                            hint: "files or directories, separated by spaces; ~/ works",
                        },
                        Field {
                            label: "Exclude",
                            value: String::new(),
                            secret: false,
                            hint: "gitignore patterns, e.g. *.log /cache/ (optional)",
                        },
                        Field {
                            label: "Encrypt",
                            value: "n".into(),
                            secret: false,
                            hint: "y or n (new entries only)",
                        },
                    ],
                    focus: if entry.is_some() { 1 } else { 0 },
                    kind: InputKind::Add,
                });
            }
            KeyCode::Char('u') => self.start_undo(),
            KeyCode::Char('U') => {
                if self.cellar.as_ref().is_some_and(|c| c.keystore().exists()) {
                    self.open_unlock();
                } else {
                    self.info("no encrypted entries in this cellar");
                }
            }
            KeyCode::Char('L') => {
                if let Some(c) = &self.cellar
                    && let Ok(id) = c.keystore().key_id()
                {
                    keyring::forget(&id);
                }
                self.keys = None;
                self.refresh_status();
                self.info("locked");
            }
            _ => {}
        }
        let Some(entry) = entry else {
            return;
        };
        match k.code {
            KeyCode::Char('s') => self.start_save(entry, false),
            KeyCode::Char('r') => {
                let version = if self.tab == Tab::History && self.focus == Focus::Detail {
                    self.selected_version()
                } else {
                    None
                };
                self.start_restore(entry, version);
            }
            KeyCode::Char('c') if self.tab == Tab::History && self.focus == Focus::Detail => {
                if let Some(v) = self.selected_version() {
                    self.dialog = Some(Dialog::Confirm {
                        title: "Make this version current?".into(),
                        body: vec![
                            Line::from(format!("{entry}: version {} becomes the current one", v)),
                            Line::from("(as a new version; nothing is lost and the files on disk do not change)").dark_gray(),
                        ],
                        action: Action::Checkout { entry, version: v },
                    });
                } else {
                    self.info("that is already the current version");
                }
            }
            KeyCode::Char('x') if self.tab == Tab::Paths && self.focus == Focus::Detail => {
                let root = self
                    .selected()
                    .and_then(|r| r.def.as_ref())
                    .and_then(|d| d.roots.get(self.detail.selected().unwrap_or(0)))
                    .map(|r| r.path.clone());
                if let Some(root) = root {
                    self.dialog = Some(Dialog::Confirm {
                        title: format!("Remove a path from {entry}?"),
                        body: vec![
                            Line::from(root.clone()).bold(),
                            Line::from(""),
                            Line::from(
                                "Only the cellar's copy is removed; the file on disk stays.",
                            )
                            .dark_gray(),
                        ],
                        action: Action::RemoveRoot { entry, root },
                    });
                }
            }
            KeyCode::Char('d') | KeyCode::Delete => {
                let versions = self
                    .selected()
                    .and_then(|r| r.def.as_ref())
                    .map_or(0, |d| d.versions.len());
                self.dialog = Some(Dialog::Confirm {
                    title: format!("Remove {entry} from the cellar?"),
                    body: vec![
                        Line::from(format!(
                            "Its {versions} version(s) are deleted from the cellar."
                        )),
                        Line::from("The files on disk are not touched.").dark_gray(),
                    ],
                    action: Action::RemoveEntry(entry),
                });
            }
            _ => {}
        }
    }

    fn selected_version(&mut self) -> Option<String> {
        self.ensure_history();
        let h = self.selected()?.history.as_ref()?;
        let v = h.get(self.detail.selected().unwrap_or(0))?;
        (!v.current).then(|| v.id.to_string())
    }

    fn set_tab(&mut self, t: Tab) {
        self.tab = t;
        self.detail.select(Some(0));
        self.scroll = 0;
        if t == Tab::History {
            self.ensure_history();
        }
    }

    fn move_cursor(&mut self, d: i32) {
        if self.focus == Focus::Entries {
            if self.rows.is_empty() {
                return;
            }
            let n = self.rows.len() as i32;
            let i = (self.list.selected().unwrap_or(0) as i32 + d).rem_euclid(n);
            self.list.select(Some(i as usize));
            self.detail.select(Some(0));
            self.scroll = 0;
            if self.tab == Tab::History {
                self.ensure_history();
            }
            return;
        }
        match self.tab {
            Tab::Changes => self.scroll = (i32::from(self.scroll) + d).max(0) as u16,
            Tab::Paths | Tab::History => {
                let n = match self.tab {
                    Tab::Paths => self
                        .selected()
                        .and_then(|r| r.def.as_ref())
                        .map_or(0, |d| d.roots.len()),
                    _ => self
                        .selected()
                        .and_then(|r| r.history.as_ref())
                        .map_or(0, Vec::len),
                } as i32;
                if n > 0 {
                    let i = (self.detail.selected().unwrap_or(0) as i32 + d).clamp(0, n - 1);
                    self.detail.select(Some(i as usize));
                }
            }
        }
    }

    fn on_dialog_key(&mut self, d: Dialog, k: KeyEvent) {
        match d {
            Dialog::Help | Dialog::Message { .. } => {}
            Dialog::Confirm {
                title,
                body,
                action,
            } => match k.code {
                KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => self.perform(action),
                KeyCode::Char('n') | KeyCode::Esc | KeyCode::Char('q') => {
                    if matches!(action, Action::Init) {
                        self.quit = true;
                    }
                }
                _ => {
                    self.dialog = Some(Dialog::Confirm {
                        title,
                        body,
                        action,
                    })
                }
            },
            Dialog::Input {
                title,
                mut fields,
                mut focus,
                kind,
            } => {
                match k.code {
                    KeyCode::Esc => {
                        self.pending = None;
                        return;
                    }
                    KeyCode::Enter if focus + 1 >= fields.len() => {
                        self.submit_input(kind, fields);
                        return;
                    }
                    KeyCode::Enter | KeyCode::Tab | KeyCode::Down => {
                        focus = (focus + 1) % fields.len()
                    }
                    KeyCode::BackTab | KeyCode::Up => {
                        focus = (focus + fields.len() - 1) % fields.len()
                    }
                    KeyCode::Backspace => {
                        fields[focus].value.pop();
                    }
                    KeyCode::Char(c) => fields[focus].value.push(c),
                    _ => {}
                }
                self.dialog = Some(Dialog::Input {
                    title,
                    fields,
                    focus,
                    kind,
                });
            }
        }
    }

    // ── drawing ─────────────────────────────────────────────────────────────

    fn draw(&mut self, f: &mut Frame) {
        let [top, main, keys, msg] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Min(5),
            Constraint::Length(1),
            Constraint::Length(1),
        ])
        .areas(f.area());

        let lock = match &self.cellar {
            Some(c) if c.keystore().exists() => {
                if self.keys.is_some() {
                    "  🔓 unlocked"
                } else {
                    "  🔒 locked"
                }
            }
            _ => "",
        };
        f.render_widget(
            Line::from(vec![
                Span::raw(" cellar ").bold().reversed(),
                Span::raw(format!("  {}", self.ctx.dir.display())).dark_gray(),
                Span::raw(lock),
            ]),
            top,
        );

        let [left, right] =
            Layout::horizontal([Constraint::Percentage(34), Constraint::Percentage(66)])
                .areas(main);
        self.draw_entries(f, left);
        self.draw_detail(f, right);

        let hints: &[(&str, &str)] = match (self.focus, self.tab) {
            (Focus::Detail, Tab::History) => &[
                ("↑↓", "version"),
                ("r", "restore it"),
                ("c", "make current"),
                ("Esc", "back"),
            ],
            (Focus::Detail, Tab::Paths) => &[("↑↓", "path"), ("x", "remove path"), ("Esc", "back")],
            _ => &[
                ("s", "save"),
                ("r", "restore"),
                ("a", "add"),
                ("d", "delete"),
                ("u", "undo"),
                ("Tab", "view"),
                ("?", "help"),
                ("q", "quit"),
            ],
        };
        let mut spans = Vec::new();
        for (key, what) in hints {
            spans.push(Span::raw(format!(" {key} ")).bold().reversed());
            spans.push(Span::raw(format!(" {what}  ")));
        }
        f.render_widget(Line::from(spans), keys);
        if let Some((m, err)) = &self.message {
            let style = if *err {
                Style::new().red()
            } else {
                Style::new().green()
            };
            f.render_widget(Line::from(format!(" {m}")).style(style), msg);
        }

        if let Some(d) = &self.dialog {
            draw_dialog(f, d);
        }
    }

    fn draw_entries(&mut self, f: &mut Frame, area: Rect) {
        let border = if self.focus == Focus::Entries {
            Color::Cyan
        } else {
            Color::DarkGray
        };
        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(Style::new().fg(border))
            .title(" Entries ");
        if self.rows.is_empty() {
            let p = Paragraph::new(vec![
                Line::from(""),
                Line::from(" The cellar is empty."),
                Line::from(""),
                Line::from(" Press a to add something.").dark_gray(),
            ])
            .block(block);
            f.render_widget(p, area);
            return;
        }
        let width = area.width.saturating_sub(4) as usize;
        let items: Vec<ListItem> = self
            .rows
            .iter()
            .map(|r| {
                let (color, label) = state_style(r.status.as_ref().map(|s| s.state));
                let lock = if r.def.as_ref().is_some_and(|d| d.encrypted) {
                    "🔒"
                } else {
                    ""
                };
                let left = format!("{} {}", r.name, lock);
                let pad = width.saturating_sub(left.chars().count() + label.len() + 3);
                ListItem::new(Line::from(vec![
                    Span::styled("● ", Style::new().fg(color)),
                    Span::raw(left),
                    Span::raw(" ".repeat(pad)),
                    Span::styled(label, Style::new().fg(color)),
                ]))
            })
            .collect();
        let list = List::new(items)
            .block(block)
            .highlight_style(Style::new().add_modifier(Modifier::REVERSED));
        f.render_stateful_widget(list, area, &mut self.list);
    }

    fn draw_detail(&mut self, f: &mut Frame, area: Rect) {
        let border = if self.focus == Focus::Detail {
            Color::Cyan
        } else {
            Color::DarkGray
        };
        let Some(row) = self.selected() else {
            f.render_widget(
                Block::bordered()
                    .border_type(BorderType::Rounded)
                    .border_style(Style::new().fg(border)),
                area,
            );
            return;
        };
        let name = row.name.clone();
        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(Style::new().fg(border))
            .title(format!(" {name} "));
        let inner = block.inner(area);
        f.render_widget(block, area);
        let [summary, tabs, body] = Layout::vertical([
            Constraint::Length(2),
            Constraint::Length(1),
            Constraint::Min(1),
        ])
        .areas(inner);

        let (color, label) = state_style(row.status.as_ref().map(|s| s.state));
        let mut sum = vec![Line::from(vec![
            Span::styled("● ", Style::new().fg(color)),
            Span::styled(label, Style::new().fg(color).bold()),
        ])];
        if let Some(d) = &row.def {
            let mut parts = vec![
                d.mode.as_str().to_owned(),
                format!("{} version(s)", d.versions.len()),
            ];
            if d.encrypted {
                parts.push("encrypted".into());
            }
            if let Some(c) = d.current() {
                parts.push(format!("last saved {}", c.when()));
            }
            if !d.description.is_empty() {
                parts.insert(0, d.description.clone());
            }
            sum.push(Line::from(parts.join(" · ")).dark_gray());
        }
        f.render_widget(Paragraph::new(sum), summary);
        f.render_widget(
            Tabs::new(Tab::ALL.iter().map(|t| t.title()))
                .select(self.tab.index())
                .highlight_style(Style::new().bold().fg(Color::Cyan))
                .divider(" "),
            tabs,
        );

        let me = users::invoking_user();
        match self.tab {
            Tab::Paths => {
                let items: Vec<ListItem> = row
                    .def
                    .as_ref()
                    .map(|d| {
                        d.roots
                            .iter()
                            .map(|r| {
                                let shown = r
                                    .root_path()
                                    .map(|p| p.display_for(&me))
                                    .unwrap_or_else(|_| r.path.clone());
                                let mut lines = vec![Line::from(shown)];
                                if !r.exclude.is_empty() {
                                    lines.push(
                                        Line::from(format!("  excluding {}", r.exclude.join(", ")))
                                            .dark_gray(),
                                    );
                                }
                                ListItem::new(lines)
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let mut list = List::new(items);
                if self.focus == Focus::Detail {
                    list = list.highlight_style(Style::new().reversed());
                }
                f.render_stateful_widget(list, body, &mut self.detail);
            }
            Tab::History => {
                let items: Vec<ListItem> = match &row.history {
                    None => vec![ListItem::new("loading…")],
                    Some(h) if h.is_empty() => vec![ListItem::new("never saved")],
                    Some(h) => h
                        .iter()
                        .map(|v| {
                            let mut tags = Vec::new();
                            if v.current {
                                tags.push("current");
                            }
                            if v.synced_here {
                                tags.push("on disk here");
                            }
                            let size = match (v.files, v.bytes) {
                                (Some(f), Some(b)) => format!("{f} files, {}", human(b)),
                                _ => String::new(),
                            };
                            ListItem::new(Line::from(vec![
                                Span::raw(v.when.clone()),
                                Span::raw(format!("  {}@{}  {size}", v.user, v.host)).dark_gray(),
                                Span::raw(if tags.is_empty() {
                                    String::new()
                                } else {
                                    format!("  [{}]", tags.join(", "))
                                })
                                .cyan(),
                            ]))
                        })
                        .collect(),
                };
                let mut list = List::new(items);
                if self.focus == Focus::Detail {
                    list = list.highlight_style(Style::new().reversed());
                }
                f.render_stateful_widget(list, body, &mut self.detail);
                if !self
                    .cellar
                    .as_ref()
                    .is_some_and(|c| c.settings.history.enabled)
                {
                    let note = Rect {
                        y: body.y + body.height.saturating_sub(1),
                        height: 1,
                        ..body
                    };
                    f.render_widget(
                        Line::from(
                            "history is off in cellar.toml: only the current version is kept",
                        )
                        .dark_gray(),
                        note,
                    );
                }
            }
            Tab::Changes => {
                let mut lines: Vec<Line<'static>> = Vec::new();
                match &row.status {
                    None => lines.push(Line::from("checking…").dark_gray()),
                    Some(s) => {
                        if let Some(e) = &s.error {
                            lines.push(Line::from(e.clone()).red());
                        }
                        if s.state == State::Locked {
                            lines.push(
                                Line::from("Encrypted and locked: press U to unlock.").dark_gray(),
                            );
                        }
                        for r in &s.roots {
                            lines.push(Line::from(r.path.clone()).bold());
                            if r.changes.is_empty() {
                                lines.push(Line::from("  same as the cellar").dark_gray());
                            } else {
                                lines.extend(change_lines(
                                    &r.changes,
                                    ("new on disk", "deleted on disk", "changed on disk"),
                                    500,
                                ));
                            }
                        }
                        let hint = match s.state {
                            State::Modified | State::Differs | State::Conflict => {
                                "s keeps what is on disk · r brings back the cellar's version"
                            }
                            State::Outdated | State::Missing => {
                                "r brings the cellar's version to disk"
                            }
                            _ => "",
                        };
                        if !hint.is_empty() {
                            lines.push(Line::from(""));
                            lines.push(Line::from(hint).dark_gray());
                        }
                    }
                }
                f.render_widget(
                    Paragraph::new(Text::from(lines))
                        .wrap(Wrap { trim: false })
                        .scroll((self.scroll, 0)),
                    body,
                );
            }
        }
    }

    fn main_loop(&mut self, terminal: &mut DefaultTerminal) -> Result<()> {
        while !self.quit {
            self.poll_status();
            terminal
                .draw(|f| self.draw(f))
                .map_err(|e| Error::msg("cannot draw the interface").with_source(e))?;
            if event::poll(Duration::from_millis(150))
                .map_err(|e| Error::msg("terminal error").with_source(e))?
                && let Event::Key(k) =
                    event::read().map_err(|e| Error::msg("terminal error").with_source(e))?
                && k.kind == KeyEventKind::Press
            {
                self.on_key(k);
            }
        }
        Ok(())
    }
}

fn popup(area: Rect, width: u16, height: u16) -> Rect {
    let [v] = Layout::vertical([Constraint::Length(height.min(area.height))])
        .flex(Flex::Center)
        .areas(area);
    let [h] = Layout::horizontal([Constraint::Length(width.min(area.width))])
        .flex(Flex::Center)
        .areas(v);
    h
}

fn draw_dialog(f: &mut Frame, d: &Dialog) {
    let area = f.area();
    let (title, mut lines, footer, color): (String, Vec<Line<'static>>, &str, Color) = match d {
        Dialog::Confirm { title, body, .. } => (
            title.clone(),
            body.clone(),
            " y / Enter: yes    n / Esc: no ",
            Color::Cyan,
        ),
        Dialog::Message { title, body, error } => (
            title.clone(),
            body.clone(),
            " any key: close ",
            if *error { Color::Red } else { Color::Cyan },
        ),
        Dialog::Help => ("Keys".into(), help_lines(), " any key: close ", Color::Cyan),
        Dialog::Input {
            title,
            fields,
            focus,
            ..
        } => {
            let mut l = Vec::new();
            for (i, fl) in fields.iter().enumerate() {
                let shown = if fl.secret {
                    "•".repeat(fl.value.chars().count())
                } else {
                    fl.value.clone()
                };
                let cursor = if i == *focus { "▏" } else { "" };
                let style = if i == *focus {
                    Style::new().bold()
                } else {
                    Style::new()
                };
                l.push(Line::from(vec![
                    Span::styled(format!("{:>9}: ", fl.label), style),
                    Span::raw(shown),
                    Span::raw(cursor).cyan(),
                ]));
                l.push(Line::from(format!("           {}", fl.hint)).dark_gray());
            }
            (
                title.clone(),
                l,
                " Tab: next field    Enter: confirm    Esc: cancel ",
                Color::Cyan,
            )
        }
    };
    lines.insert(0, Line::from(""));
    let width = (lines.iter().map(Line::width).max().unwrap_or(20) as u16 + 6)
        .clamp(40, area.width.saturating_sub(4));
    let height = (lines.len() as u16 + 3).min(area.height.saturating_sub(2));
    let r = popup(area, width, height);
    f.render_widget(Clear, r);
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(color))
        .title(format!(" {title} "))
        .title_bottom(Line::from(footer).dark_gray());
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(block),
        r,
    );
}

fn help_lines() -> Vec<Line<'static>> {
    let rows = [
        ("↑ ↓  j k", "move"),
        ("Enter → l", "go into the details (paths, versions)"),
        ("Esc ← h", "back to the entries"),
        ("Tab 1 2 3", "switch view: paths, history, changes"),
        ("s", "save the entry (keep what is on disk)"),
        (
            "r",
            "restore the entry (or the selected version in History)",
        ),
        ("a", "add paths to an entry, or create one"),
        ("d", "remove the entry from the cellar (disk untouched)"),
        ("x", "remove the selected path from the entry (in Paths)"),
        ("c", "make the selected version current (in History)"),
        ("u", "undo the last restore"),
        ("U / L", "unlock / lock encrypted entries"),
        ("R  F5", "refresh"),
        ("q", "quit"),
    ];
    rows.iter()
        .map(|(k, v)| Line::from(vec![Span::raw(format!("  {k:<11}")).bold(), Span::raw(*v)]))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    fn key(c: KeyCode) -> KeyEvent {
        KeyEvent::new(c, KeyModifiers::NONE)
    }

    fn screen(app: &mut App<'_>, term: &mut Terminal<TestBackend>) -> String {
        term.draw(|f| app.draw(f)).expect("draw");
        let buf = term.backend().buffer();
        let mut s = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                s.push_str(buf[(x, y)].symbol());
            }
            s.push('\n');
        }
        s
    }

    fn wait_status(app: &mut App<'_>) {
        for _ in 0..200 {
            app.poll_status();
            if app.rows.iter().all(|r| r.status.is_some()) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("statuses never arrived");
    }

    #[test]
    fn draws_and_restores_through_the_interface() {
        let tmp = tempfile::tempdir().expect("tmp");
        let root = std::fs::canonicalize(tmp.path()).expect("canon");
        let live = root.join("cfg");
        std::fs::create_dir_all(&live).expect("mkdir");
        std::fs::write(live.join("a.txt"), "stored\n").expect("write");
        let cellar = Cellar::init(&root.join("cellar")).expect("init");
        let def = EntryDef::new(crate::config::Mode::Mirror, false, "test entry".into());
        let (def, _) =
            save::add_roots(&cellar, def, std::slice::from_ref(&live), &[]).expect("add");
        save::execute(&cellar, "cfg", def, None, Vec::new()).expect("save");

        let ctx = Ctx {
            json: false,
            dir: root.join("cellar"),
            key_file: None,
            pass_stdin: false,
        };
        let mut app = App::new(Some(cellar), &ctx);
        let mut term = Terminal::new(TestBackend::new(110, 30)).expect("term");
        wait_status(&mut app);
        let s = screen(&mut app, &mut term);
        assert!(s.contains("cfg"), "{s}");
        assert!(s.contains("in sync"), "{s}");
        assert!(s.contains("test entry"), "{s}");

        // Views and help render.
        for k in [
            KeyCode::Char('2'),
            KeyCode::Enter,
            KeyCode::Char('3'),
            KeyCode::Esc,
            KeyCode::Char('?'),
        ] {
            app.on_key(key(k));
            screen(&mut app, &mut term);
        }
        assert!(screen(&mut app, &mut term).contains("Keys"));
        app.on_key(key(KeyCode::Esc));

        // Drift, then restore with a confirmation.
        std::fs::write(live.join("a.txt"), "local\n").expect("write");
        app.reload();
        wait_status(&mut app);
        app.on_key(key(KeyCode::Char('1')));
        assert!(screen(&mut app, &mut term).contains("modified here"));
        app.on_key(key(KeyCode::Char('r')));
        let s = screen(&mut app, &mut term);
        assert!(s.contains("Restore cfg?") && s.contains("overwrite"), "{s}");
        app.on_key(key(KeyCode::Char('y')));
        assert_eq!(
            std::fs::read_to_string(live.join("a.txt")).expect("read"),
            "stored\n"
        );
        wait_status(&mut app);
        assert!(screen(&mut app, &mut term).contains("in sync"));

        // Undo from the interface.
        app.on_key(key(KeyCode::Char('u')));
        assert!(screen(&mut app, &mut term).contains("Undo the last restore?"));
        app.on_key(key(KeyCode::Enter));
        assert_eq!(
            std::fs::read_to_string(live.join("a.txt")).expect("read"),
            "local\n"
        );

        // The add dialog takes typed input and cancels cleanly.
        app.on_key(key(KeyCode::Char('a')));
        for c in "abc".chars() {
            app.on_key(key(KeyCode::Char(c)));
        }
        assert!(screen(&mut app, &mut term).contains("abc"));
        app.on_key(key(KeyCode::Esc));
        assert!(app.dialog.is_none());
        app.on_key(key(KeyCode::Char('q')));
        assert!(app.quit);
    }
}
