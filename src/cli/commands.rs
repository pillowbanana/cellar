//! Command handlers: open the cellar, take the lock, call `ops`, talk to the
//! user.

use std::path::PathBuf;

use serde_json::json;

use super::{Cli, Command, KeyCommand, exit, ui};
use crate::config;
use crate::crypto::{Keys, keyring};
use crate::error::{Error, Kind, Result};
use crate::ops::{self, history, restore, save, status, undo, verify};
use crate::store::Cellar;
use crate::store::entry::{EntryDef, check_name};
use crate::units::human;
use crate::users;

pub(crate) struct Ctx {
    pub json: bool,
    pub dir: PathBuf,
    pub key_file: Option<PathBuf>,
    pub pass_stdin: bool,
}

impl Ctx {
    pub(crate) fn open(&self) -> Result<Cellar> {
        Cellar::open(&self.dir)
    }

    fn print_json(&self, v: &impl serde::Serialize) {
        match serde_json::to_string_pretty(v) {
            Ok(s) => println!("{s}"),
            Err(e) => ui::error(&format!("cannot produce JSON: {e}")),
        }
    }
}

/// Obtain the master key: key file, keyring cache, or (if `need` and
/// possible) the passphrase, which is then cached.
pub(crate) fn obtain_keys(cellar: &Cellar, ctx: &Ctx, need: bool) -> Result<Option<Keys>> {
    if !cellar.keystore().exists() {
        return Ok(None);
    }
    if let Some(f) = &ctx.key_file {
        return cellar.keystore().unlock_with_key_file(f).map(Some);
    }
    if let Some(k) = cellar.cached_keys() {
        return Ok(Some(k));
    }
    if !need {
        return Ok(None);
    }
    if !ctx.pass_stdin && !ui::interactive() {
        return Err(Error::locked(
            "the cellar is locked and there is no terminal to ask for the passphrase",
        ));
    }
    let p = ui::passphrase("Cellar passphrase: ", ctx.pass_stdin)?;
    let k = cellar.keystore().unlock_with_passphrase(&p)?;
    if let Err(e) = keyring::store(&k, 900) {
        ui::warn(&format!("{e}; you will be asked again next time"));
    }
    Ok(Some(k))
}

fn names_or_all(cellar: &Cellar, given: Vec<String>) -> Result<Vec<String>> {
    if given.is_empty() {
        return cellar.entry_names();
    }
    for n in &given {
        check_name(n)?;
        if !cellar.has_entry(n) {
            return Err(
                Error::usage(format!("no entry named {n:?}")).with_hint("see `cellar list`")
            );
        }
    }
    Ok(given)
}

pub(super) fn dispatch(cli: Cli) -> Result<u8> {
    let ctx = Ctx {
        json: cli.json,
        dir: config::locate(cli.cellar.as_deref())?,
        key_file: cli.key_file,
        pass_stdin: cli.passphrase_stdin,
    };
    match cli.command {
        None | Some(Command::Tui) => crate::tui::run(&ctx),
        Some(Command::Init) => init(&ctx),
        Some(Command::Add {
            entry,
            paths,
            exclude,
            encrypt,
            mode,
            description,
            force,
            dry_run,
        }) => add(
            &ctx,
            &entry,
            &paths,
            &exclude,
            encrypt,
            mode.map(Into::into),
            description,
            force,
            dry_run,
        ),
        Some(Command::Save {
            entries,
            force,
            dry_run,
        }) => save_cmd(&ctx, entries, force, dry_run),
        Some(Command::Restore {
            entries,
            version,
            mode,
            yes,
            dry_run,
            auto,
        }) => restore_cmd(
            &ctx,
            entries,
            version,
            mode.map(Into::into),
            yes || auto,
            dry_run,
            auto,
        ),
        Some(Command::Rm { entry, paths, yes }) => rm(&ctx, &entry, &paths, yes),
        Some(Command::List) => list(&ctx),
        Some(Command::Show { entry }) => show(&ctx, &entry),
        Some(Command::Set {
            entry,
            description,
            mode,
            encrypt,
            decrypt,
            yes,
        }) => set(
            &ctx,
            &entry,
            description,
            mode.map(Into::into),
            encrypt,
            decrypt,
            yes,
        ),
        Some(Command::Status { entries, verbose }) => status_cmd(&ctx, entries, verbose),
        Some(Command::Diff { entry, version }) => diff(&ctx, &entry, version.as_deref()),
        Some(Command::History { entry }) => history_cmd(&ctx, &entry),
        Some(Command::Checkout { entry, version }) => checkout(&ctx, &entry, &version),
        Some(Command::Prune { entry, versions }) => prune(&ctx, &entry, &versions),
        Some(Command::Verify) => verify_cmd(&ctx),
        Some(Command::Gc { dry_run }) => gc(&ctx, dry_run),
        Some(Command::Undo {
            id,
            list,
            clear,
            yes,
        }) => undo_cmd(&ctx, id, list, clear, yes),
        Some(Command::Unlock { timeout }) => unlock(&ctx, timeout),
        Some(Command::Lock) => lock(&ctx),
        Some(Command::Passwd) => passwd(&ctx),
        Some(Command::Key(k)) => key(&ctx, k),
        Some(Command::Watch {
            interval,
            no_notify,
        }) => crate::watch::run(&ctx.open()?, interval, !no_notify),
        Some(Command::Completions { shell }) => completions(shell),
    }
}

fn init(ctx: &Ctx) -> Result<u8> {
    let c = Cellar::init(&ctx.dir)?;
    if ctx.json {
        ctx.print_json(&json!({ "cellar": c.root() }));
    } else {
        ui::ok(&format!(
            "created an empty cellar at {}",
            c.root().display()
        ));
        if crate::fsx::tree::is_fuse(c.root()) {
            ui::warn("the cellar is on a FUSE filesystem: crash safety is weaker there");
        }
        println!("  next: cellar add <name> <path>...");
    }
    Ok(exit::OK)
}

fn print_preflight(pf: &save::Preflight, encrypted: bool, force: bool) {
    for w in &pf.warnings {
        ui::warn(w);
    }
    if !encrypted && !pf.secrets.is_empty() {
        ui::warn("these look like secrets, and this entry is not encrypted:");
        for (p, why) in &pf.secrets {
            eprintln!("      {p}  ({why})");
        }
        if !force {
            ui::hint(
                "use --encrypt when creating the entry (or `cellar set <entry> --encrypt`), exclude them, or pass --force",
            );
        }
    }
    for f in &pf.forceable {
        if force { ui::warn(f) } else { ui::error(f) }
    }
    for b in &pf.blockers {
        ui::error(b);
    }
}

/// Decide whether a preflight allows saving, asking about secrets when a
/// terminal is available.
fn preflight_ok(pf: &save::Preflight, encrypted: bool, force: bool, json: bool) -> Result<bool> {
    if !pf.blockers.is_empty() {
        return Ok(false);
    }
    if !force && !pf.forceable.is_empty() {
        return Ok(false);
    }
    if !encrypted && !pf.secrets.is_empty() && !force {
        if json || !ui::interactive() {
            return Ok(false);
        }
        return ui::confirm("Save them in clear anyway?");
    }
    Ok(true)
}

fn report_save(ctx: &Ctx, r: &save::SaveReport) {
    if ctx.json {
        return;
    }
    for w in &r.warnings {
        ui::warn(w);
    }
    match &r.snapshot {
        Some(id) => {
            ui::ok(&format!(
                "{}: saved {} file(s), {} — {} new object(s), {} written",
                r.entry,
                r.files,
                human(r.bytes),
                r.new_objects,
                human(r.bytes_written)
            ));
            println!("  {}", ui::dim(&format!("version {id}")));
            if r.dropped_versions > 0 {
                println!(
                    "  {}",
                    ui::dim(&format!(
                        "{} older version(s) dropped (history settings)",
                        r.dropped_versions
                    ))
                );
            }
        }
        None => ui::ok(&format!("{}: unchanged, nothing to save", r.entry)),
    }
}

#[allow(clippy::too_many_arguments)]
fn add(
    ctx: &Ctx,
    name: &str,
    paths: &[PathBuf],
    exclude: &[String],
    encrypt: bool,
    mode: Option<config::Mode>,
    description: Option<String>,
    force: bool,
    dry_run: bool,
) -> Result<u8> {
    check_name(name)?;
    let cellar = ctx.open()?;
    let _lock = cellar.lock(!dry_run)?;
    let existing = cellar.has_entry(name);
    let base = if existing {
        let d = cellar.load_entry(name)?;
        if encrypt && !d.encrypted {
            return Err(Error::usage(format!("{name} exists and is not encrypted"))
                .with_hint(format!("use `cellar set {name} --encrypt`")));
        }
        if mode.is_some() || description.is_some() {
            ui::note(
                "--mode and --description only apply when creating an entry; use `cellar set`",
            );
        }
        d
    } else {
        EntryDef::new(
            mode.unwrap_or(cellar.settings.restore.mode),
            encrypt,
            description.unwrap_or_default(),
        )
    };
    let (def, notes) = save::add_roots(&cellar, base, paths, exclude)?;
    for n in &notes {
        ui::note(n);
    }
    let pf = save::preflight(&cellar, &def)?;
    if !ctx.json {
        print_preflight(&pf, def.encrypted, force);
    }
    if dry_run {
        if ctx.json {
            ctx.print_json(&pf);
        } else {
            println!(
                "would save {} file(s), {} into {name}",
                pf.files,
                human(pf.bytes)
            );
        }
        return Ok(if pf.can_proceed(force) {
            exit::OK
        } else {
            exit::ERROR
        });
    }
    if !preflight_ok(&pf, def.encrypted, force, ctx.json)? {
        return Err(Error::new(Kind::Cancelled, format!("{name} was not saved")));
    }
    let keys = if def.encrypted {
        if cellar.keystore().exists() {
            obtain_keys(&cellar, ctx, true)?
        } else {
            if !ctx.json {
                ui::note("this is the first encrypted entry: choose a passphrase for the cellar.");
                ui::warn(
                    "without this passphrase (or a key file added with `cellar key add`), encrypted entries cannot be recovered by anyone",
                );
            }
            let p = ui::new_passphrase(ctx.pass_stdin)?;
            let k = cellar.keystore().create(cellar.tmp(), &p, cellar.owner())?;
            if let Err(e) = keyring::store(&k, 900) {
                ui::warn(&format!("{e}"));
            }
            Some(k)
        }
    } else {
        None
    };
    let mut warnings = pf.warnings.clone();
    if force {
        warnings.extend(pf.forceable.clone());
    }
    let r = save::execute(&cellar, name, def, keys.as_ref(), Vec::new())?;
    if ctx.json {
        ctx.print_json(&r);
    } else {
        report_save(ctx, &r);
    }
    Ok(exit::OK)
}

fn save_cmd(ctx: &Ctx, entries: Vec<String>, force: bool, dry_run: bool) -> Result<u8> {
    let cellar = ctx.open()?;
    let _lock = cellar.lock(!dry_run)?;
    let names = names_or_all(&cellar, entries)?;
    if names.is_empty() {
        if !ctx.json {
            println!("the cellar has no entries yet; add one with `cellar add <name> <path>...`");
        }
        return Ok(exit::OK);
    }
    let mut failed = 0;
    let mut reports = Vec::new();
    let mut keys: Option<Keys> = None;
    for name in &names {
        let def = cellar.load_entry(name)?;
        let pf = save::preflight(&cellar, &def)?;
        if !ctx.json {
            print_preflight(&pf, def.encrypted, force);
        }
        if dry_run {
            if !ctx.json {
                println!(
                    "{name}: would save {} file(s), {}",
                    pf.files,
                    human(pf.bytes)
                );
            }
            reports.push(json!({ "entry": name, "preflight": pf }));
            continue;
        }
        if !preflight_ok(&pf, def.encrypted, force, ctx.json)? {
            ui::error(&format!("{name}: not saved"));
            failed += 1;
            continue;
        }
        if def.encrypted && keys.is_none() {
            keys = obtain_keys(&cellar, ctx, true)?;
        }
        match save::execute(&cellar, name, def, keys.as_ref(), Vec::new()) {
            Ok(r) => {
                report_save(ctx, &r);
                reports.push(serde_json::to_value(&r).unwrap_or_default());
            }
            Err(e) => {
                ui::error(&format!("{name}: {e}"));
                if let Some(h) = e.hint() {
                    ui::hint(h);
                }
                failed += 1;
            }
        }
    }
    if ctx.json {
        ctx.print_json(&reports);
    }
    Ok(if failed > 0 { exit::ERROR } else { exit::OK })
}

fn print_plan(p: &restore::RestorePlan, verbose: bool) {
    let mode = p.mode.as_str();
    println!(
        "{} {}",
        ui::bold(&p.entry),
        ui::dim(&format!(
            "version {} ({}), {mode}",
            p.snapshot.when(),
            &p.snapshot.digest()[..8]
        ))
    );
    for r in &p.roots {
        if r.changes.is_empty() {
            println!("  {}  {}", r.path, ui::dim("already matches"));
        } else {
            if r.path.starts_with('~') {
                println!(
                    "  {}  {}",
                    r.path,
                    ui::dim(&format!("→ {}", r.dest.display()))
                );
            } else {
                println!("  {}", r.path);
            }
            ui::changes(
                &r.changes,
                ("create", "delete (kept in undo)", "overwrite"),
                if verbose { 0 } else { 20 },
            );
        }
    }
    for w in &p.warnings {
        ui::warn(w);
    }
    for b in &p.blockers {
        ui::error(b);
    }
}

fn restore_cmd(
    ctx: &Ctx,
    entries: Vec<String>,
    version: Option<String>,
    mode: Option<config::Mode>,
    yes: bool,
    dry_run: bool,
    auto: bool,
) -> Result<u8> {
    if auto && !ctx.dir.join("cellar.toml").exists() {
        ui::note(&format!(
            "no cellar at {} yet; nothing to restore",
            ctx.dir.display()
        ));
        return Ok(exit::OK);
    }
    let cellar = ctx.open()?;
    let _lock = cellar.lock(!dry_run)?;
    let names = names_or_all(&cellar, entries)?;
    if version.is_some() && names.len() != 1 {
        return Err(Error::usage("--version needs exactly one entry"));
    }
    let any_encrypted = names
        .iter()
        .filter_map(|n| cellar.load_entry(n).ok())
        .any(|d| d.encrypted);
    let keys = if any_encrypted {
        match obtain_keys(&cellar, ctx, !auto) {
            Ok(k) => k,
            Err(e) if auto => {
                ui::warn(&format!("encrypted entries will be skipped: {e}"));
                None
            }
            Err(e) => return Err(e),
        }
    } else {
        None
    };

    let mut plans = Vec::new();
    let mut failed = 0;
    for name in &names {
        let def = cellar.load_entry(name)?;
        if def.versions.is_empty() {
            continue;
        }
        if def.encrypted && keys.is_none() {
            ui::warn(&format!(
                "{name}: skipped, it is encrypted and the cellar is locked"
            ));
            continue;
        }
        match restore::plan(&cellar, name, version.as_deref(), mode, keys.as_ref()) {
            Ok(p) => plans.push(p),
            Err(e) if auto => {
                ui::error(&format!("{name}: {e}"));
                failed += 1;
            }
            Err(e) => return Err(e),
        }
    }
    if !ctx.json {
        for p in &plans {
            if p.has_changes() || !p.blockers.is_empty() || dry_run {
                print_plan(p, false);
            }
        }
    }
    if dry_run {
        if ctx.json {
            ctx.print_json(&plans);
        }
        return Ok(exit::OK);
    }
    let blocked: Vec<&restore::RestorePlan> =
        plans.iter().filter(|p| !p.blockers.is_empty()).collect();
    if !blocked.is_empty() && !auto {
        return Err(Error::msg(format!(
            "cannot restore {}; nothing was changed",
            blocked
                .iter()
                .map(|p| p.entry.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }
    let todo: Vec<&restore::RestorePlan> = plans
        .iter()
        .filter(|p| p.blockers.is_empty() && p.has_changes())
        .collect();
    failed += blocked.len();
    if todo.is_empty() {
        for p in plans.iter().filter(|p| p.blockers.is_empty()) {
            // Nothing to change: records the sync state and tidies up.
            let r = restore::execute(&cellar, p, keys.as_ref())?;
            for w in &r.warnings {
                ui::warn(w);
            }
        }
        if ctx.json {
            ctx.print_json(&json!({ "restored": [] }));
        } else {
            ui::ok("everything already matches the cellar");
        }
        return Ok(if failed > 0 { exit::ERROR } else { exit::OK });
    }
    if !yes && !ui::confirm("Restore?")? {
        return Err(Error::cancelled());
    }
    let mut reports = Vec::new();
    for p in todo {
        match restore::execute(&cellar, p, keys.as_ref()) {
            Ok(r) => {
                if !ctx.json {
                    for w in &r.warnings {
                        ui::warn(w);
                    }
                    ui::ok(&format!("{}: restored {}", r.entry, r.restored.join(", ")));
                    if let Some(u) = &r.undo {
                        println!("  {}", ui::dim(&format!("undo with: cellar undo {u}")));
                    }
                }
                reports.push(r);
            }
            Err(e) if auto => {
                ui::error(&format!("{}: {e}", p.entry));
                failed += 1;
            }
            Err(e) => return Err(e),
        }
    }
    if ctx.json {
        ctx.print_json(&reports);
    }
    Ok(if failed > 0 { exit::ERROR } else { exit::OK })
}

fn rm(ctx: &Ctx, name: &str, paths: &[PathBuf], yes: bool) -> Result<u8> {
    let cellar = ctx.open()?;
    let _lock = cellar.lock(true)?;
    let def = cellar.load_entry(name)?;
    if paths.is_empty() {
        if !ctx.json {
            println!(
                "This removes {} and its {} version(s) from the cellar. The live files are not touched.",
                ui::bold(name),
                def.versions.len()
            );
        }
        if !yes && !ui::confirm("Remove it?")? {
            return Err(Error::cancelled());
        }
        save::remove_entry(&cellar, name)?;
        if ctx.json {
            ctx.print_json(&json!({ "removed": name }));
        } else {
            ui::ok(&format!("removed {name} from the cellar"));
        }
        return Ok(exit::OK);
    }
    let keys = if def.encrypted {
        obtain_keys(&cellar, ctx, true)?
    } else {
        None
    };
    let id = save::remove_roots(&cellar, name, paths, keys.as_ref())?;
    if ctx.json {
        ctx.print_json(&json!({ "entry": name, "version": id }));
    } else {
        ui::ok(&format!(
            "removed {} path(s) from {name} (live files untouched)",
            paths.len()
        ));
    }
    Ok(exit::OK)
}

fn list(ctx: &Ctx) -> Result<u8> {
    let cellar = ctx.open()?;
    let _lock = cellar.lock(false)?;
    let me = users::invoking_user();
    let mut rows = Vec::new();
    for name in cellar.entry_names()? {
        let def = cellar.load_entry(&name)?;
        rows.push(json!({
            "entry": name,
            "description": def.description,
            "encrypted": def.encrypted,
            "mode": def.mode,
            "versions": def.versions.len(),
            "current": def.current(),
            "roots": def.roots.iter().map(|r| r.root_path().map(|p| p.display_for(&me)).unwrap_or_else(|_| r.path.clone())).collect::<Vec<_>>(),
        }));
    }
    if ctx.json {
        ctx.print_json(&rows);
        return Ok(exit::OK);
    }
    if rows.is_empty() {
        println!("the cellar is empty; add something with `cellar add <name> <path>...`");
        return Ok(exit::OK);
    }
    for r in &rows {
        let name = r["entry"].as_str().unwrap_or_default();
        let lock = if r["encrypted"].as_bool().unwrap_or(false) {
            " 🔒"
        } else {
            ""
        };
        let when = r["current"]
            .as_str()
            .and_then(crate::store::snapshot::SnapId::parse)
            .map(|i| i.when())
            .unwrap_or_else(|| "never saved".into());
        println!(
            "{}{lock}  {}",
            ui::bold(name),
            ui::dim(&format!("{} version(s), last {when}", r["versions"]))
        );
        if let Some(d) = r["description"].as_str().filter(|d| !d.is_empty()) {
            println!("  {}", ui::dim(d));
        }
        for p in r["roots"].as_array().into_iter().flatten() {
            println!("  {}", p.as_str().unwrap_or_default());
        }
    }
    Ok(exit::OK)
}

fn show(ctx: &Ctx, name: &str) -> Result<u8> {
    let cellar = ctx.open()?;
    let _lock = cellar.lock(false)?;
    let def = cellar.load_entry(name)?;
    let synced = cellar.local().load_sync().entries.get(name).cloned();
    let roots: Vec<serde_json::Value> = def
        .roots
        .iter()
        .map(|r| {
            let p = r.root_path();
            json!({
                "path": r.path,
                "here": p.as_ref().ok().and_then(|p| p.resolve().ok()),
                "exclude": r.exclude,
            })
        })
        .collect();
    let v = json!({
        "entry": name,
        "description": def.description,
        "encrypted": def.encrypted,
        "mode": def.mode,
        "created": def.created,
        "versions": def.versions.len(),
        "current": def.current(),
        "synced_here": synced,
        "roots": roots,
    });
    if ctx.json {
        ctx.print_json(&v);
        return Ok(exit::OK);
    }
    println!(
        "{}{}",
        ui::bold(name),
        if def.encrypted {
            "  🔒 encrypted"
        } else {
            ""
        }
    );
    if !def.description.is_empty() {
        println!("  {}", def.description);
    }
    println!("  restore mode   {}", def.mode.as_str());
    println!("  created        {}", def.created);
    match def.current() {
        Some(c) => println!("  current        {} ({})", c.when(), &c.digest()[..8]),
        None => println!("  current        never saved"),
    }
    println!("  versions       {}", def.versions.len());
    match &synced {
        Some(s) => println!("  synced here    {} by {}", s.snapshot.when(), s.how),
        None => println!("  synced here    never"),
    }
    println!("  paths");
    for r in &def.roots {
        let here = r
            .root_path()
            .and_then(|p| p.resolve())
            .map(|p| p.display().to_string())
            .unwrap_or_else(|e| e.to_string());
        println!("    {}  {}", r.path, ui::dim(&format!("→ {here}")));
        if !r.exclude.is_empty() {
            println!(
                "      {}",
                ui::dim(&format!("excluding {}", r.exclude.join(", ")))
            );
        }
    }
    Ok(exit::OK)
}

fn set(
    ctx: &Ctx,
    name: &str,
    description: Option<String>,
    mode: Option<config::Mode>,
    encrypt: bool,
    decrypt: bool,
    yes: bool,
) -> Result<u8> {
    let cellar = ctx.open()?;
    let _lock = cellar.lock(true)?;
    let mut def = cellar.load_entry(name)?;
    if encrypt || decrypt {
        if encrypt == def.encrypted {
            return Err(Error::usage(format!(
                "{name} is already {}",
                if encrypt { "encrypted" } else { "in clear" }
            )));
        }
        if !ctx.json {
            println!(
                "This rewrites all {} version(s) of {name} {}.",
                def.versions.len(),
                if encrypt { "encrypted" } else { "in clear" }
            );
            if encrypt {
                ui::warn(
                    "earlier commits of your git repository still hold the old, unencrypted copies",
                );
            }
        }
        if !yes && !ui::confirm("Continue?")? {
            return Err(Error::cancelled());
        }
        let keys = if cellar.keystore().exists() {
            obtain_keys(&cellar, ctx, true)?
        } else if encrypt {
            ui::note("this is the first encrypted entry: choose a passphrase for the cellar.");
            ui::warn(
                "without this passphrase (or a key file added with `cellar key add`), encrypted entries cannot be recovered by anyone",
            );
            let p = ui::new_passphrase(ctx.pass_stdin)?;
            let k = cellar.keystore().create(cellar.tmp(), &p, cellar.owner())?;
            let _ = keyring::store(&k, 900);
            Some(k)
        } else {
            None
        };
        let keys = keys.ok_or_else(|| Error::locked("the key is needed"))?;
        ops::reencode::run(&cellar, name, encrypt, &keys)?;
        def = cellar.load_entry(name)?;
    }
    if let Some(d) = description {
        def.description = d;
    }
    if let Some(m) = mode {
        def.mode = m;
    }
    cellar.write_entry(name, &def)?;
    if ctx.json {
        ctx.print_json(&def);
    } else {
        ui::ok(&format!("{name} updated"));
    }
    Ok(exit::OK)
}

fn status_cmd(ctx: &Ctx, entries: Vec<String>, verbose: bool) -> Result<u8> {
    let cellar = ctx.open()?;
    let _lock = cellar.lock(false)?;
    let names = names_or_all(&cellar, entries)?;
    let keys = obtain_keys(&cellar, ctx, false)?;
    let statuses: Vec<status::EntryStatus> = names
        .iter()
        .map(|n| status::entry_status(&cellar, n, keys.as_ref()))
        .collect();
    let drift = statuses.iter().any(|s| s.state.is_drift());
    if ctx.json {
        ctx.print_json(&statuses);
        return Ok(if drift { exit::DRIFT } else { exit::OK });
    }
    if statuses.is_empty() {
        println!("the cellar is empty");
    }
    for s in &statuses {
        use status::State::*;
        let (dot, code) = match s.state {
            InSync => ("●", "32"),
            Modified | Outdated | Differs => ("●", "33"),
            Conflict | Missing | Error => ("●", "31"),
            Unsaved | Locked => ("○", "2"),
        };
        let dot = if std::io::IsTerminal::is_terminal(&std::io::stdout()) {
            format!("\x1b[{code}m{dot}\x1b[0m")
        } else {
            dot.to_owned()
        };
        println!("{dot} {}  {}", ui::bold(&s.entry), s.state.label());
        if let Some(e) = &s.error {
            println!("    {}", ui::dim(e));
        }
        for r in &s.roots {
            if r.changes.is_empty() {
                continue;
            }
            println!("    {}", r.path);
            ui::changes(
                &r.changes,
                ("new on disk", "deleted on disk", "changed on disk"),
                if verbose { 0 } else { 5 },
            );
        }
    }
    if drift {
        let hint = match statuses.iter().map(|s| s.state).find(|s| s.is_drift()) {
            Some(status::State::Outdated) => {
                "`cellar restore <entry>` brings the cellar's version back"
            }
            _ => {
                "`cellar save <entry>` keeps what is on disk, `cellar restore <entry>` brings the cellar's version back"
            }
        };
        ui::hint(hint);
    }
    Ok(if drift { exit::DRIFT } else { exit::OK })
}

fn diff(ctx: &Ctx, name: &str, version: Option<&str>) -> Result<u8> {
    let cellar = ctx.open()?;
    let _lock = cellar.lock(false)?;
    let def = cellar.load_entry(name)?;
    let keys = obtain_keys(&cellar, ctx, def.encrypted)?;
    let id = ops::resolve_version(&def, name, version)?;
    let snap = cellar.load_snapshot(name, &id)?;
    let tree = cellar.tree_of(&snap, keys.as_ref())?;
    let mut out = Vec::new();
    for r in &tree.roots {
        let dest = r.path.resolve()?;
        let live = ops::scan::scan(&dest, &r.exclude, ops::scan::Content::Hash)?;
        let ch = ops::diff::diff_nodes(
            Some(&r.nodes),
            live.as_ref().map(|l| l.nodes.as_slice()),
            true,
        );
        out.push(json!({ "path": r.path.to_string(), "changes": ch }));
        if !ctx.json {
            println!(
                "{}  {}",
                ui::bold(&r.path.to_string()),
                ui::dim(&format!("version {} vs disk", id.when()))
            );
            if ch.is_empty() {
                println!("      {}", ui::dim("no differences"));
            } else {
                ui::changes(&ch, ("only on disk", "only in the cellar", "differs"), 0);
            }
        }
    }
    if ctx.json {
        ctx.print_json(&out);
    }
    Ok(exit::OK)
}

fn history_cmd(ctx: &Ctx, name: &str) -> Result<u8> {
    let cellar = ctx.open()?;
    let _lock = cellar.lock(false)?;
    let versions = history::list(&cellar, name)?;
    if ctx.json {
        ctx.print_json(&versions);
        return Ok(exit::OK);
    }
    if versions.is_empty() {
        println!("{name} has never been saved");
    }
    if !cellar.settings.history.enabled && versions.len() <= 1 {
        ui::note(
            "history is disabled in cellar.toml ([history] enabled = false): only the current version is kept",
        );
    }
    for (i, v) in versions.iter().enumerate() {
        let mut tags = Vec::new();
        if v.current {
            tags.push("current".to_owned());
        }
        if v.synced_here {
            tags.push("synced here".to_owned());
        }
        if let Some(o) = &v.origin {
            tags.push(format!("copy of {}", o.when()));
        }
        let size = match (v.files, v.bytes) {
            (Some(f), Some(b)) => format!("{f} file(s), {}", human(b)),
            _ if v.encrypted => "encrypted".into(),
            _ => String::new(),
        };
        let sel = if i == 0 {
            "   ".to_owned()
        } else {
            format!("~{i:<2}")
        };
        println!(
            "{} {}  {}  {}  {}",
            ui::dim(&sel),
            v.when,
            ui::dim(&v.id.digest()[..8]),
            ui::dim(&format!("{}@{}  {size}", v.user, v.host)),
            if tags.is_empty() {
                String::new()
            } else {
                format!("[{}]", tags.join(", "))
            }
        );
        if let Some(d) = &v.damaged {
            ui::error(&format!("  {d}"));
        }
    }
    Ok(exit::OK)
}

fn checkout(ctx: &Ctx, name: &str, version: &str) -> Result<u8> {
    let cellar = ctx.open()?;
    let _lock = cellar.lock(true)?;
    let id = history::checkout(&cellar, name, version)?;
    if ctx.json {
        ctx.print_json(&json!({ "entry": name, "version": id }));
    } else {
        ui::ok(&format!(
            "{name}: that version is now current (as {})",
            &id.digest()[..8]
        ));
        println!("  the files on disk were not changed; `cellar restore {name}` applies it");
    }
    Ok(exit::OK)
}

fn prune(ctx: &Ctx, name: &str, versions: &[String]) -> Result<u8> {
    let cellar = ctx.open()?;
    let _lock = cellar.lock(true)?;
    let n = history::prune(&cellar, name, versions)?;
    if ctx.json {
        ctx.print_json(&json!({ "entry": name, "dropped": n }));
    } else {
        ui::ok(&format!("{name}: dropped {n} version(s)"));
    }
    Ok(exit::OK)
}

fn verify_cmd(ctx: &Ctx) -> Result<u8> {
    let cellar = ctx.open()?;
    let _lock = cellar.lock(false)?;
    let keys = obtain_keys(&cellar, ctx, false)?;
    let r = verify::run(&cellar, keys.as_ref())?;
    if ctx.json {
        ctx.print_json(&r);
        return Ok(if r.ok() { exit::OK } else { exit::CORRUPT });
    }
    for p in &r.problems {
        ui::error(p);
    }
    for (entry, versions) in &r.affected {
        ui::error(&format!("{entry}: cannot restore {}", versions.join(", ")));
    }
    if r.objects_locked > 0 {
        ui::note(&format!(
            "{} encrypted object(s) were only checked superficially; unlock to check them fully",
            r.objects_locked
        ));
    }
    if r.garbage_objects + r.garbage_snapshots > 0 {
        ui::note(&format!(
            "{} unreferenced object(s) and {} unlisted snapshot(s); `cellar gc` removes them",
            r.garbage_objects, r.garbage_snapshots
        ));
    }
    for s in &r.stray_files {
        ui::warn(&format!("unexpected file in objects/: {s}"));
    }
    if r.ok() {
        ui::ok(&format!(
            "{} entr{}, {} version(s), {} object(s) verified",
            r.entries,
            if r.entries == 1 { "y" } else { "ies" },
            r.snapshots,
            r.objects_checked
        ));
        Ok(exit::OK)
    } else {
        ui::hint(
            "damaged objects are repaired automatically by the next save of an entry whose live files still have that content",
        );
        Ok(exit::CORRUPT)
    }
}

fn gc(ctx: &Ctx, dry_run: bool) -> Result<u8> {
    let cellar = ctx.open()?;
    let _lock = cellar.lock(!dry_run)?;
    if dry_run {
        let (s, o, d) = ops::gc::plan(&cellar)?;
        if ctx.json {
            ctx.print_json(
                &json!({ "snapshots": s.len(), "objects": o.len(), "entry_dirs": d.len() }),
            );
        } else {
            println!(
                "would delete {} snapshot(s) and {} object(s)",
                s.len(),
                o.len()
            );
        }
        return Ok(exit::OK);
    }
    let r = ops::gc::collect(&cellar)?;
    if ctx.json {
        ctx.print_json(&r);
    } else {
        ui::ok(&format!(
            "deleted {} snapshot(s) and {} object(s)",
            r.snapshots, r.objects
        ));
    }
    Ok(exit::OK)
}

fn undo_cmd(ctx: &Ctx, id: Option<String>, list: bool, clear: bool, yes: bool) -> Result<u8> {
    let cellar = ctx.open()?;
    if list {
        let _lock = cellar.lock(false)?;
        let l = undo::list(&cellar)?;
        if ctx.json {
            ctx.print_json(&l);
        } else if l.is_empty() {
            println!("no undo records");
        } else {
            for u in &l {
                println!(
                    "{}  {}{}",
                    ui::bold(&u.id),
                    ui::dim(&format!("{}, before restoring {}", u.entry, u.restored)),
                    if u.encrypted { " 🔒" } else { "" }
                );
                for r in &u.roots {
                    println!("    {r}");
                }
            }
        }
        return Ok(exit::OK);
    }
    let _lock = cellar.lock(true)?;
    if clear {
        if !yes && !ui::confirm("Delete every undo record?")? {
            return Err(Error::cancelled());
        }
        let n = undo::clear(&cellar)?;
        if ctx.json {
            ctx.print_json(&json!({ "cleared": n }));
        } else {
            ui::ok(&format!("deleted {n} undo record(s)"));
        }
        return Ok(exit::OK);
    }
    let id = match id {
        Some(i) => i,
        None => undo::latest(&cellar)?.ok_or_else(|| Error::usage("there is nothing to undo"))?,
    };
    let rec = undo::load(&cellar, &id)?;
    if !ctx.json {
        println!(
            "This puts back what {} looked like before {} was restored:",
            ui::bold(&rec.entry),
            rec.restored
        );
        if let Some(t) = &rec.tree {
            for r in &t.roots {
                println!("  {}", r.path);
            }
        }
        for a in &rec.absent {
            println!("  {a}  {}", ui::dim("(did not exist: will be removed)"));
        }
    }
    if !yes && !ui::confirm("Undo?")? {
        return Err(Error::cancelled());
    }
    let keys = if rec.encrypted {
        obtain_keys(&cellar, ctx, true)?
    } else {
        None
    };
    let r = undo::apply(&cellar, &id, keys.as_ref())?;
    if ctx.json {
        ctx.print_json(&r);
    } else {
        for w in &r.warnings {
            ui::warn(w);
        }
        ui::ok(&format!("undone; to redo: cellar undo {}", r.new_record));
    }
    Ok(exit::OK)
}

fn unlock(ctx: &Ctx, timeout: usize) -> Result<u8> {
    let cellar = ctx.open()?;
    if !cellar.keystore().exists() {
        return Err(Error::usage("this cellar has no encrypted entries"));
    }
    let k = match &ctx.key_file {
        Some(f) => cellar.keystore().unlock_with_key_file(f)?,
        None => {
            let p = ui::passphrase("Cellar passphrase: ", ctx.pass_stdin)?;
            cellar.keystore().unlock_with_passphrase(&p)?
        }
    };
    keyring::store(&k, timeout)?;
    if ctx.json {
        ctx.print_json(&json!({ "unlocked": true, "timeout": timeout }));
    } else {
        ui::ok(&format!("unlocked for {} min", timeout / 60));
    }
    Ok(exit::OK)
}

fn lock(ctx: &Ctx) -> Result<u8> {
    let cellar = ctx.open()?;
    let forgot = cellar
        .keystore()
        .key_id()
        .map(|id| keyring::forget(&id))
        .unwrap_or(false);
    if ctx.json {
        ctx.print_json(&json!({ "locked": true, "was_unlocked": forgot }));
    } else {
        ui::ok(if forgot { "locked" } else { "was not unlocked" });
    }
    Ok(exit::OK)
}

fn passwd(ctx: &Ctx) -> Result<u8> {
    let cellar = ctx.open()?;
    let _lock = cellar.lock(true)?;
    if !cellar.keystore().exists() {
        return Err(Error::usage("this cellar has no encrypted entries"));
    }
    let k = obtain_keys(&cellar, ctx, true)?.ok_or_else(|| Error::locked("the key is needed"))?;
    let p = ui::new_passphrase(ctx.pass_stdin)?;
    cellar.keystore().change_passphrase(cellar.tmp(), &k, &p)?;
    ui::ok("passphrase changed");
    Ok(exit::OK)
}

fn key(ctx: &Ctx, cmd: KeyCommand) -> Result<u8> {
    let cellar = ctx.open()?;
    let _lock = cellar.lock(true)?;
    if !cellar.keystore().exists() {
        return Err(Error::usage("this cellar has no encrypted entries yet"));
    }
    match cmd {
        KeyCommand::List => {
            let l = cellar.keystore().key_files()?;
            if ctx.json {
                ctx.print_json(&l.iter().map(|(n, _)| n).collect::<Vec<_>>());
            } else if l.is_empty() {
                println!("no key files; only the passphrase unlocks this cellar");
            } else {
                for (n, _) in l {
                    println!("{n}");
                }
            }
        }
        KeyCommand::Add { label, file } => {
            let k = obtain_keys(&cellar, ctx, true)?
                .ok_or_else(|| Error::locked("the key is needed"))?;
            let created = cellar
                .keystore()
                .add_key_file(cellar.tmp(), &k, &label, &file)?;
            if created {
                ui::ok(&format!(
                    "created key file {} and allowed it to unlock the cellar",
                    file.display()
                ));
                ui::warn(
                    "keep it secret and out of the repository; anyone with it can read the encrypted entries",
                );
            } else {
                ui::ok(&format!("{} can now unlock the cellar", file.display()));
            }
        }
        KeyCommand::Rm { label } => {
            cellar.keystore().remove_key_file(&label)?;
            ui::ok(&format!(
                "key file {label:?} can no longer unlock the cellar"
            ));
            ui::note(
                "it could still unlock copies of the cellar from before this change (e.g. in git history)",
            );
        }
    }
    Ok(exit::OK)
}

fn completions(shell: super::Shell) -> Result<u8> {
    use clap::CommandFactory;
    let mut cmd = Cli::command();
    let out = &mut std::io::stdout();
    match shell {
        super::Shell::Bash => {
            clap_complete::generate(clap_complete::Shell::Bash, &mut cmd, "cellar", out)
        }
        super::Shell::Zsh => {
            clap_complete::generate(clap_complete::Shell::Zsh, &mut cmd, "cellar", out)
        }
        super::Shell::Fish => {
            clap_complete::generate(clap_complete::Shell::Fish, &mut cmd, "cellar", out)
        }
        super::Shell::Elvish => {
            clap_complete::generate(clap_complete::Shell::Elvish, &mut cmd, "cellar", out)
        }
        super::Shell::Nushell => {
            clap_complete::generate(clap_complete_nushell::Nushell, &mut cmd, "cellar", out)
        }
    }
    Ok(exit::OK)
}
