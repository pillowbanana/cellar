//! Command line interface.

mod commands;
pub(crate) use commands::Ctx;
pub mod ui;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};

use crate::error::Kind;

/// Exit codes, stable for scripts.
pub mod exit {
    /// Success.
    pub const OK: u8 = 0;
    /// Generic failure (also: cancelled).
    pub const ERROR: u8 = 1;
    /// Invalid command line or request.
    pub const USAGE: u8 = 2;
    /// `status`/`check`: at least one entry is not in sync.
    pub const DRIFT: u8 = 3;
    /// Damaged data was found in the cellar.
    pub const CORRUPT: u8 = 4;
    /// Another cellar process holds the lock.
    pub const BUSY: u8 = 5;
    /// The operation needs the cellar to be unlocked.
    pub const LOCKED: u8 = 6;
}

#[derive(Debug, Parser)]
#[command(
    name = "cellar",
    version,
    about = "Keep chosen files and directories in a verified store next to your NixOS config, and put them back",
    long_about = None,
    after_help = "Run `cellar` without a command to open the interactive interface."
)]
pub struct Cli {
    /// Cellar directory (default: $CELLAR_DIR, then /etc/cellar/config.toml,
    /// then /etc/nixos/cellar).
    #[arg(long, global = true, value_name = "DIR")]
    pub cellar: Option<PathBuf>,

    /// Machine-readable JSON output.
    #[arg(long, global = true)]
    pub json: bool,

    /// Unlock encrypted entries with this age identity file instead of the
    /// passphrase (see `cellar key add`).
    #[arg(long, global = true, value_name = "FILE")]
    pub key_file: Option<PathBuf>,

    /// Read the passphrase from standard input instead of the terminal.
    #[arg(long, global = true)]
    pub passphrase_stdin: bool,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ModeArg {
    /// The destination becomes an exact copy; extra files are removed (into undo).
    Mirror,
    /// Only stored files are written; nothing else is touched.
    Merge,
}

impl From<ModeArg> for crate::config::Mode {
    fn from(m: ModeArg) -> Self {
        match m {
            ModeArg::Mirror => crate::config::Mode::Mirror,
            ModeArg::Merge => crate::config::Mode::Merge,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Shell {
    Bash,
    Zsh,
    Fish,
    Elvish,
    Nushell,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Create an empty cellar.
    Init,

    /// Add paths to an entry (creating it if needed) and save it.
    Add {
        /// Entry name: lowercase letters, digits, '-' and '_'.
        entry: String,
        /// Files or directories to add.
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Gitignore-style pattern to exclude, relative to each path (repeatable).
        #[arg(long, short = 'x', value_name = "PATTERN")]
        exclude: Vec<String>,
        /// Encrypt this entry (only when creating it).
        #[arg(long)]
        encrypt: bool,
        /// Restore mode for a new entry (default from cellar.toml).
        #[arg(long, value_enum)]
        mode: Option<ModeArg>,
        /// Short description for a new entry.
        #[arg(long, short = 'd')]
        description: Option<String>,
        /// Accept files over the size limit and likely secrets in plain entries.
        #[arg(long)]
        force: bool,
        /// Show what would happen without changing anything.
        #[arg(long, short = 'n')]
        dry_run: bool,
    },

    /// Save the live state of entries into the cellar.
    Save {
        /// Entries to save (default: all).
        entries: Vec<String>,
        /// Accept files over the size limit and likely secrets in plain entries.
        #[arg(long)]
        force: bool,
        /// Show what would happen without changing anything.
        #[arg(long, short = 'n')]
        dry_run: bool,
    },

    /// Put stored entries back at their original locations.
    Restore {
        /// Entries to restore (default: all).
        entries: Vec<String>,
        /// Restore this version instead of the current one: an id, a unique
        /// prefix, or ~N for N versions back (single entry only).
        #[arg(long, short = 'v', value_name = "VERSION")]
        version: Option<String>,
        /// Override the entry's restore mode for this run.
        #[arg(long, value_enum)]
        mode: Option<ModeArg>,
        /// Do not ask for confirmation.
        #[arg(long, short = 'y')]
        yes: bool,
        /// Show what would happen without changing anything.
        #[arg(long, short = 'n')]
        dry_run: bool,
        /// Unattended mode (NixOS service): implies --yes, skips encrypted
        /// entries that cannot be unlocked and entries that cannot be
        /// restored, and reports them.
        #[arg(long, hide = true)]
        auto: bool,
    },

    /// Remove an entry from the cellar, or some of its paths. Live files are never touched.
    Rm {
        entry: String,
        /// Paths to remove from the entry (default: remove the whole entry).
        paths: Vec<PathBuf>,
        /// Do not ask for confirmation.
        #[arg(long, short = 'y')]
        yes: bool,
    },

    /// List entries.
    #[command(visible_alias = "ls")]
    List,

    /// Show an entry: paths, settings, current version.
    Show { entry: String },

    /// Change an entry's description, restore mode or encryption.
    Set {
        entry: String,
        #[arg(long, short = 'd')]
        description: Option<String>,
        #[arg(long, value_enum)]
        mode: Option<ModeArg>,
        /// Encrypt every version of the entry.
        #[arg(long, conflicts_with = "decrypt")]
        encrypt: bool,
        /// Store every version of the entry in clear.
        #[arg(long)]
        decrypt: bool,
        /// Do not ask for confirmation.
        #[arg(long, short = 'y')]
        yes: bool,
    },

    /// Compare live files with the cellar.
    #[command(visible_alias = "check")]
    Status {
        /// Entries to check (default: all).
        entries: Vec<String>,
        /// List every changed path.
        #[arg(long)]
        verbose: bool,
    },

    /// Show which files differ between the live system and a version.
    Diff {
        entry: String,
        /// Compare against this version instead of the current one.
        #[arg(long, short = 'v', value_name = "VERSION")]
        version: Option<String>,
    },

    /// List the versions of an entry.
    #[command(visible_alias = "log")]
    History { entry: String },

    /// Make an older version current (as a new version; live files are not touched).
    Checkout { entry: String, version: String },

    /// Drop versions of an entry (default: apply the history settings).
    Prune {
        entry: String,
        versions: Vec<String>,
    },

    /// Check the integrity of the whole cellar.
    Verify,

    /// Delete unreferenced snapshots and objects.
    Gc {
        /// Show what would be deleted without deleting it.
        #[arg(long, short = 'n')]
        dry_run: bool,
    },

    /// Undo a restore (default: the most recent one).
    Undo {
        /// Undo record to apply.
        id: Option<String>,
        /// List the available undo records.
        #[arg(long, conflicts_with_all = ["id", "clear"])]
        list: bool,
        /// Delete every undo record.
        #[arg(long, conflicts_with = "id")]
        clear: bool,
        /// Do not ask for confirmation.
        #[arg(long, short = 'y')]
        yes: bool,
    },

    /// Unlock encrypted entries for a while (kernel keyring).
    Unlock {
        /// Seconds until the key is forgotten.
        #[arg(long, default_value_t = 900)]
        timeout: usize,
    },

    /// Forget the cached key now.
    Lock,

    /// Change the passphrase.
    Passwd,

    /// Manage key files that can unlock the cellar instead of the passphrase.
    #[command(subcommand)]
    Key(KeyCommand),

    /// Open the interactive interface (also: `cellar` with no command).
    Tui,

    /// Watch entries and notify when live files drift from the cellar.
    Watch {
        /// Seconds between full rescans (events are handled immediately).
        #[arg(long, default_value_t = 300)]
        interval: u64,
        /// Do not send desktop notifications, only log.
        #[arg(long)]
        no_notify: bool,
    },

    /// Print shell completions.
    Completions { shell: Shell },
}

#[derive(Debug, Subcommand)]
pub enum KeyCommand {
    /// Allow FILE (an age identity; created if missing) to unlock the cellar.
    Add { label: String, file: PathBuf },
    /// Remove a key file's access.
    Rm { label: String },
    /// List key files.
    List,
}

pub fn run(cli: Cli) -> ExitCode {
    let json = cli.json;
    match commands::dispatch(cli) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            if json {
                let v = serde_json::json!({ "error": e.to_string(), "hint": e.hint() });
                println!("{v}");
            } else {
                ui::error(&e.to_string());
                if let Some(h) = e.hint() {
                    ui::hint(h);
                }
            }
            ExitCode::from(match e.kind() {
                Kind::Error | Kind::Cancelled => exit::ERROR,
                Kind::Usage => exit::USAGE,
                Kind::Corrupt => exit::CORRUPT,
                Kind::Busy => exit::BUSY,
                Kind::Locked => exit::LOCKED,
            })
        }
    }
}
