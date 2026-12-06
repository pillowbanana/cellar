//! The operations behind the commands. They never prompt and never print:
//! they return plans and reports, and the CLI or TUI talks to the user.

pub mod diff;
pub mod gc;
pub mod history;
pub mod materialize;
pub mod reencode;
pub mod restore;
pub mod save;
pub mod scan;
pub mod secrets;
pub mod status;
pub mod undo;
pub mod verify;

use crate::error::Result;
use crate::store::entry::EntryDef;
use crate::store::snapshot::SnapId;

/// See [`history::resolve`].
pub fn resolve_version(def: &EntryDef, name: &str, sel: Option<&str>) -> Result<SnapId> {
    history::resolve(def, name, sel)
}
