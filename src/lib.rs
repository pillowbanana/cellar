//! cellar — keep chosen files and directories in a verified store next to
//! your NixOS configuration, and put them back.
//!
//! The on-disk format is specified in `docs/FORMAT.md`, and the guarantees
//! every module must uphold in `docs/GUARANTEES.md`. Comments in the code
//! refer to them as `FORMAT §n` and `G<n>`.

pub mod cli;
pub mod config;
pub mod crypto;
pub mod error;
pub mod fault;
pub mod fsx;
pub mod hash;
pub mod ops;
pub mod paths;
pub mod store;
pub mod tui;
pub mod units;
pub mod users;
pub mod watch;
