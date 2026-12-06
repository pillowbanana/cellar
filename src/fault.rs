//! Fault injection for the crash-safety tests (GUARANTEES §4).
//!
//! When the environment variable `CELLAR_TEST_FAULT` names a failure point,
//! the process aborts right there — no destructors, no cleanup — exactly as
//! if the power had been cut. The test suite runs every write path with every
//! point in turn and then checks that the cellar holds the old or the new
//! state, never a mix.

pub fn point(name: &str) {
    if let Some(v) = std::env::var_os("CELLAR_TEST_FAULT")
        && v == name
    {
        eprintln!("cellar: injected fault at {name}");
        std::process::abort();
    }
}
