use std::process::ExitCode;

use clap::Parser;

fn main() -> ExitCode {
    let cli = cellar::cli::Cli::parse();
    cellar::cli::run(cli)
}
