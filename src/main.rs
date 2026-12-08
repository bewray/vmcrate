//! tartctl — sandboxed Tart VM manager for AI agents.
//! Rust port of the bash version (Infra/tart-sandbox/sandbox.sh), full parity.

mod cli;
mod commands;
mod config;
mod ctx;
mod fsx;
mod mounts;
mod platform;
mod sanitize;
mod security;
mod ssh;
mod sshconfig;
mod state;
mod tart;
mod ui;

#[cfg(test)]
mod testutil;

use clap::Parser;

fn main() {
    std::process::exit(run());
}

/// Returns the process exit code; errors are printed in exactly one place.
fn run() -> i32 {
    let cmd = cli::Cli::parse().cmd;
    let ctx = match ctx::Ctx::from_env() {
        Ok(ctx) => ctx,
        Err(e) => {
            eprintln!("ERROR: {e:#}");
            return 1;
        }
    };
    match commands::dispatch(&ctx, cmd) {
        // the exit code propagates like in bash (e.g. `up` without an IP returns 1)
        Ok(code) => code,
        Err(e) => {
            eprintln!("ERROR: {e:#}");
            1
        }
    }
}
