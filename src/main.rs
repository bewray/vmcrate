//! vmcrate — sandboxed VM manager for AI agents (thin binary over the library).
//!
//! The library root (`vmcrate::`) is the public API surface; implementation
//! details live in `pub(crate)` modules — the gogpu/wgpu layering.

use clap::Parser;
use vmcrate::{cli, commands, ctx, logging, ui};

fn main() {
    std::process::exit(run());
}

/// Returns the process exit code; errors are printed in exactly one place.
fn run() -> i32 {
    let cli = cli::Cli::parse();
    let ctx = match ctx::Ctx::from_env() {
        Ok(ctx) => ctx,
        Err(e) => {
            eprintln!("ERROR: {e:#}");
            return 1;
        }
    };
    // Operator-plane logging: stderr level comes from the flags, the full
    // debug stream and the audit trail go to files under the state dir. A
    // broken file layer must not kill the command — degrade with a warning.
    if let Err(e) = logging::init(cli.verbose, cli.quiet, &ctx.cfg.state_dir) {
        ui::warn(format!("file logging is disabled: {e:#}"));
    }
    let _root = tracing::info_span!("vmcrate").entered();
    // the interface locale is fixed once — every later message looks it up
    vmcrate::i18n::init(ctx.cfg.locale);
    tracing::debug!("dispatching command");
    match commands::dispatch(&ctx, cli.cmd) {
        // the exit code propagates to the shell (e.g. `up` without an IP returns 1)
        Ok(code) => code,
        Err(e) => {
            eprintln!("ERROR: {e:#}");
            1
        }
    }
}
