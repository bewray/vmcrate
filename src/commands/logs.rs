//! `logs` — tail a VM's run log (the docker logs analogue). `compose logs`
//! delegates here once it resolves the project's full VM name.

use crate::ctx::Ctx;
use crate::i18n;
use anyhow::{Context, Result};

/// How many trailing lines to show (docker logs defaults to everything; a
/// tart run log grows unbounded, so a tail is the useful view).
pub const TAIL_LINES: usize = 50;

/// Print the recent log lines for a VM.
pub fn run(ctx: &Ctx, raw_name: &str) -> Result<i32> {
    run_named(ctx, &ctx.normalize_name(raw_name)?)
}

/// Variant for callers that already hold the full VM name (compose).
pub fn run_named(ctx: &Ctx, name: &str) -> Result<i32> {
    let log = ctx.state.log_file(name);
    if !log.is_file() {
        return bail_missing(name);
    }
    let src =
        std::fs::read_to_string(&log).with_context(|| format!("cannot read {}", log.display()))?;
    let lines: Vec<&str> = src.lines().collect();
    let skip = lines.len().saturating_sub(TAIL_LINES);
    for l in &lines[skip..] {
        println!("{}", crate::ui::display_safe(l));
    }
    Ok(0)
}

fn bail_missing(name: &str) -> Result<i32> {
    anyhow::bail!("{}", i18n::t_params("logs.no_file", &[("name", name)]))
}
