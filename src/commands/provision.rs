//! `provision` — run idempotent bootstrap steps inside the guest.

use crate::ctx::Ctx;
use crate::ui;
use anyhow::Result;

/// Run the selected idempotent bootstrap steps inside a VM.
pub fn run(
    ctx: &Ctx,
    raw_name: &str,
    scripts: &[String],
    force: bool,
    only: Option<&str>,
) -> Result<i32> {
    let name = ctx.normalize_name(raw_name)?;
    ctx.state.require_vm(&name)?;
    let executed = crate::provision::run_steps(&ctx.cfg, &ctx.state, &name, scripts, force, only)?;
    ui::info(format!(
        "provisioning finished: {executed} step(s) executed"
    ));
    Ok(0)
}
