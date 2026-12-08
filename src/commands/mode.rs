//! `gui` / `headless` — display mode switching.
//!
//! tart cannot attach a window to an already running headless VM, so switching
//! the mode means stop + start again (mounts and the SSH key survive).

use crate::ctx::Ctx;
use crate::tart::{RunMode, detect_run_mode, ps_lines};
use crate::ui;
use anyhow::Result;

pub fn gui(ctx: &Ctx, raw_name: &str) -> Result<i32> {
    let name = ctx.norm_name(raw_name);
    match run_mode(ctx, &name) {
        Some(RunMode::Gui) => {
            ui::info(format!(
                "VM '{name}' is already running with graphics — the window is open"
            ));
            return Ok(0);
        }
        Some(RunMode::Headless) => {
            ui::info(format!(
                "VM '{name}' is running headless — restarting with graphics (guest SSH sessions will be interrupted)..."
            ));
            super::lifecycle::stop_quiet(ctx, &name)?;
        }
        None => {}
    }
    super::up::run(ctx, &name, true)
}

pub fn headless(ctx: &Ctx, raw_name: &str) -> Result<i32> {
    let name = ctx.norm_name(raw_name);
    match run_mode(ctx, &name) {
        Some(RunMode::Headless) => {
            ui::info(format!("VM '{name}' is already running headless"));
            return Ok(0);
        }
        Some(RunMode::Gui) => {
            ui::info(format!(
                "VM '{name}' is running with graphics — restarting headless (guest SSH sessions will be interrupted)..."
            ));
            super::lifecycle::stop_quiet(ctx, &name)?;
        }
        None => {}
    }
    super::up::run(ctx, &name, false)
}

/// Mode of the running instance from the tart run cmdline; None means not running.
fn run_mode(ctx: &Ctx, name: &str) -> Option<RunMode> {
    let state = crate::tart::vm_state(&ctx.cfg, name);
    let ps = ps_lines();
    detect_run_mode(state.as_deref(), &ps, name)
}
