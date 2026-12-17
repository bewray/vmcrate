/// `restart` — stop a running VM and start it again (docker restart). A
/// stopped VM is simply started. `--gui`/`--headless` switch the display mode
/// on the way (tart cannot attach a window to a running headless VM, so a
/// mode switch is always a restart); without flags the current mode is kept.
use crate::api::{RunMode, detect_run_mode, ps_lines};
use crate::ctx::Ctx;
use crate::i18n;
use crate::ui;
use anyhow::{Result, bail};

/// Restart a VM, optionally changing its display mode.
pub fn run(ctx: &Ctx, raw_name: &str, gui: bool, headless: bool) -> Result<i32> {
    if gui && headless {
        bail!("--gui and --headless are mutually exclusive");
    }
    run_named_full(ctx, &ctx.normalize_name(raw_name)?, gui, headless)
}

/// Variant for callers that already hold the full VM name (compose).
pub fn run_named(ctx: &Ctx, name: &str) -> Result<i32> {
    run_named_full(ctx, name, false, false)
}

fn run_named_full(ctx: &Ctx, name: &str, gui: bool, headless: bool) -> Result<i32> {
    #[cfg(windows)]
    crate::security::require_no_unverified_stored_mounts(&ctx.state, name)?;
    let cfg = ctx.config_for_vm(name)?;
    if ctx.state.conf_value(name, "RUN_NETWORK_POLICY", "")? == "host-mediated-v1" {
        bail!(
            "VM '{name}' is managed by the isolated agent runtime; use `vmcrate run resume` instead of ordinary restart"
        );
    }
    let state = crate::api::vm_state(&cfg, name);
    let ps = ps_lines();
    let current = detect_run_mode(&cfg, state.as_deref(), &ps, name);

    // resolve the target display mode: a flag wins, otherwise keep what runs
    let explicit = gui || headless;
    let target = if gui {
        Some(RunMode::Gui)
    } else if headless {
        Some(RunMode::Headless)
    } else {
        current
    };

    if let Some(current) = current {
        // an explicit --gui/--headless on a VM already in that mode is a no-op;
        // a plain `restart` always restarts (docker semantics)
        if explicit && Some(current) == target {
            let key = match current {
                RunMode::Gui => "restart.already_gui",
                RunMode::Headless => "restart.already_headless",
            };
            ui::info(i18n::t_params(key, &[("name", name)]));
            return Ok(0);
        }
        ui::info(i18n::t_params("restart.restarting", &[("name", name)]));
        super::lifecycle::stop_named(ctx, name)?;
    }

    let gui_target = target == Some(RunMode::Gui);
    super::start::run_named(ctx, name, gui_target, !gui_target)
}
