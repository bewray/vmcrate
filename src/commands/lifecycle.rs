//! `stop` / `destroy` — stopping a VM and deleting it with its metadata.

use crate::ctx::Ctx;
use crate::tart;
use crate::ui;
use anyhow::{Result, bail};
use std::fs;
use std::io::Write;

pub fn stop(ctx: &Ctx, raw_name: &str) -> Result<i32> {
    let name = ctx.norm_name(raw_name);
    tart::require_tart(&ctx.cfg)?;
    ui::info(format!("stopping {name}..."));
    tart::stop_quiet(&ctx.cfg, &name);
    ctx.state.remove_pid(&name);
    ui::info("stopped");
    Ok(0)
}

/// A quiet internal stop (used by the gui/headless restarts).
pub fn stop_quiet(ctx: &Ctx, name: &str) -> Result<()> {
    tart::require_tart(&ctx.cfg)?;
    tart::stop_quiet(&ctx.cfg, name);
    ctx.state.remove_pid(name);
    Ok(())
}

pub fn destroy(ctx: &Ctx, raw_name: Option<String>, force: bool) -> Result<i32> {
    let Some(raw) = raw_name else {
        bail!("provide a VM name");
    };
    let name = ctx.norm_name(&raw);
    tart::require_tart(&ctx.cfg)?;
    if !force {
        print!("Delete the VM {name} along with its disk? [y/N] ");
        std::io::stdout().flush()?;
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        // the bash check: [[ "$answer" =~ ^[Yy]$ ]]
        let a = answer.trim_end_matches(['\r', '\n']);
        if a != "y" && a != "Y" {
            ui::info("cancelled");
            return Ok(0);
        }
    }
    tart::stop_quiet(&ctx.cfg, &name);
    tart::delete_quiet(&ctx.cfg, &name);
    let _ = fs::remove_file(ctx.state.conf_file(&name));
    let _ = fs::remove_file(ctx.state.mounts_file(&name));
    ctx.state.remove_pid(&name);
    // the VM sanitized copies are no longer needed; its entry leaves ~/.ssh/config
    let _ = fs::remove_dir_all(ctx.state.sync_root().join(&name));
    if ctx.cfg.ssh_config_sync
        && let Err(e) = crate::sshconfig::rebuild(&ctx.state)
    {
        ui::warn(format!("cannot update ~/.ssh/config: {e:#}"));
    }
    ui::info(format!("VM '{name}' deleted"));
    Ok(0)
}
