//! `stop` / `rm` — stopping a VM and removing it with its metadata.

use crate::api;
use crate::ctx::Ctx;
use crate::i18n;
use crate::logging;
use crate::ui;
use anyhow::{Result, bail};
use std::fs;
use std::io::Write;

pub fn stop(ctx: &Ctx, raw_name: &str) -> Result<i32> {
    stop_named(ctx, &ctx.normalize_name(raw_name)?)
}

/// Variant for callers that already hold the full VM name (compose).
pub fn stop_named(ctx: &Ctx, name: &str) -> Result<i32> {
    api::require_backend(&ctx.cfg)?;
    ui::info(i18n::t_params("stop.starting", &[("name", name)]));
    api::stop_quiet(&ctx.cfg, name);
    ctx.state.remove_pid(name);
    logging::audit("vm_stopped", name, "");
    ui::info(i18n::t("stop.done"));
    Ok(0)
}

/// A quiet internal stop (used by the gui/headless restarts).
pub fn stop_quiet(ctx: &Ctx, name: &str) -> Result<()> {
    api::require_backend(&ctx.cfg)?;
    api::stop_quiet(&ctx.cfg, name);
    ctx.state.remove_pid(name);
    Ok(())
}

pub fn rm(ctx: &Ctx, raw_name: Option<String>, force: bool) -> Result<i32> {
    let Some(raw) = raw_name else {
        bail!("provide a VM name");
    };
    rm_named(ctx, &ctx.normalize_name(&raw)?, force)
}

/// Variant for callers that already hold the full VM name (compose).
pub fn rm_named(ctx: &Ctx, name: &str, force: bool) -> Result<i32> {
    let name = name.to_string();
    api::require_backend(&ctx.cfg)?;
    if !force {
        print!("{}", i18n::t_params("rm.confirm", &[("name", &name)]));
        std::io::stdout().flush()?;
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        // accept only an explicit y/Y — anything else keeps the VM
        let a = answer.trim_end_matches(['\r', '\n']);
        if a != "y" && a != "Y" {
            ui::info(i18n::t("rm.cancelled"));
            return Ok(0);
        }
    }
    api::stop_quiet(&ctx.cfg, &name);
    api::delete_quiet(&ctx.cfg, &name);
    // delete_quiet swallows failures — verify the removal before auditing it
    let gone = !api::vm_exists(&ctx.cfg, &name)?;
    let _ = fs::remove_file(ctx.state.conf_file(&name));
    let _ = fs::remove_file(ctx.state.mounts_file(&name));
    ctx.state.remove_pid(&name);
    // the VM sanitized copies are no longer needed; its entry leaves ~/.ssh/config
    let _ = fs::remove_dir_all(ctx.state.sync_root().join(&name));
    if ctx.cfg.ssh_config_sync
        && let Err(e) = crate::sshconfig::rebuild(&ctx.state)
    {
        ui::warn(i18n::t_params(
            "ssh_config.warn",
            &[("error", &format!("{e:#}"))],
        ));
    }
    if gone {
        logging::audit("vm_removed", &name, "");
        ui::info(i18n::t_params("rm.done", &[("name", &name)]));
    } else {
        logging::audit(
            "vm_remove_failed",
            &name,
            "tart delete did not remove the VM",
        );
        bail!("tart delete failed for '{name}' — the metadata was cleaned, check tart list");
    }
    Ok(0)
}
