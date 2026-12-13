//! `stop` / `rm` — stopping a VM and removing it with its metadata.

use crate::api;
use crate::ctx::Ctx;
use crate::i18n;
use crate::logging;
use crate::ui;
use anyhow::{Context as _, Result, bail};
use std::fs;
use std::io::Write;
use std::thread;
use std::time::{Duration, Instant};

/// Stop a VM addressed by the name supplied on the command line.
pub fn stop(ctx: &Ctx, raw_name: &str) -> Result<i32> {
    let name = ctx.normalize_name(raw_name)?;
    // the backend gate stays first: a missing binary is the more fundamental
    // failure and must not be masked by a not-found message
    api::require_backend(&ctx.config_for_vm(&name)?)?;
    require_known(ctx, &name)?;
    stop_named(ctx, &name)
}

/// The CLI commands address a VM by the name the user typed; when neither the
/// state nor the backend knows it, fail with the canonical not-found error.
/// Compose manages its own name set through the *_named variants, so a
/// partially created project can still be stopped/torn down.
fn require_known(ctx: &Ctx, name: &str) -> Result<()> {
    if ctx.state.conf_file(name).is_file() || api::vm_exists(&ctx.cfg, name).unwrap_or(false) {
        return Ok(());
    }
    Err(ctx.state.not_found_error(name))
}

/// Variant for callers that already hold the full VM name (compose).
pub fn stop_named(ctx: &Ctx, name: &str) -> Result<i32> {
    let cfg = ctx.config_for_vm(name)?;
    api::require_backend(&cfg)?;
    stop_vm_checked(ctx, &cfg, name)?;
    if let Ok(values) = ctx.state.read_conf(name)
        && let Some(owner) = values.get("RUN_ID")
    {
        crate::commands::delegate::stop_owned(ctx, owner)?;
    }
    ui::info(i18n::t_params("stop.starting", &[("name", name)]));
    logging::audit("vm_stopped", name, "");
    ui::info(i18n::t("stop.done"));
    Ok(0)
}

/// A quiet internal stop (used by the gui/headless restarts).
pub fn stop_quiet(ctx: &Ctx, name: &str) -> Result<()> {
    let cfg = ctx.config_for_vm(name)?;
    api::require_backend(&cfg)?;
    stop_vm_checked(ctx, &cfg, name)
}

fn stop_vm_checked(ctx: &Ctx, cfg: &crate::config::Config, name: &str) -> Result<()> {
    let timeout = stop_timeout()?;
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| anyhow::anyhow!("stop timeout is out of range"))?;
    stop_until(ctx, cfg, name, deadline, timeout, true)
}

fn stop_until(
    ctx: &Ctx,
    cfg: &crate::config::Config,
    name: &str,
    deadline: Instant,
    timeout: Duration,
    clear_pid: bool,
) -> Result<()> {
    let initial = api::vm_state_checked_timeout(cfg, name, remaining(deadline, name, timeout)?)
        .with_context(|| {
            format!("cannot read backend status for VM '{name}'; metadata and pid were retained")
        })?;
    let _ = remaining(deadline, name, timeout)?;
    match initial.as_deref() {
        Some("stopped") => {
            crate::commands::docker::stop_forward(&ctx.state, name);
            if clear_pid {
                ctx.state.remove_pid(name);
            }
            return Ok(());
        }
        Some("running") => api::stop_checked(cfg, name, remaining(deadline, name, timeout)?)
            .with_context(|| {
                format!("stop request failed for VM '{name}'; metadata and pid were retained")
            })?,
        Some("stopping") => {}
        Some(other) => bail!(
            "cannot stop VM '{name}': unexpected backend state '{other}'; metadata and pid were retained"
        ),
        None => bail!(
            "cannot stop VM '{name}': backend status did not include this VM; metadata and pid were retained"
        ),
    }

    loop {
        let left = remaining(deadline, name, timeout)?;
        let status = api::vm_state_checked_timeout(cfg, name, left).with_context(|| {
            format!("cannot read backend status for VM '{name}'; metadata and pid were retained")
        })?;
        let _ = remaining(deadline, name, timeout)?;
        match status.as_deref() {
            Some("stopped") => {
                crate::commands::docker::stop_forward(&ctx.state, name);
                if clear_pid {
                    ctx.state.remove_pid(name);
                }
                return Ok(());
            }
            Some("running" | "stopping") => {}
            Some(other) => bail!(
                "cannot confirm VM '{name}' stopped: unexpected backend state '{other}'; metadata and pid were retained"
            ),
            None => bail!(
                "cannot confirm VM '{name}' stopped: backend status did not include this VM; metadata and pid were retained"
            ),
        }
        thread::sleep(left.min(Duration::from_millis(250)));
    }
}

fn remaining(deadline: Instant, name: &str, timeout: Duration) -> Result<Duration> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        bail!(
            "timed out after {}s waiting for VM '{name}' to stop; metadata and pid were retained",
            timeout.as_secs()
        );
    }
    Ok(remaining)
}

fn stop_timeout() -> Result<Duration> {
    const DEFAULT_SECONDS: u64 = 30;
    const MAX_SECONDS: u64 = 86_400;
    match std::env::var("VMCRATE_STOP_TIMEOUT_SECONDS") {
        Ok(raw) => {
            let seconds = raw.parse::<u64>().map_err(|_| {
                anyhow::anyhow!(
                    "VMCRATE_STOP_TIMEOUT_SECONDS must be an integer from 1 to {MAX_SECONDS}"
                )
            })?;
            if seconds == 0 || seconds > MAX_SECONDS {
                bail!("VMCRATE_STOP_TIMEOUT_SECONDS must be an integer from 1 to {MAX_SECONDS}");
            }
            Ok(Duration::from_secs(seconds))
        }
        Err(std::env::VarError::NotPresent) => Ok(Duration::from_secs(DEFAULT_SECONDS)),
        Err(error) => Err(error.into()),
    }
}

fn rm_timeout() -> Result<Duration> {
    const DEFAULT_SECONDS: u64 = 60;
    const MAX_SECONDS: u64 = 86_400;
    match std::env::var("VMCRATE_RM_TIMEOUT_SECONDS") {
        Ok(raw) => {
            let seconds = raw.parse::<u64>().map_err(|_| {
                anyhow::anyhow!(
                    "VMCRATE_RM_TIMEOUT_SECONDS must be an integer from 1 to {MAX_SECONDS}"
                )
            })?;
            if seconds == 0 || seconds > MAX_SECONDS {
                bail!("VMCRATE_RM_TIMEOUT_SECONDS must be an integer from 1 to {MAX_SECONDS}");
            }
            Ok(Duration::from_secs(seconds))
        }
        Err(std::env::VarError::NotPresent) => Ok(Duration::from_secs(DEFAULT_SECONDS)),
        Err(error) => Err(error.into()),
    }
}

/// Remove a VM and its metadata, optionally forcing removal when stopped.
pub fn rm(ctx: &Ctx, raw_name: Option<String>, force: bool) -> Result<i32> {
    let Some(raw) = raw_name else {
        bail!("provide a VM name");
    };
    let name = ctx.normalize_name(&raw)?;
    api::require_backend(&ctx.config_for_vm(&name)?)?;
    rm_named(ctx, &name, force)
}

/// Variant for callers that already hold the full VM name (compose).
pub fn rm_named(ctx: &Ctx, name: &str, force: bool) -> Result<i32> {
    let name = name.to_string();
    let cfg = ctx.config_for_vm(&name)?;
    api::require_backend(&cfg)?;
    // a removed clone source does not break existing clones (tart clones are
    // independent copies), but the user should know new ones need the image
    let dependents = ctx.state.image_dependents(&name);
    if !dependents.is_empty() {
        ui::warn(i18n::t_params(
            "rm.dependents",
            &[("name", &name), ("names", &dependents.join(", "))],
        ));
    }
    if !force {
        print!("{}", i18n::t_params("rm.confirm", &[("name", &name)]));
        std::io::stdout().flush()?;
        let line = crate::confirmation::read_confirmation_line()?;
        let answer = String::from_utf8(line.bytes)?;
        // accept only an explicit y/Y — anything else keeps the VM
        let a = answer.trim_end_matches(['\r', '\n']);
        if a != "y" && a != "Y" {
            ui::info(i18n::t("rm.cancelled"));
            return Ok(0);
        }
    }
    let timeout = rm_timeout()?;
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| anyhow::anyhow!("rm timeout is out of range"))?;
    let initial = api::vm_state_checked_timeout(&cfg, &name, remaining(deadline, &name, timeout)?)
        .with_context(|| format!("cannot read backend status for VM '{name}'; VM metadata and SSH host key were retained"))?;
    let _ = remaining(deadline, &name, timeout)?;
    let has_metadata = ctx.state.conf_file(&name).is_file();
    match initial.as_deref() {
        None if has_metadata => {
            // A successful, checked list proves the backend entry is already absent.
            crate::commands::docker::stop_forward(&ctx.state, &name);
        }
        None => return Err(ctx.state.not_found_error(&name)),
        Some("running" | "stopped") => {
            stop_until(ctx, &cfg, &name, deadline, timeout, false)?;
            api::delete_checked_timeout(&cfg, &name, remaining(deadline, &name, timeout)?)
                .with_context(|| format!("backend delete failed for VM '{name}'; metadata and SSH host key were retained"))?;
            let after = api::vm_state_checked_timeout(
                &cfg,
                &name,
                remaining(deadline, &name, timeout)?,
            )
            .with_context(|| {
                format!(
                    "cannot verify deletion of VM '{name}'; metadata and SSH host key were retained"
                )
            })?;
            let _ = remaining(deadline, &name, timeout)?;
            if after.is_some() {
                logging::audit(
                    "vm_remove_failed",
                    &name,
                    "backend delete did not remove the VM",
                );
                bail!(
                    "{} delete did not remove '{name}' — metadata and SSH host key were kept",
                    cfg.backend.as_conf()
                );
            }
        }
        Some(other) => bail!(
            "cannot remove VM '{name}': unexpected or transitional backend state '{other}'; metadata and SSH host key were retained"
        ),
    }
    let _ = fs::remove_file(ctx.state.conf_file(&name));
    let _ = fs::remove_file(ctx.state.mounts_file(&name));
    ctx.state.remove_pid(&name);
    if let Err(e) = crate::ssh::remove_host_key(&ctx.state, &name) {
        ui::warn(format!(
            "could not remove the pinned SSH host key for '{name}': {e:#}"
        ));
    }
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
    logging::audit("vm_removed", &name, "");
    ui::info(i18n::t_params("rm.done", &[("name", &name)]));
    Ok(0)
}
