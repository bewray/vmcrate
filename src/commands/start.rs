//! `start` — start the VM in the background (a detached `tart run …`) and wait
//! for an IP (docker start).
//!
//! The start sequence: re-check the security policy of every mount, set
//! CPU/RAM, build the run args, spawn a detached process with its log and pid
//! file, wait for an IP, probe the SSH key.

use crate::api;
use crate::ctx::Ctx;
use crate::i18n;
use crate::logging;
use crate::ui;
use anyhow::{Result, bail};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

pub fn run(ctx: &Ctx, raw_name: &str, gui: bool) -> Result<i32> {
    run_named(ctx, &ctx.normalize_name(raw_name)?, gui)
}

/// Variant for callers that already hold the full VM name (compose projects
/// use their own prefix). Same start sequence, no re-normalisation.
pub fn run_named(ctx: &Ctx, name: &str, gui: bool) -> Result<i32> {
    let name = name.to_string();
    let cfg = &ctx.cfg;
    let state = &ctx.state;
    api::require_backend(cfg)?;
    state.require_vm(&name)?;

    let os = state.conf_value(&name, "OS", "macos")?;
    let rosetta = state.conf_value(&name, "ROSETTA", "no")?;

    // in tart 2.x CPU/RAM are set via tart set (persistent), not run flags
    let cpu = state.conf_value(&name, "CPU", "4")?;
    let mem = state.conf_value(&name, "MEMORY_MB", "4096")?;
    api::set_resources(cfg, &name, &cpu, &mem)?;

    // re-check the security policy of every mount before starting (fail closed)
    let mounts = state.read_mounts(&name);
    for m in &mounts {
        if m.host.is_empty() {
            continue;
        }
        crate::security::check_mount(cfg, Path::new(&m.host), &m.flags)?;
    }

    // sanitized mounts: fresh copies before the VM starts (fail closed: an rsync failure aborts the start)
    for m in &mounts {
        if m.host.is_empty() || !m.has_flag("sanitize") {
            continue;
        }
        ui::info(format!("syncing the sanitized mount '{}'...", m.alias));
        crate::sanitize::sync_mount(cfg, state, &name, m)?;
    }

    let mut args = api::build_run_args(
        cfg,
        gui,
        &os,
        &rosetta,
        &mounts,
        &state.sync_root().join(&name),
    )?;
    args.push(name.clone());

    if api::vm_running(cfg, &name) {
        bail!(i18n::t_params("start.already_running", &[("name", &name)]));
    }

    ui::info(i18n::t_params(
        "start.starting",
        &[("command", &api::describe_run(cfg, &args))],
    ));
    let pid = api::run_detached(cfg, &args, &state.log_file(&name))?;
    state.write_pid(&name, pid)?;

    ui::info(i18n::t_params(
        "start.waiting_for_ip",
        &[("seconds", &cfg.ip_wait_seconds.to_string())],
    ));
    let mut waited = 0u64;
    let mut ip = String::new();
    while waited < cfg.ip_wait_seconds {
        if let Some(found) = api::vm_ip(cfg, &name) {
            ip = found;
            break;
        }
        thread::sleep(Duration::from_secs(2));
        waited += 2;
    }
    if ip.is_empty() {
        ui::warn(i18n::t_params(
            "start.no_ip",
            &[("path", &state.log_file(&name).display().to_string())],
        ));
        return Ok(1);
    }
    ui::info(i18n::t_params(
        "start.running_with_ip",
        &[("name", &name), ("ip", &ip)],
    ));
    logging::audit("vm_started", &name, &format!("ip={ip}"));

    // remember the IP in .conf and refresh the managed ~/.ssh/config block.
    // The extra IP key is unread by anything else: conf_value reads only the
    // keys it knows.
    if cfg.ssh_config_sync {
        let refreshed = state
            .set_conf_key(&name, "IP", &ip)
            .and_then(|()| crate::sshconfig::rebuild(state));
        match refreshed {
            Ok(true) => ui::info(i18n::t_params(
                "start.ssh_config_updated",
                &[
                    (
                        "path",
                        &crate::sshconfig::config_path().display().to_string(),
                    ),
                    ("name", &name),
                ],
            )),
            Ok(false) => {}
            Err(e) => ui::warn(i18n::t_params(
                "ssh_config.warn",
                &[("error", &format!("{e:#}"))],
            )),
        }
    }

    if !ssh_key_works(state, &name, &ip) {
        ui::info(format!(
            "the SSH key is not installed in the guest yet — run: vmcrate keyinstall {name}"
        ));
    }
    Ok(0)
}

/// `ssh -o BatchMode=yes user@ip true` — has the key already been installed in the guest?
pub fn ssh_key_works(state: &crate::state::State, name: &str, ip: &str) -> bool {
    let user = state.conf_value(name, "SSH_USER", "").unwrap_or_default();
    Command::new("ssh")
        .args(crate::ssh::ssh_opts(state))
        .arg("-o")
        .arg("BatchMode=yes")
        .arg(format!("{user}@{ip}"))
        .arg("true")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}
