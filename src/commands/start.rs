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

/// Start a VM and wait until it is reachable.
pub fn run(ctx: &Ctx, raw_name: &str, gui: bool, headless: bool) -> Result<i32> {
    run_named(ctx, &ctx.normalize_name(raw_name)?, gui, headless)
}

/// Variant for callers that already hold the full VM name (compose projects
/// use their own prefix). Same start sequence, no re-normalisation.
pub fn run_named(ctx: &Ctx, name: &str, gui: bool, headless: bool) -> Result<i32> {
    if gui && headless {
        bail!("--gui and --headless are mutually exclusive");
    }
    let name = name.to_string();
    let state = &ctx.state;
    #[cfg(windows)]
    crate::security::require_no_unverified_stored_mounts(state, &name)?;
    let vm_cfg = ctx.config_for_vm(&name)?;
    let cfg = &vm_cfg;
    api::backend_host_supported_for_kind(cfg, cfg.backend)?;
    api::require_backend(cfg)?;
    let stored_gui = state.conf_value(&name, "GUI", "no")? == "yes";
    let gui = if gui {
        true
    } else if headless {
        false
    } else {
        stored_gui
    };
    state.require_vm(&name)?;

    // Safe agent runs use an FD-backed host policy network. Ordinary Tart
    // start selects Tart's default shared NAT network, so fail before any VM
    // resource or state mutation when the run is marked host-mediated.
    if state.conf_value(&name, "RUN_NETWORK_POLICY", "")? == "host-mediated-v1" {
        bail!(
            "VM '{name}' is managed by the isolated agent runtime; use `vmcrate run resume` instead of ordinary start"
        );
    }

    let os = state.conf_value(&name, "OS", &cfg.default_os)?;
    let guest = crate::platform::validate_guest_os(&os)?;
    api::guest_supported(cfg, guest)?;
    let rosetta = state.conf_value(&name, "ROSETTA", "no")?;
    #[cfg(not(windows))]
    let mounts = state.read_mounts(&name);
    // Even after the metadata check, never read or apply a Windows mount
    // entry. The Backend's own guard rejects manually supplied push markers.
    #[cfg(windows)]
    let mounts: Vec<crate::state::Mount> = Vec::new();
    api::validate_features(cfg, gui, &rosetta, &mounts)?;

    // Do not mutate persistent resources or refreshed mount copies on a
    // repeated start. Keep the legacy already-running error contract.
    match api::vm_state_checked_timeout(cfg, &name, api::backend_query_timeout()?)?.as_deref() {
        Some("running") => {
            bail!(i18n::t_params("start.already_running", &[("name", &name)]));
        }
        Some("stopped") => {}
        Some(other) => {
            bail!("cannot start VM '{name}': unexpected backend state '{other}'");
        }
        None => {
            bail!("cannot start VM '{name}': backend status did not include this VM");
        }
    }

    // in tart 2.x CPU/RAM are set via tart set (persistent), not run flags
    let cpu = state.conf_value(&name, "CPU", "4")?;
    let mem = state.conf_value(&name, "MEMORY_MB", "4096")?;
    api::set_resources(cfg, &name, &cpu, &mem)?;

    // re-check the security policy of every mount before starting (fail closed)
    for m in &mounts {
        if m.host.is_empty() {
            continue;
        }
        crate::security::check_mount_alias(&m.alias)?;
        crate::security::check_mount(cfg, Path::new(&m.host), &m.flags)?;
    }

    // sanitized mounts: fresh copies before the VM starts (fail closed: an rsync failure aborts the start)
    for m in &mounts {
        if m.host.is_empty() || !m.has_flag("sanitize") {
            continue;
        }
        ui::info(i18n::t_params(
            "start.syncing_sanitized",
            &[("alias", m.alias.as_str())],
        ));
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
    if !mounts.is_empty() {
        ui::info(format!("guest mount root: {}", guest.mount_root()));
    }
    logging::audit("vm_started", &name, &format!("ip={ip}"));

    // Tart exposes Linux shares through one virtio-fs device tagged
    // `com.apple.virtio-fs.automount`; the guest image does not mount it, so
    // `/mnt/shared/<alias>` would not exist. Mount it once at the documented
    // root; `mountpoint` keeps a repeat start idempotent.
    if guest == crate::platform::GuestOs::Linux && !mounts.is_empty() {
        match crate::ssh::run_expect_ssh(cfg, state, &name, LINUX_SHARE_MOUNT_CMD) {
            Ok(()) => ui::info("Linux shared folders mounted at /mnt/shared"),
            Err(error) => ui::warn(format!(
                "Linux shared folders were not mounted automatically — run in the guest: {LINUX_SHARE_MOUNT_CMD} ({error:#})"
            )),
        }
    }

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
        ui::info(i18n::t_params(
            "start.key_not_installed",
            &[("name", &name)],
        ));
    } else if crate::commands::docker::enabled(ctx, &name)
        && let Err(error) = crate::commands::docker::start_forward(ctx, cfg, &name, &ip)
    {
        ui::warn(format!(
            "host Docker access for '{name}' could not be started: {error:#}"
        ));
    }
    Ok(0)
}

/// `ssh -o BatchMode=yes user@ip true` — has the key already been installed in the guest?
pub fn ssh_key_works(state: &crate::state::State, name: &str, ip: &str) -> bool {
    let user = state.conf_value(name, "SSH_USER", "").unwrap_or_default();
    Command::new("ssh")
        .args(crate::ssh::ssh_opts(state, name))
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

/// One-shot mount of Tart's Linux virtio-fs automount device.
const LINUX_SHARE_MOUNT_CMD: &str = "sudo mkdir -p /mnt/shared; mountpoint -q /mnt/shared || sudo mount -t virtiofs com.apple.virtio-fs.automount /mnt/shared";

#[cfg(test)]
mod tests {
    use super::LINUX_SHARE_MOUNT_CMD;

    #[test]
    fn linux_share_mount_command_targets_the_automount_tag() {
        assert!(LINUX_SHARE_MOUNT_CMD.contains("com.apple.virtio-fs.automount"));
        assert!(LINUX_SHARE_MOUNT_CMD.contains("/mnt/shared"));
        assert!(LINUX_SHARE_MOUNT_CMD.contains("mountpoint -q"));
    }
}
