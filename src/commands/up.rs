//! `up` — start the VM in the background (the `nohup tart run … &` analogue)
//! and wait for an IP.
//!
//! The order mirrors bash exactly: re-check the security policy of every mount
//! before starting, tart set for CPU/RAM, build the run args, spawn a detached
//! process with its log and pid file, wait for an IP, probe the SSH key.

use crate::ctx::Ctx;
use crate::tart;
use crate::ui;
use anyhow::{Result, bail};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

pub fn run(ctx: &Ctx, raw_name: &str, gui: bool) -> Result<i32> {
    let cfg = &ctx.cfg;
    let state = &ctx.state;
    let name = ctx.norm_name(raw_name);
    tart::require_tart(cfg)?;
    state.require_vm(&name)?;

    let os = state.get_conf(&name, "OS", "macos")?;
    let rosetta = state.get_conf(&name, "ROSETTA", "no")?;

    // in tart 2.x CPU/RAM are set via tart set (persistent), not run flags
    let cpu = state.get_conf(&name, "CPU", "4")?;
    let mem = state.get_conf(&name, "MEMORY_MB", "4096")?;
    tart::set_resources(cfg, &name, &cpu, &mem)?;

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

    let mut args = build_run_args(gui, &os, &rosetta, &mounts, &state.sync_root().join(&name));
    args.push(name.clone());

    if tart::vm_running(cfg, &name) {
        bail!("VM '{name}' is already running");
    }

    ui::info(format!("starting: {} run {}", cfg.tart_bin, args.join(" ")));
    let pid = tart::run_detached(cfg, &args, &state.log_file(&name))?;
    state.write_pid(&name, pid)?;

    ui::info(format!(
        "waiting for an IP (up to {}s)...",
        cfg.ip_wait_seconds
    ));
    let mut waited = 0u64;
    let mut ip = String::new();
    while waited < cfg.ip_wait_seconds {
        if let Some(found) = tart::get_ip(cfg, &name) {
            ip = found;
            break;
        }
        thread::sleep(Duration::from_secs(2));
        waited += 2;
    }
    if ip.is_empty() {
        ui::warn(format!(
            "no IP received — check the log: {}",
            state.log_file(&name).display()
        ));
        return Ok(1);
    }
    ui::info(format!("VM '{name}' is running, IP: {ip}"));

    // remember the IP in .conf and refresh the managed ~/.ssh/config block.
    // The extra IP key is harmless for the bash version: get_conf reads only
    // the keys it knows.
    if cfg.ssh_config_sync {
        let refreshed = state
            .set_conf_key(&name, "IP", &ip)
            .and_then(|()| crate::sshconfig::rebuild(state));
        match refreshed {
            Ok(true) => ui::info(format!(
                "updated {}: Host {name}",
                crate::sshconfig::config_path().display()
            )),
            Ok(false) => {}
            Err(e) => ui::warn(format!("cannot update ~/.ssh/config: {e:#}")),
        }
    }

    if !ssh_key_works(state, &name, &ip) {
        ui::info(format!(
            "the SSH key is not installed in the guest yet — run: tartctl keyinstall {name}"
        ));
    }
    Ok(0)
}

/// Pure assembly of the `tart run` arguments (security checks happen before this).
/// tart format: --dir=NAME:HOST_PATH[:ro]; the last argument is the VM name.
pub fn build_run_args(
    gui: bool,
    os: &str,
    rosetta: &str,
    mounts: &[crate::state::Mount],
    vm_sync_root: &Path,
) -> Vec<String> {
    let mut args = Vec::new();
    if !gui {
        args.push("--no-graphics".to_string()); // tart 2.x has no --headless flag
    }
    let guest = crate::platform::GuestOs::parse(os);
    if guest == Some(crate::platform::GuestOs::Linux) && rosetta == "yes" {
        // tart detects the guest type from the VM config itself (--linux is gone in 2.x)
        args.push("--rosetta".to_string());
        args.push("rosetta".to_string());
    }
    for m in mounts {
        if m.host.is_empty() {
            continue;
        }
        // sanitized: the guest receives the secret-free copy, always read-only
        let host = if m.has_flag("sanitize") {
            vm_sync_root.join(&m.alias).to_string_lossy().to_string()
        } else {
            m.host.clone()
        };
        let mut spec = format!("{}:{}", m.alias, host);
        if m.has_flag("ro") || m.has_flag("sanitize") {
            spec.push_str(":ro");
        }
        args.push(format!("--dir={spec}"));
    }
    args
}

/// `ssh -o BatchMode=yes user@ip true` — has the key already been installed in the guest?
fn ssh_key_works(state: &crate::state::State, name: &str, ip: &str) -> bool {
    let user = state.get_conf(name, "SSH_USER", "").unwrap_or_default();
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

#[cfg(test)]
mod tests {
    use crate::state::Mount;

    fn m(host: &str, alias: &str, flags: &str) -> Mount {
        Mount {
            host: host.into(),
            alias: alias.into(),
            flags: flags.into(),
        }
    }

    #[test]
    fn run_args_headless_macos() {
        let args = crate::commands::up::build_run_args(
            false,
            "macos",
            "no",
            &[
                m("/Users/u/Dev/proj", "proj", ""),
                m("/Users/u/docs", "ref", "ro"),
            ],
            std::path::Path::new("/sync"),
        );
        assert_eq!(
            args,
            vec![
                "--no-graphics",
                "--dir=proj:/Users/u/Dev/proj",
                "--dir=ref:/Users/u/docs:ro"
            ]
        );
    }

    #[test]
    fn run_args_gui_and_linux_rosetta() {
        let args = crate::commands::up::build_run_args(
            true,
            "linux",
            "yes",
            &[m("/h/x", "x", "ro,force")],
            std::path::Path::new("/sync"),
        );
        // force never reaches the args — it is a policy flag, not a tart one
        assert_eq!(args, vec!["--rosetta", "rosetta", "--dir=x:/h/x:ro"]);
    }

    #[test]
    fn run_args_sanitized_mount_uses_copy_ro() {
        // vm_sync_root = $STATE_DIR/sync/<vm name>; copy = <vm_sync_root>/<alias>
        let args = crate::commands::up::build_run_args(
            false,
            "macos",
            "no",
            &[m("/Users/u/Dev/proj", "proj", "sanitize")],
            std::path::Path::new("/state/sync/sandbox-x"),
        );
        assert_eq!(
            args,
            vec!["--no-graphics", "--dir=proj:/state/sync/sandbox-x/proj:ro"]
        );
    }
}
