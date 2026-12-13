//! `ssh` / `exec` / `keyinstall` / `ip` — everything that needs guest access.

use crate::api::{self, BackendKind};
use crate::ctx::Ctx;
use crate::i18n;
use crate::ssh::ssh_opts;
use crate::ui;
use anyhow::{Context as _, Result, bail};
use std::fs;
use std::process::Command;

/// `ssh <name>` — interactive login (exec semantics: the exit code passes through).
pub fn ssh(ctx: &Ctx, raw_name: &str) -> Result<i32> {
    let name = ctx.normalize_name(raw_name)?;
    ssh_named(ctx, &name)
}

/// Variant for callers that already hold the full VM name (compose).
pub fn ssh_named(ctx: &Ctx, name: &str) -> Result<i32> {
    let ip = ctx.require_running(name)?;
    let user = ctx.state.conf_value(name, "SSH_USER", "")?;
    let status = Command::new("ssh")
        .args(ssh_opts(&ctx.state, name))
        .arg(format!("{user}@{ip}"))
        .status()
        .context("failed to spawn ssh")?;
    Ok(exit_code(&status))
}

/// `exec <name> <command...>` — run a command without logging in; BatchMode (key required).
pub fn exec(ctx: &Ctx, raw_name: &str, command: Vec<String>) -> Result<i32> {
    exec_named(ctx, &ctx.normalize_name(raw_name)?, command)
}

/// Variant for callers that already hold the full VM name (compose).
pub fn exec_named(ctx: &Ctx, name: &str, command: Vec<String>) -> Result<i32> {
    let cfg = ctx.config_for_vm(name)?;
    if api::vm_backend_kind(&cfg, name)? == BackendKind::Micro {
        if api::vm_state_checked(&cfg, name)?.as_deref() != Some("running") {
            bail!("VM '{name}' is not running. Try: vmcrate start {name}");
        }
        let mut cmd = crate::backends::micro::vmicro_command(&cfg);
        cmd.args(["exec", "--name", name, "--"]).args(command);
        let status = cmd.status().context("failed to spawn vmicro exec")?;
        return Ok(exit_code(&status));
    }
    let ip = ctx.require_running(name)?;
    let user = ctx.state.conf_value(name, "SSH_USER", "")?;
    // Preserve the legacy no-command behavior: OpenSSH receives an empty
    // remote command, while non-empty vectors use one POSIX-quoted command.
    let command = if command.is_empty() {
        vec![String::new()]
    } else {
        command
    };
    let remote_command = if command.len() == 1 && command[0].is_empty() {
        String::new()
    } else {
        crate::ssh::quote_remote_argv(&command)
    };
    let status = Command::new("ssh")
        .args(ssh_opts(&ctx.state, name))
        .arg("-o")
        .arg("BatchMode=yes")
        .arg(format!("{user}@{ip}"))
        .arg(remote_command)
        .status()
        .context("failed to spawn ssh")?;
    let code = exit_code(&status);
    if code == 255 {
        ui::warn(format!(
            "ssh could not run the command — install the sandbox key first: vmcrate keyinstall {name}"
        ));
    }
    Ok(code)
}

/// `keyinstall <name>` — install the public key into the guest (once, after create+up).
pub fn keyinstall(ctx: &Ctx, raw_name: &str) -> Result<i32> {
    keyinstall_named(ctx, &ctx.normalize_name(raw_name)?)
}

/// Variant for callers that already hold the full VM name (compose).
pub fn keyinstall_named(ctx: &Ctx, name: &str) -> Result<i32> {
    let name = name.to_string();
    ctx.require_running(&name)?;
    let pub_key = ctx.state.ssh_pub_key();
    if !pub_key.is_file() {
        bail!(i18n::t("keyinstall.no_key"));
    }
    ui::info(i18n::t_params("keyinstall.starting", &[("name", &name)]));
    // the key is passed inside the command: stdin redirection through the expect
    // spawn never reached ssh
    let pubkey = fs::read_to_string(&pub_key)?.trim_end().to_string();
    let remote = format!(
        "mkdir -p ~/.ssh && chmod 700 ~/.ssh && echo '{pubkey}' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"
    );
    crate::ssh::run_expect_ssh(&ctx.cfg, &ctx.state, &name, &remote).with_context(|| {
        format!(
            "keyinstall into '{name}' failed — check the guest password (vmcrate create --pass) or log in once: vmcrate ssh {name}"
        )
    })?;
    ui::info(i18n::t_params("keyinstall.done", &[("name", &name)]));
    Ok(0)
}

/// `ip <name>` — show the VM IP.
pub fn ip_cmd(ctx: &Ctx, raw_name: &str) -> Result<i32> {
    let name = ctx.normalize_name(raw_name)?;
    let ip = api::vm_ip(&ctx.cfg, &name).unwrap_or_default();
    if ip.is_empty() {
        bail!("VM '{name}' is not running or its IP is unavailable");
    }
    println!("{ip}");
    Ok(0)
}

fn exit_code(status: &std::process::ExitStatus) -> i32 {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        status
            .code()
            .or_else(|| status.signal().map(|s| 128 + s))
            .unwrap_or(1)
    }
    // Windows has no POSIX signals (the ROADMAP §8 seam): the exit code is
    // all OpenSSH ever reports there.
    #[cfg(not(unix))]
    {
        status.code().unwrap_or(1)
    }
}
