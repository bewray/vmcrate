//! `cp` — copy files between the host and a VM (the docker cp syntax):
//! `vmcrate cp <vm>:<guest path> <host path>` pulls, the reverse pushes.
//! The guest path travels as a separate scp argument — no shell, so guest
//! metacharacters stay inert.

use crate::ctx::Ctx;
use anyhow::{Result, bail};
use std::net::IpAddr;
use std::process::Command;

/// Split `<vm>:<guest path>`; None when the spec is a plain host path.
fn parse_spec(spec: &str) -> Option<(String, String)> {
    let (name, path) = spec.split_once(':')?;
    if name.is_empty() || path.is_empty() {
        return None;
    }
    Some((name.to_string(), path.to_string()))
}

pub fn run(ctx: &Ctx, source: &str, destination: &str) -> Result<i32> {
    let (vm, guest, other, push) = match (parse_spec(source), parse_spec(destination)) {
        (Some((vm, guest)), None) => (vm, guest, destination.to_string(), false),
        (None, Some((vm, guest))) => (vm, guest, source.to_string(), true),
        (None, None) => {
            bail!("neither side names a VM — use '<vm>:<guest path>' on exactly one side")
        }
        (Some(_), Some(_)) => {
            bail!("both sides name a VM — one side must be a host path")
        }
    };
    let name = ctx.normalize_name(&vm)?;
    let ip = ctx.require_running(&name)?;
    let user = ctx.state.conf_value(&name, "SSH_USER", "admin")?;
    crate::security::check_ssh_user(&user)?;

    let mut cmd = Command::new("scp");
    cmd.args(crate::ssh::ssh_opts(&ctx.state, &name));
    // Use the VM's live IP directly instead of relying on the user's SSH
    // config alias. OpenSSH may resolve its config from the account database
    // rather than the process HOME, while vmcrate can intentionally use an
    // isolated HOME/state directory (for example in tests and automation).
    let host = match ip.parse::<IpAddr>() {
        Ok(IpAddr::V6(addr)) => format!("{user}@[{addr}]"),
        _ => format!("{user}@{ip}"),
    };
    let spec = format!("{host}:{guest}");
    if push {
        cmd.arg(other).arg(spec);
    } else {
        cmd.arg(spec).arg(other);
    }
    let status = cmd
        .status()
        .map_err(|e| anyhow::anyhow!("cannot spawn scp: {e}"))?;
    if !status.success() {
        bail!("scp failed ({status})");
    }
    Ok(0)
}
