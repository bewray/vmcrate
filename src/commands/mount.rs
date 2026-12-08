//! `mount` — add | list | remove for VM mounts.

use crate::cli::MountAction;
use crate::ctx::Ctx;
use crate::ui;
use anyhow::{Context as _, Result};

pub fn run(ctx: &Ctx, raw_name: &str, action: Option<MountAction>) -> Result<i32> {
    let name = ctx.norm_name(raw_name);
    ctx.state.require_vm(&name)?;
    match action.unwrap_or(MountAction::List) {
        MountAction::Add {
            host,
            alias,
            ro,
            force,
            sanitize,
        } => {
            let mut flags = Vec::new();
            if ro {
                flags.push("ro");
            }
            if force {
                flags.push("force");
            }
            if sanitize {
                flags.push("sanitize");
            }
            let m = crate::mounts::add_mount(
                &ctx.cfg,
                &ctx.state,
                &name,
                &host,
                alias.as_deref(),
                &flags.join(","),
            )?;
            if sanitize {
                // build the copy right away — rsync errors surface before the VM starts
                ui::info(format!(
                    "building the sanitized copy {} -> {}...",
                    m.host,
                    ctx.state.sync_dir(&name, &m.alias).display()
                ));
                crate::sanitize::sync_mount(&ctx.cfg, &ctx.state, &name, &m)?;
                ui::info("the copy is ready (secret-free)");
                ui::warn(
                    "a sanitized mount is read-only in the guest; changes never flow back to the original",
                );
            }
            ui::warn(format!(
                "mounts are applied on start — restart the VM: tartctl stop {name} && tartctl up {name}"
            ));
        }
        MountAction::Remove { host } => {
            let resolved = std::fs::canonicalize(&host)
                .with_context(|| format!("remove: the path does not exist: {host}"))?;
            let host_s = resolved.to_string_lossy();
            if !ctx.state.remove_mount_entry(&name, &host_s)? {
                ui::info(format!("mount '{host_s}' not found"));
                return Ok(0);
            }
            ui::info(format!("removed: {host_s}"));
        }
        MountAction::List => {
            let guest = ctx
                .state
                .get_conf(&name, "OS", "macos")
                .ok()
                .and_then(|os| crate::platform::GuestOs::parse(&os))
                .unwrap_or(crate::platform::GuestOs::Macos);
            println!(
                "HOST -> MOUNT NAME [FLAGS] (guest mount root: {})",
                guest.mount_root()
            );
            for m in ctx.state.read_mounts(&name) {
                if m.host.is_empty() {
                    continue;
                }
                let fl = if m.flags.is_empty() {
                    String::new()
                } else {
                    format!(" [{}]", m.flags)
                };
                println!(
                    "{} -> {}{}  # guest: {}",
                    m.host,
                    m.alias,
                    fl,
                    guest.guest_mount_path(&m.alias)
                );
            }
        }
    }
    Ok(0)
}
