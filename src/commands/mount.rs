//! `mount` — add | list | remove маунтов VM.

use crate::cli::MountAction;
use crate::ctx::Ctx;
use crate::security;
use crate::ui;
use anyhow::{Context as _, Result, bail};
use std::path::Path;

pub fn run(ctx: &Ctx, raw_name: &str, action: Option<MountAction>) -> Result<i32> {
    let name = ctx.norm_name(raw_name);
    if !ctx.state.conf_file(&name).is_file() {
        bail!("VM '{name}' не найдена");
    }
    match action.unwrap_or(MountAction::List) {
        MountAction::Add {
            host,
            alias,
            ro,
            force,
        } => {
            let mut flags = Vec::new();
            if ro {
                flags.push("ro");
            }
            if force {
                flags.push("force");
            }
            add_mount(ctx, &name, &host, alias.as_deref(), &flags.join(","))?;
            ui::warn(format!(
                "маунты применяются при запуске — перезапусти VM: tartctl stop {name} && tartctl up {name}"
            ));
        }
        MountAction::Remove { host } => {
            let resolved = std::fs::canonicalize(&host)
                .with_context(|| format!("remove: путь не существует: {host}"))?;
            let host_s = resolved.to_string_lossy();
            if !ctx.state.remove_mount_entry(&name, &host_s)? {
                ui::info(format!("маунт '{host_s}' не найден"));
                return Ok(0);
            }
            ui::info(format!("удалено: {host_s}"));
        }
        MountAction::List => {
            println!(
                "HOST -> MOUNT NAME [FLAGS] (в гостевой macOS: /Volumes/My Shared Files/<NAME>)"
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
                println!("{} -> {}{}", m.host, m.alias, fl);
            }
        }
    }
    Ok(0)
}

/// Аналог add_mount() из sandbox.sh: проверка безопасности → канонизация →
/// дефолтное имя (последняя компонента пути) → перезапись строки хоста в .mounts.
pub fn add_mount(
    ctx: &Ctx,
    name: &str,
    host: &str,
    alias: Option<&str>,
    flags: &str,
) -> Result<()> {
    let force = flags.split(',').any(|f| f == "force");
    security::check_mount_safety(&ctx.cfg, Path::new(host), force)?;
    let resolved = std::fs::canonicalize(host)?;
    let alias = match alias {
        Some(a) if !a.is_empty() => a.to_string(),
        // если передали путь — используем последнюю компоненту как имя
        _ => resolved
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default(),
    };
    ctx.state
        .add_mount_entry(name, &resolved.to_string_lossy(), &alias, flags)?;
    let fl = if flags.is_empty() {
        String::new()
    } else {
        format!(" ({flags})")
    };
    ui::info(format!(
        "добавлен маунт: {} -> [{alias}]{fl} (в гостевой macOS: /Volumes/My Shared Files/{alias})",
        resolved.display()
    ));
    Ok(())
}
