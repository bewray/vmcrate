//! `mount` — add | list | remove for VM mounts.

use crate::cli::MountAction;
use crate::ctx::Ctx;
use crate::ui;
use anyhow::{Context as _, Result, bail};

/// List, add, or remove mounts for a VM.
pub fn run(ctx: &Ctx, raw_name: &str, action: Option<MountAction>) -> Result<i32> {
    if matches!(&action, Some(MountAction::Add { .. })) {
        crate::security::require_host_mount_admission()?;
    }
    let name = ctx.normalize_name(raw_name)?;
    ctx.state.require_vm(&name)?;
    let vm_cfg = ctx.config_for_vm(&name)?;
    match action.unwrap_or(MountAction::List) {
        MountAction::Add {
            host,
            alias,
            extra_paths,
            ro,
            force,
            sanitize,
        } => {
            // The legacy positional form (`add PATH [ALIAS]`) and the
            // repeatable `--path PATH[:ALIAS][:flags]` produce the same list.
            let mut specs_src: Vec<String> = Vec::new();
            if let Some(h) = &host {
                let mut s = h.clone();
                if let Some(a) = alias.as_deref().filter(|a| !a.is_empty()) {
                    s.push(':');
                    s.push_str(a);
                }
                specs_src.push(s);
            }
            specs_src.extend(extra_paths.iter().cloned());
            if specs_src.is_empty() {
                bail!(
                    "provide a path: vmcrate mount {name} add <folder> [--path PATH[:ALIAS][:flags]]..."
                );
            }
            let mut specs = crate::mounts::parse_mount_specs(&specs_src)?;
            // CLI flags apply to every path of the call unless it carries its own
            let cli_flags: Vec<&str> = [
                ro.then_some("ro"),
                force.then_some("force"),
                sanitize.then_some("sanitize"),
            ]
            .into_iter()
            .flatten()
            .collect();
            for s in &mut specs {
                for f in &cli_flags {
                    if !s.flags.split(',').any(|g| g == *f) {
                        if s.flags.is_empty() {
                            s.flags = (*f).to_string();
                        } else {
                            s.flags.push(',');
                            s.flags.push_str(f);
                        }
                    }
                }
            }
            crate::mounts::check_alias_collisions(&specs)?;
            let requested_mounts: Vec<_> = specs
                .iter()
                .map(|s| crate::state::Mount {
                    host: s.host.clone(),
                    alias: s.alias.clone(),
                    flags: s.flags.clone(),
                })
                .collect();
            crate::api::validate_features(&vm_cfg, false, "no", &requested_mounts)?;
            let mut added = Vec::new();
            for s in &specs {
                added.push(crate::mounts::add_mount(
                    &vm_cfg,
                    &ctx.state,
                    &name,
                    &s.host,
                    Some(&s.alias),
                    &s.flags,
                )?);
            }
            // sanitized copies are built right away — rsync errors surface
            // before the VM starts (fail closed)
            let sanitized: Vec<_> = added.iter().filter(|m| m.has_flag("sanitize")).collect();
            for m in &sanitized {
                ui::info(format!(
                    "building the sanitized copy {} -> {}...",
                    m.host,
                    ctx.state.sync_dir(&name, &m.alias).display()
                ));
                crate::sanitize::sync_mount(&ctx.cfg, &ctx.state, &name, m)?;
            }
            if !sanitized.is_empty() {
                ui::info("the sanitized copies are ready (secret-free)");
                ui::warn(
                    "a sanitized mount is read-only in the guest; changes never flow back to the original",
                );
            }
            ui::warn(format!(
                "mounts are applied on start — restart the VM: vmcrate stop {name} && vmcrate start {name}"
            ));
        }
        MountAction::Remove { host, alias } => match (host, alias) {
            (Some(h), None) => {
                let resolved = std::fs::canonicalize(&h)
                    .with_context(|| format!("remove: the path does not exist: {h}"))?;
                let host_s = resolved.to_string_lossy().to_string();
                if ctx.state.remove_mount_entry(&name, &host_s)? {
                    ui::info(format!("removed: {host_s}"));
                } else {
                    ui::info(format!("mount '{host_s}' not found"));
                }
            }
            (None, Some(a)) => {
                if ctx.state.remove_mount_entry_by_alias(&name, &a)? {
                    ui::info(format!("removed: {a} (alias)"));
                } else {
                    ui::info(format!("mount '{a}' not found (alias)"));
                }
            }
            _ => bail!("remove needs exactly one of: a host path or --alias ALIAS"),
        },
        MountAction::List => {
            let guest = ctx
                .state
                .conf_value(&name, "OS", &ctx.cfg.default_os)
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
