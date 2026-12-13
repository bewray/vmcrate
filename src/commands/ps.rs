//! `ps` — a table (docker ps) of all sandboxes from the state files + the honest tart status.

use crate::api;
use crate::ctx::Ctx;
use anyhow::Result;
use std::fs;

/// Print a table of VMs and their current states.
pub fn run(ctx: &Ctx) -> Result<i32> {
    api::require_backend(&ctx.cfg)?;
    println!(
        "{:<28} {:<8} {:<9} {:<8} {:<6} {:<16} MOUNTS",
        "NAME", "OS", "STATE", "BACKEND", "MODE", "IP"
    );
    let mut names: Vec<String> = Vec::new();
    for entry in fs::read_dir(&ctx.state.dir)? {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                crate::ui::warn(format!(
                    "ps: skipping an unreadable entry in {}: {error:#}",
                    ctx.state.dir.display()
                ));
                continue;
            }
        };
        if entry.path().extension().and_then(|x| x.to_str()) != Some("conf") {
            continue;
        }
        if let Some(name) = entry.path().file_stem().and_then(|s| s.to_str()) {
            names.push(name.to_string());
        }
    }
    names.sort();

    for name in names {
        let cfg = ctx.config_for_vm(&name)?;
        api::require_backend(&cfg)?;
        let os = ctx.state.conf_value(&name, "OS", &cfg.default_os)?;
        // M1.4: the machine mode from the persisted `MODE=` key; confs from
        // before M1.4 have no MODE= and read as `full` (every VM created
        // before the micro driver was a full VM). An unknown spelling
        // degrades to `?` instead of guessing.
        let mode = crate::sandboxes::VmMode::parse(&ctx.state.conf_value(&name, "MODE", "full")?)
            .map(|mode| mode.as_conf())
            .unwrap_or("?");
        let mut st = match api::vm_state_checked(&cfg, &name) {
            Ok(Some(state)) => state,
            Ok(None) => "missing".to_string(),
            Err(error) => {
                crate::ui::warn(format!("ps: cannot read the state of '{name}': {error:#}"));
                "unknown".to_string()
            }
        };
        if st == "running" {
            st = "RUNNING".to_string();
        }
        let ip = if st == "RUNNING" {
            api::vm_ip(&cfg, &name)
        } else {
            None
        };
        let mcount = ctx.state.mounts_count(&name);
        println!(
            "{:<28} {:<8} {:<9} {:<8} {:<6} {:<16} {}",
            name,
            os,
            st,
            cfg.backend.as_conf(),
            mode,
            ip.as_deref().unwrap_or("-"),
            mcount
        );
    }
    Ok(0)
}
