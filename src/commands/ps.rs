//! `ps` — a table (docker ps) of all sandboxes from the state files + the honest tart status.

use crate::api;
use crate::ctx::Ctx;
use anyhow::Result;
use std::fs;

pub fn run(ctx: &Ctx) -> Result<i32> {
    api::require_backend(&ctx.cfg)?;
    println!(
        "{:<28} {:<8} {:<9} {:<16} MOUNTS",
        "NAME", "OS", "STATE", "IP"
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
            "{:<28} {:<8} {:<9} {:<16} {}",
            name,
            os,
            st,
            ip.as_deref().unwrap_or("-"),
            mcount
        );
    }
    Ok(0)
}
