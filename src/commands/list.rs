//! `list` — a table of all sandboxes from the state files + the honest tart status.

use crate::ctx::Ctx;
use crate::tart;
use anyhow::Result;
use std::fs;

pub fn run(ctx: &Ctx) -> Result<i32> {
    tart::require_tart(&ctx.cfg)?;
    println!(
        "{:<28} {:<8} {:<9} {:<16} MOUNTS",
        "NAME", "OS", "STATE", "IP"
    );
    let mut names: Vec<String> = fs::read_dir(&ctx.state.dir)?
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("conf"))
        .filter_map(|e| {
            e.path()
                .file_stem()
                .and_then(|s| s.to_str())
                .map(str::to_string)
        })
        .collect();
    names.sort();

    for name in names {
        let os = ctx.state.get_conf(&name, "OS", "macos")?;
        let mut st = tart::vm_state(&ctx.cfg, &name).unwrap_or_default();
        if st == "running" {
            st = "RUNNING".to_string();
        }
        let ip = if st == "RUNNING" {
            tart::get_ip(&ctx.cfg, &name)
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
