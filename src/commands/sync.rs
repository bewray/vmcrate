//! `sync` — refresh the sanitized mount copies of a VM (rsync host → secret-free copy).

use crate::ctx::Ctx;
use crate::ui;
use anyhow::Result;

/// Refresh the sanitized mount copies for a VM.
pub fn run(ctx: &Ctx, raw_name: &str) -> Result<i32> {
    let name = ctx.normalize_name(raw_name)?;
    ctx.state.require_vm(&name)?;
    let mounts: Vec<_> = ctx
        .state
        .read_mounts(&name)
        .into_iter()
        .filter(|m| !m.host.is_empty() && m.has_flag("sanitize"))
        .collect();
    if mounts.is_empty() {
        ui::info("no sanitized mounts (add one: vmcrate mount <name> add <path> --sanitize)");
        return Ok(0);
    }
    for m in &mounts {
        ui::info(format!("syncing {} -> [{}]...", m.host, m.alias));
        crate::sanitize::sync_mount(&ctx.cfg, &ctx.state, &name, m)?;
    }
    ui::info(format!(
        "done: {} sanitized mount(s) refreshed",
        mounts.len()
    ));
    Ok(0)
}
