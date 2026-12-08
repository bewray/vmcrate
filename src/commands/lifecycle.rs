//! `stop` / `destroy` — остановка и удаление VM с метаданными.

use crate::ctx::Ctx;
use crate::tart;
use crate::ui;
use anyhow::{Result, bail};
use std::fs;
use std::io::Write;

pub fn stop(ctx: &Ctx, raw_name: &str) -> Result<i32> {
    let name = ctx.norm_name(raw_name);
    tart::require_tart(&ctx.cfg)?;
    ui::info(format!("останавливаю {name}..."));
    tart::stop_quiet(&ctx.cfg, &name);
    ctx.state.remove_pid(&name);
    ui::info("остановлена");
    Ok(0)
}

/// Внутренний останов без логов (для gui/headless-рестартов).
pub fn stop_quiet(ctx: &Ctx, name: &str) -> Result<()> {
    tart::require_tart(&ctx.cfg)?;
    tart::stop_quiet(&ctx.cfg, name);
    ctx.state.remove_pid(name);
    Ok(())
}

pub fn destroy(ctx: &Ctx, raw_name: Option<String>, force: bool) -> Result<i32> {
    let Some(raw) = raw_name else {
        bail!("укажи имя VM");
    };
    let name = ctx.norm_name(&raw);
    tart::require_tart(&ctx.cfg)?;
    if !force {
        print!("Удалить VM {name} вместе с диском? [y/N] ");
        std::io::stdout().flush()?;
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        // bash: [[ "$answer" =~ ^[Yy]$ ]]
        let a = answer.trim_end_matches(['\r', '\n']);
        if a != "y" && a != "Y" {
            ui::info("отменено");
            return Ok(0);
        }
    }
    tart::stop_quiet(&ctx.cfg, &name);
    tart::delete_quiet(&ctx.cfg, &name);
    let _ = fs::remove_file(ctx.state.conf_file(&name));
    let _ = fs::remove_file(ctx.state.mounts_file(&name));
    ctx.state.remove_pid(&name);
    ui::info(format!("VM '{name}' удалена"));
    Ok(0)
}
