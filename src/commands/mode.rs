//! `gui` / `headless` — переключение режима отображения.
//!
//! tart не умеет прицепить окно к уже запущенной headless VM, поэтому смена
//! режима = остановка + запуск заново (маунты и ключ сохраняются).

use crate::ctx::Ctx;
use crate::tart::{RunMode, detect_run_mode, ps_lines};
use crate::ui;
use anyhow::Result;

pub fn gui(ctx: &Ctx, raw_name: &str) -> Result<i32> {
    let name = ctx.norm_name(raw_name);
    match run_mode(ctx, &name) {
        Some(RunMode::Gui) => {
            ui::info(format!(
                "VM '{name}' уже запущена с графикой — окно открыто"
            ));
            return Ok(0);
        }
        Some(RunMode::Headless) => {
            ui::info(format!(
                "VM '{name}' работает headless — перезапускаю с графикой (SSH-сессии в госте прервутся)..."
            ));
            super::lifecycle::stop_quiet(ctx, &name)?;
        }
        None => {}
    }
    super::up::run(ctx, &name, true)
}

pub fn headless(ctx: &Ctx, raw_name: &str) -> Result<i32> {
    let name = ctx.norm_name(raw_name);
    match run_mode(ctx, &name) {
        Some(RunMode::Headless) => {
            ui::info(format!("VM '{name}' уже запущена headless"));
            return Ok(0);
        }
        Some(RunMode::Gui) => {
            ui::info(format!(
                "VM '{name}' запущена с графикой — перезапускаю headless (SSH-сессии в госте прервутся)..."
            ));
            super::lifecycle::stop_quiet(ctx, &name)?;
        }
        None => {}
    }
    super::up::run(ctx, &name, false)
}

/// Режим запущенного инстанса по cmdline процесса tart run; None — не запущена.
fn run_mode(ctx: &Ctx, name: &str) -> Option<RunMode> {
    let state = crate::tart::vm_state(&ctx.cfg, name);
    let ps = ps_lines();
    detect_run_mode(state.as_deref(), &ps, name)
}
