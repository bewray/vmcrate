//! `init` — проверка tart + генерация SSH-ключа песочниц.

use crate::ctx::Ctx;
use crate::tart;
use crate::ui;
use anyhow::{Context, Result, bail};
use std::process::{Command, Stdio};

pub fn run(ctx: &Ctx) -> Result<i32> {
    tart::require_tart(&ctx.cfg)?;
    ui::info(format!("tart: {}", tart_version(&ctx.cfg)));

    let key = ctx.state.ssh_key();
    if !key.is_file() {
        let status = Command::new("ssh-keygen")
            .args(["-t", "ed25519", "-N", "", "-f"])
            .arg(&key)
            .args(["-C", "tart-sandbox"])
            .stdout(Stdio::null())
            .status()
            .context("не удалось запустить ssh-keygen")?;
        if !status.success() {
            bail!("ssh-keygen завершился с ошибкой ({status})");
        }
        ui::info(format!("сгенерирован SSH-ключ: {}", key.display()));
    } else {
        ui::info(format!("SSH-ключ уже существует: {}", key.display()));
    }
    ui::info(format!(
        "белый список маунтов: {}",
        ctx.cfg.allowed_mount_roots_raw
    ));
    ui::info(
        "готово. Дальше: tartctl create <имя> && tartctl up <имя> && tartctl keyinstall <имя>",
    );
    Ok(0)
}

fn tart_version(cfg: &crate::config::Config) -> String {
    Command::new(&cfg.tart_bin)
        .arg("--version")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "ok".to_string())
}
