//! `ssh` / `exec` / `keyinstall` / `ip` — всё, что требует доступа к гостю.

use crate::ctx::Ctx;
use crate::ssh::ssh_opts;
use crate::tart;
use crate::ui;
use anyhow::{Context as _, Result, bail};
use std::fs;
use std::process::Command;

/// `ssh <имя>` — интерактивный вход (exec-семантика: проброс кода выхода).
pub fn ssh(ctx: &Ctx, raw_name: &str) -> Result<i32> {
    let name = ctx.norm_name(raw_name);
    let ip = ctx.require_running(&name)?;
    let user = ctx.state.get_conf(&name, "SSH_USER", "")?;
    let status = Command::new("ssh")
        .args(ssh_opts(&ctx.state))
        .arg(format!("{user}@{ip}"))
        .status()
        .context("не удалось запустить ssh")?;
    Ok(exit_code(&status))
}

/// `exec <имя> <команда...>` — команда без входа; BatchMode (ключ обязателен).
pub fn exec(ctx: &Ctx, raw_name: &str, command: Vec<String>) -> Result<i32> {
    let name = ctx.norm_name(raw_name);
    let ip = ctx.require_running(&name)?;
    let user = ctx.state.get_conf(&name, "SSH_USER", "")?;
    // паритет с bash: `ssh … user@ip "$@"` — пустой список передаётся как ""
    let command = if command.is_empty() {
        vec![String::new()]
    } else {
        command
    };
    let status = Command::new("ssh")
        .args(ssh_opts(&ctx.state))
        .arg("-o")
        .arg("BatchMode=yes")
        .arg(format!("{user}@{ip}"))
        .args(&command)
        .status()
        .context("не удалось запустить ssh")?;
    Ok(exit_code(&status))
}

/// `keyinstall <имя>` — залить публичный ключ в гостя (один раз после create+up).
pub fn keyinstall(ctx: &Ctx, raw_name: &str) -> Result<i32> {
    let name = ctx.norm_name(raw_name);
    ctx.require_running(&name)?;
    let pub_key = ctx.state.ssh_pub_key();
    if !pub_key.is_file() {
        bail!("нет SSH-ключа. Запусти: tartctl init");
    }
    ui::info(format!("устанавливаю SSH-ключ в {name}..."));
    // ключ передаём прямо в команде: stdin-редирект spawn в expect не доходил до ssh
    let pubkey = fs::read_to_string(&pub_key)?.trim_end().to_string();
    let remote = format!(
        "mkdir -p ~/.ssh && chmod 700 ~/.ssh && echo '{pubkey}' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"
    );
    crate::ssh::run_expect_ssh(&ctx.cfg, &ctx.state, &name, &remote)?;
    ui::info(format!("готово. Проверка: tartctl exec {name} 'echo ok'"));
    Ok(0)
}

/// `ip <имя>` — показать IP VM.
pub fn ip_cmd(ctx: &Ctx, raw_name: &str) -> Result<i32> {
    let name = ctx.norm_name(raw_name);
    let ip = tart::get_ip(&ctx.cfg, &name).unwrap_or_default();
    if ip.is_empty() {
        bail!("VM '{name}' не запущена или IP недоступен");
    }
    println!("{ip}");
    Ok(0)
}

fn exit_code(status: &std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status
        .code()
        .or_else(|| status.signal().map(|s| 128 + s))
        .unwrap_or(1)
}
