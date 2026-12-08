//! `up` — запуск VM в фоне (аналог `nohup tart run … &`) с ожиданием IP.
//!
//! Порядок дословно как в bash: повторная проверка безопасности всех маунтов
//! перед запуском, tart set для CPU/RAM, сборка аргументов run, отсоединённый
//! процесс с логом и pid-файлом, ожидание IP, проверка SSH-ключа.

use crate::ctx::Ctx;
use crate::tart;
use crate::ui;
use anyhow::{Result, bail};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

pub fn run(ctx: &Ctx, raw_name: &str, gui: bool) -> Result<i32> {
    let cfg = &ctx.cfg;
    let state = &ctx.state;
    let name = ctx.norm_name(raw_name);
    tart::require_tart(cfg)?;
    if !state.conf_file(&name).is_file() {
        bail!("VM '{name}' не найдена. Сначала: tartctl create {name}");
    }

    let os = state.get_conf(&name, "OS", "macos")?;
    let rosetta = state.get_conf(&name, "ROSETTA", "no")?;

    // CPU/RAM в tart 2.x задаются через tart set (persistent), а не флагами run
    let cpu = state.get_conf(&name, "CPU", "4")?;
    let mem = state.get_conf(&name, "MEMORY_MB", "4096")?;
    tart::set_resources(cfg, &name, &cpu, &mem)?;

    // повторная проверка безопасности всех маунтов перед запуском (die при нарушении)
    let mounts = state.read_mounts(&name);
    for m in &mounts {
        if m.host.is_empty() {
            continue;
        }
        crate::security::check_mount_safety(cfg, Path::new(&m.host), m.has_flag("force"))?;
    }

    let mut args = build_run_args(gui, &os, &rosetta, &mounts);
    args.push(name.clone());

    if tart::vm_running(cfg, &name) {
        bail!("VM '{name}' уже запущена");
    }

    ui::info(format!("запускаю: {} run {}", cfg.tart_bin, args.join(" ")));
    let pid = tart::run_detached(cfg, &args, &state.log_file(&name))?;
    state.write_pid(&name, pid)?;

    ui::info(format!("жду IP (до {}s)...", cfg.ip_wait_seconds));
    let mut waited = 0u64;
    let mut ip = String::new();
    while waited < cfg.ip_wait_seconds {
        if let Some(found) = tart::get_ip(cfg, &name) {
            ip = found;
            break;
        }
        thread::sleep(Duration::from_secs(2));
        waited += 2;
    }
    if ip.is_empty() {
        ui::warn(format!(
            "IP не получен — смотри лог: {}",
            state.log_file(&name).display()
        ));
        return Ok(1);
    }
    ui::info(format!("VM '{name}' запущена, IP: {ip}"));

    if !ssh_key_works(state, &name, &ip) {
        ui::info(format!(
            "SSH-ключ ещё не установлен в госте — выполни: tartctl keyinstall {name}"
        ));
    }
    Ok(0)
}

/// Чистая сборка аргументов `tart run` (проверки безопасности делаются до вызова).
/// Формат tart: --dir=ИМЯ:ХОСТ-ПУТЬ[:ro]; последний аргумент — имя VM.
pub fn build_run_args(
    gui: bool,
    os: &str,
    rosetta: &str,
    mounts: &[crate::state::Mount],
) -> Vec<String> {
    let mut args = Vec::new();
    if !gui {
        args.push("--no-graphics".to_string()); // tart 2.x: флага --headless нет
    }
    if os == "linux" && rosetta == "yes" {
        // тип гостя tart определяет сам по конфигу VM (--linux в 2.x нет)
        args.push("--rosetta".to_string());
        args.push("rosetta".to_string());
    }
    for m in mounts {
        if m.host.is_empty() {
            continue;
        }
        let mut spec = format!("{}:{}", m.alias, m.host);
        if m.has_flag("ro") {
            spec.push_str(":ro");
        }
        args.push(format!("--dir={spec}"));
    }
    args
}

/// `ssh -o BatchMode=yes user@ip true` — установлен ли уже ключ в госте.
fn ssh_key_works(state: &crate::state::State, name: &str, ip: &str) -> bool {
    let user = state.get_conf(name, "SSH_USER", "").unwrap_or_default();
    Command::new("ssh")
        .args(crate::ssh::ssh_opts(state))
        .arg("-o")
        .arg("BatchMode=yes")
        .arg(format!("{user}@{ip}"))
        .arg("true")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use crate::state::Mount;

    fn m(host: &str, alias: &str, flags: &str) -> Mount {
        Mount {
            host: host.into(),
            alias: alias.into(),
            flags: flags.into(),
        }
    }

    #[test]
    fn run_args_headless_macos() {
        let args = crate::commands::up::build_run_args(
            false,
            "macos",
            "no",
            &[
                m("/Users/u/Dev/proj", "proj", ""),
                m("/Users/u/docs", "ref", "ro"),
            ],
        );
        assert_eq!(
            args,
            vec![
                "--no-graphics",
                "--dir=proj:/Users/u/Dev/proj",
                "--dir=ref:/Users/u/docs:ro"
            ]
        );
    }

    #[test]
    fn run_args_gui_and_linux_rosetta() {
        let args = crate::commands::up::build_run_args(
            true,
            "linux",
            "yes",
            &[m("/h/x", "x", "ro,force")],
        );
        // force в аргументы не попадает — это флаг политики, не tart
        assert_eq!(args, vec!["--rosetta", "rosetta", "--dir=x:/h/x:ro"]);
    }
}
