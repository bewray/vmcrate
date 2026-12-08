//! Обёртки над CLI tart и определение состояния/режима запущенной VM.

use crate::config::Config;
use anyhow::{Context, Result, bail};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Аналог require_tart(): binary доступна (в PATH или по явному пути).
pub fn require_tart(cfg: &Config) -> Result<()> {
    if which(&cfg.tart_bin).is_none() {
        bail!("Tart не найден. Установи: brew install openai/tools/tart");
    }
    Ok(())
}

fn which(bin: &str) -> Option<PathBuf> {
    if bin.contains('/') {
        let p = PathBuf::from(bin);
        return p.exists().then_some(p);
    }
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Аналог vm_exists_tart(): `tart list --quiet | grep -qx NAME`.
pub fn vm_exists(cfg: &Config, name: &str) -> Result<bool> {
    Ok(list_quiet(cfg)?.iter().any(|n| n == name))
}

pub fn list_quiet(cfg: &Config) -> Result<Vec<String>> {
    let out = Command::new(&cfg.tart_bin)
        .args(["list", "--quiet"])
        .output()
        .context("не удалось запустить tart list --quiet")?;
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect())
}

/// Аналог vm_state(): честный статус из `tart list` — tart ip может отдавать
/// устаревший DHCP-lease после stop. Формат 2.x: Source Name … State (последняя колонка).
pub fn vm_state(cfg: &Config, name: &str) -> Option<String> {
    let out = Command::new(&cfg.tart_bin).arg("list").output().ok()?;
    parse_list_state(&String::from_utf8_lossy(&out.stdout), name)
}

/// Разбор вывода `tart list` (чистая функция — покрыта тестами).
pub fn parse_list_state(out: &str, name: &str) -> Option<String> {
    for (i, line) in out.lines().enumerate() {
        if i == 0 {
            continue; // заголовок
        }
        let mut it = line.split_whitespace();
        let _source = it.next()?;
        let vm = it.next()?;
        if vm == name {
            return line.split_whitespace().last().map(str::to_string);
        }
    }
    None
}

pub fn vm_running(cfg: &Config, name: &str) -> bool {
    vm_state(cfg, name).as_deref() == Some("running")
}

/// Аналог get_ip(): stdout `tart ip NAME` или пусто при любой ошибке.
pub fn get_ip(cfg: &Config, name: &str) -> Option<String> {
    let out = Command::new(&cfg.tart_bin)
        .args(["ip", name])
        .output()
        .ok()?;
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!s.is_empty()).then_some(s)
}

/// require_running(): VM должна быть запущена и иметь IP; возвращает IP.
pub fn require_running(cfg: &Config, name: &str) -> Result<String> {
    if !vm_running(cfg, name) {
        bail!("VM '{name}' не запущена. Попробуй: tartctl up {name}");
    }
    let ip = get_ip(cfg, name).unwrap_or_default();
    if ip.is_empty() {
        bail!("VM '{name}' запущена, но IP ещё не получен — подожди пару секунд");
    }
    Ok(ip)
}

/// Режим отображения запущенного инстанса.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunMode {
    Gui,
    Headless,
}

/// Строки `ps -axo command=`.
pub fn ps_lines() -> Vec<String> {
    Command::new("ps")
        .args(["-axo", "command="])
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// Аналог vm_run_mode(): gui | headless | не запущена (None).
/// Надёжнее догадок по pid-файлу: cmdline живого процесса `tart run … NAME`.
pub fn detect_run_mode(state: Option<&str>, ps: &[String], name: &str) -> Option<RunMode> {
    if state != Some("running") {
        return None;
    }
    let mut found = None;
    for line in ps {
        if line.contains("tart run") && line.split_whitespace().last() == Some(name) {
            found = Some(if line.contains("--no-graphics") {
                RunMode::Headless
            } else {
                RunMode::Gui
            });
        }
    }
    found
}

/// Аналог `tart set NAME --cpu N --memory MB` (ресурсы в tart 2.x persistent).
pub fn set_resources(cfg: &Config, name: &str, cpu: &str, memory: &str) -> Result<()> {
    let status = Command::new(&cfg.tart_bin)
        .args(["set", name, "--cpu", cpu, "--memory", memory])
        .stdout(Stdio::null())
        .status()
        .context("не удалось запустить tart set")?;
    if !status.success() {
        bail!("tart set {name} завершился с ошибкой ({status})");
    }
    Ok(())
}

/// `tart pull IMAGE` с наследованием stdio (прогресс в терминал).
pub fn pull(cfg: &Config, image: &str) -> Result<()> {
    let status = Command::new(&cfg.tart_bin)
        .args(["pull", image])
        .status()
        .context("не удалось запустить tart pull")?;
    if !status.success() {
        bail!("tart pull {image} завершился с ошибкой ({status})");
    }
    Ok(())
}

/// `tart clone IMAGE NAME` с наследованием stdio.
pub fn clone(cfg: &Config, image: &str, name: &str) -> Result<()> {
    let status = Command::new(&cfg.tart_bin)
        .args(["clone", image, name])
        .status()
        .context("не удалось запустить tart clone")?;
    if !status.success() {
        bail!("tart clone {image} {name} завершился с ошибкой ({status})");
    }
    Ok(())
}

/// `tart stop NAME 2>/dev/null || true`
pub fn stop_quiet(cfg: &Config, name: &str) {
    let _ = Command::new(&cfg.tart_bin)
        .args(["stop", name])
        .stderr(Stdio::null())
        .status();
}

/// `printf 'y\n' | tart delete NAME 2>/dev/null || true`
pub fn delete_quiet(cfg: &Config, name: &str) {
    let Ok(mut child) = Command::new(&cfg.tart_bin)
        .args(["delete", name])
        .stdin(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return;
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"y\n");
    }
    let _ = child.wait();
}

/// Аналог `nohup tart run … > log 2>&1 &`: отдельная process group (сигналы
/// терминала не достают), stdout/stderr → лог, pid пишется в .pid файл.
/// Родитель не ждёт потомка — после выхода tartctl процесс переусыновляется,
/// зомби не остаётся.
pub fn run_detached(cfg: &Config, args: &[String], log_file: &Path) -> Result<u32> {
    use std::os::unix::process::CommandExt;
    let log = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(log_file)
        .with_context(|| format!("не открыть лог {}", log_file.display()))?;
    let stderr = log.try_clone().context("не клонировать хендл лога")?;
    let child = Command::new(&cfg.tart_bin)
        .arg("run") // bash: nohup "$TART_BIN" run "${args[@]}"
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(stderr))
        .process_group(0)
        .spawn()
        .with_context(|| format!("не запустить {} run", cfg.tart_bin))?;
    Ok(child.id())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST_OUT: &str = "\
Source Name                                                                                                        Disk  Size  Accessed       State  \n\
local  sandbox-dev                                                                                                 50 ГБ 32 ГБ 8 часов назад  running\n\
OCI    ghcr.io/cirruslabs/macos-tahoe-base:latest                                                                  50 ГБ 33 ГБ 10 часов назад stopped\n";

    #[test]
    fn parse_list_state_matches_bash_awk() {
        // awk 'NR>1 && $2==n {print $NF}'
        assert_eq!(
            parse_list_state(LIST_OUT, "sandbox-dev").as_deref(),
            Some("running")
        );
        assert_eq!(
            parse_list_state(LIST_OUT, "ghcr.io/cirruslabs/macos-tahoe-base:latest").as_deref(),
            Some("stopped")
        );
        assert_eq!(parse_list_state(LIST_OUT, "nope"), None);
    }

    #[test]
    fn run_mode_from_ps() {
        // реальный cmdline: флаги перед именем, имя — последнее слово
        let ps = vec![
            "tmux client".to_string(),
            "/Applications/tart.app/Contents/MacOS/tart run --no-graphics sandbox-dev".to_string(),
        ];
        assert_eq!(
            detect_run_mode(Some("running"), &ps, "sandbox-dev"),
            Some(RunMode::Headless)
        );

        let ps_gui = vec!["/opt/homebrew/bin/tart run sandbox-dev".to_string()];
        assert_eq!(
            detect_run_mode(Some("running"), &ps_gui, "sandbox-dev"),
            Some(RunMode::Gui)
        );

        // не запущена — режим не определяется, даже если мусор в ps
        assert_eq!(detect_run_mode(Some("stopped"), &ps, "sandbox-dev"), None);

        // последнее совпадение побеждает (как END-блок awk)
        let ps_mixed = vec![ps[0].clone(), ps_gui[0].clone(), ps[1].clone()];
        assert_eq!(
            detect_run_mode(Some("running"), &ps_mixed, "sandbox-dev"),
            Some(RunMode::Headless)
        );
    }
}
