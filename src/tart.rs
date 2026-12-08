//! Thin wrappers over the tart CLI plus VM state/mode detection.

use crate::config::Config;
use anyhow::{Context, Result, bail};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// require_tart() analogue: the binary must exist (in PATH or by explicit path).
pub fn require_tart(cfg: &Config) -> Result<()> {
    if which(&cfg.tart_bin).is_none() {
        bail!("Tart not found. Install it: brew install openai/tools/tart");
    }
    Ok(())
}

fn which(bin: &str) -> Option<PathBuf> {
    if bin.contains('/') {
        let p = PathBuf::from(bin);
        return p.exists().then_some(p);
    }
    let path = std::env::var_os("PATH")?;
    which_in_paths(bin, std::env::split_paths(&path))
}

/// PATH scan with an explicit directory list (pure — easy to test).
fn which_in_paths<I>(bin: &str, dirs: I) -> Option<PathBuf>
where
    I: IntoIterator<Item = PathBuf>,
{
    for dir in dirs {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// vm_exists_tart() analogue: `tart list --quiet | grep -qx NAME`.
pub fn vm_exists(cfg: &Config, name: &str) -> Result<bool> {
    Ok(list_quiet(cfg)?.iter().any(|n| n == name))
}

pub fn list_quiet(cfg: &Config) -> Result<Vec<String>> {
    let out = Command::new(&cfg.tart_bin)
        .args(["list", "--quiet"])
        .output()
        .context("failed to run tart list --quiet")?;
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect())
}

/// vm_state() analogue: the honest status from `tart list` — `tart ip` may
/// return a stale DHCP lease after stop. 2.x format: Source Name … State (last column).
pub fn vm_state(cfg: &Config, name: &str) -> Option<String> {
    let out = Command::new(&cfg.tart_bin).arg("list").output().ok()?;
    parse_list_state(&String::from_utf8_lossy(&out.stdout), name)
}

/// Parse `tart list` output (a pure function, covered by tests).
pub fn parse_list_state(out: &str, name: &str) -> Option<String> {
    for (i, line) in out.lines().enumerate() {
        if i == 0 {
            continue; // the header line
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

/// get_ip() analogue: stdout of `tart ip NAME`, or empty on any failure.
pub fn get_ip(cfg: &Config, name: &str) -> Option<String> {
    let out = Command::new(&cfg.tart_bin)
        .args(["ip", name])
        .output()
        .ok()?;
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!s.is_empty()).then_some(s)
}

/// require_running(): the VM must be running and have an IP; returns the IP.
pub fn require_running(cfg: &Config, name: &str) -> Result<String> {
    if !vm_running(cfg, name) {
        bail!("VM '{name}' is not running. Try: tartctl up {name}");
    }
    let ip = get_ip(cfg, name).unwrap_or_default();
    if ip.is_empty() {
        bail!("VM '{name}' is running but has no IP yet — wait a few seconds");
    }
    Ok(ip)
}

/// Display mode of a running instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunMode {
    Gui,
    Headless,
}

/// Lines of `ps -axo command=`.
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

/// vm_run_mode() analogue: gui | headless | not running (None).
/// More reliable than guessing from the pid file: the live `tart run … NAME` cmdline.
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

/// The `tart set NAME --cpu N --memory MB` analogue (resources are persistent in tart 2.x).
pub fn set_resources(cfg: &Config, name: &str, cpu: &str, memory: &str) -> Result<()> {
    let status = Command::new(&cfg.tart_bin)
        .args(["set", name, "--cpu", cpu, "--memory", memory])
        .stdout(Stdio::null())
        .status()
        .context("failed to spawn tart set")?;
    if !status.success() {
        bail!("tart set {name} failed ({status})");
    }
    Ok(())
}

/// `tart set NAME --disk-size GB` — the new VM disk size.
/// tart only grows a disk; shrinking fails (handled in create).
pub fn set_disk_size(cfg: &Config, name: &str, disk_gb: &str) -> Result<()> {
    let out = Command::new(&cfg.tart_bin)
        .args(["set", name, "--disk-size", disk_gb])
        .output()
        .context("failed to spawn tart set")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!("tart set {name} --disk-size {disk_gb}: {}", err.trim());
    }
    Ok(())
}

/// `tart pull IMAGE` with inherited stdio (progress goes to the terminal).
pub fn pull(cfg: &Config, image: &str) -> Result<()> {
    let status = Command::new(&cfg.tart_bin)
        .args(["pull", image])
        .status()
        .context("failed to spawn tart pull")?;
    if !status.success() {
        bail!("tart pull {image} failed ({status})");
    }
    Ok(())
}

/// `tart clone IMAGE NAME` with inherited stdio.
pub fn clone(cfg: &Config, image: &str, name: &str) -> Result<()> {
    let status = Command::new(&cfg.tart_bin)
        .args(["clone", image, name])
        .status()
        .context("failed to spawn tart clone")?;
    if !status.success() {
        bail!("tart clone {image} {name} failed ({status})");
    }
    Ok(())
}

/// `tart stop NAME 2>/dev/null || true` (best effort).
pub fn stop_quiet(cfg: &Config, name: &str) {
    let _ = Command::new(&cfg.tart_bin)
        .args(["stop", name])
        .stderr(Stdio::null())
        .status();
}

/// `printf 'y\n' | tart delete NAME 2>/dev/null || true` (best effort).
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

/// The `nohup tart run … > log 2>&1 &` analogue: an own process group (terminal
/// signals cannot reach it), stdout/stderr go to the log, the pid lands in the
/// .pid file. The parent never waits, so the child is re-parented on exit —
/// no zombies.
pub fn run_detached(cfg: &Config, args: &[String], log_file: &Path) -> Result<u32> {
    use std::os::unix::process::CommandExt;
    let log = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(log_file)
        .with_context(|| format!("cannot open the log file {}", log_file.display()))?;
    let stderr = log.try_clone().context("failed to clone the log handle")?;
    let child = Command::new(&cfg.tart_bin)
        .arg("run") // bash: nohup "$TART_BIN" run "${args[@]}"
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(stderr))
        .process_group(0)
        .spawn()
        .with_context(|| format!("failed to spawn {} run", cfg.tart_bin))?;
    Ok(child.id())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST_OUT: &str = "\
Source Name                                                                                                        Disk  Size  Accessed       State  \n\
local  sandbox-dev                                                                                                 50 GB 32 GB 8 hours ago  running\n\
OCI    ghcr.io/cirruslabs/macos-tahoe-base:latest                                                                  50 GB 33 GB 10 hours ago stopped\n";

    #[test]
    fn parse_list_state_matches_bash_awk() {
        // bash equivalent: awk 'NR>1 && $2==n {print $NF}'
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
    fn which_scans_explicit_dirs_in_order() {
        let dir =
            crate::testutil::TempDir::new(std::path::Path::new(&std::env::temp_dir()), "which");
        let first = dir.join("first");
        let second = dir.join("second");
        std::fs::create_dir_all(&first).unwrap();
        std::fs::create_dir_all(&second).unwrap();
        let shim = first.join("tart");
        std::fs::write(&shim, "#!/bin/bash\n").unwrap();

        let dirs = [first.clone(), second.clone()];
        let found = which_in_paths("tart", dirs.to_vec());
        assert_eq!(found.as_deref(), Some(shim.as_path()));

        // a directory earlier in the list without the binary is skipped
        std::fs::remove_file(&shim).unwrap();
        let shim2 = second.join("tart");
        std::fs::write(&shim2, "#!/bin/bash\n").unwrap();
        let found2 = which_in_paths("tart", dirs.to_vec());
        assert_eq!(found2.as_deref(), Some(shim2.as_path()));

        // nothing found → None
        let missing = which_in_paths("definitely-missing-bin", dirs.to_vec());
        assert_eq!(missing, None);
    }

    #[test]
    fn run_mode_from_ps() {
        // a real cmdline: flags before the name, the name is the last word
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

        // not running — no mode, even with noise in ps
        assert_eq!(detect_run_mode(Some("stopped"), &ps, "sandbox-dev"), None);

        // the last match wins (like the awk END block)
        let ps_mixed = vec![ps[0].clone(), ps_gui[0].clone(), ps[1].clone()];
        assert_eq!(
            detect_run_mode(Some("running"), &ps_mixed, "sandbox-dev"),
            Some(RunMode::Headless)
        );
    }
}
