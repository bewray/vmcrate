//! The vetu backend: thin wrappers over the vetu CLI (Linux hosts, Linux
//! guests, Cloud Hypervisor). Implementation behind `crate::api` — domain
//! code never imports this module directly.
//!
//! argv contract, verified against the vetu source (internal/command/*):
//! - `vetu clone IMAGE NAME`, `vetu pull IMAGE`, `vetu stop NAME`,
//!   `vetu delete NAME`, `vetu ip NAME` — same shape as tart;
//! - `vetu set NAME --cpu N --memory MIB --disk-size GB` (grow-only disk);
//! - `vetu list` → uitable `Source Name Disk State` (State is the last
//!   column, like tart); `list --quiet` → names one per line;
//! - `vetu run NAME` takes NO resource/graphics/mount flags — resources live
//!   in the VM config (`set`), networking is `--net-*` (we keep the default
//!   NAT), graphics does not exist (Cloud Hypervisor console is headless);
//! - no `exec` subcommand and no host directory mounts: vmcrate's exec/ssh,
//!   keyinstall, secrets and provision work over plain ssh and are not
//!   affected; mounts fail closed in `api::build_run_args`.

use super::{Backend, BackendKind, RunMode, tart};
use crate::config::Config;
use crate::fsx::which;
use anyhow::{Context, Result, bail};
#[cfg(unix)]
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

/// The singleton vetu backend (stateless — the configuration carries settings).
pub(crate) static VETU: VetuBackend = VetuBackend;

/// openai/vetu via its CLI (Linux hosts, Linux guests).
pub(crate) struct VetuBackend;

impl Backend for VetuBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Vetu
    }

    fn require(&self, cfg: &Config) -> Result<()> {
        if which(&cfg.vetu_bin).is_none() {
            bail!("Vetu not found. Install it: see https://github.com/openai/vetu (INSTALL.md)");
        }
        Ok(())
    }

    /// `vetu --version` (or "ok" when the output cannot be read).
    fn version(&self, cfg: &Config) -> String {
        Command::new(&cfg.vetu_bin)
            .arg("--version")
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "ok".to_string())
    }

    /// `vetu list --quiet` — names one per line (local + OCI sources). A
    /// failed command is an error, never an empty registry.
    fn list(&self, cfg: &Config) -> Result<Vec<String>> {
        let out = super::run_bounded(
            Command::new(&cfg.vetu_bin).args(["list", "--quiet"]),
            super::QUERY_TIMEOUT,
            "vetu list --quiet",
        )?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            bail!("vetu list --quiet failed ({}): {}", out.status, err.trim());
        }
        Ok(String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect())
    }

    fn exists(&self, cfg: &Config, name: &str) -> Result<bool> {
        Ok(self.list(cfg)?.iter().any(|n| n == name))
    }

    /// The honest status from `vetu list` — Source Name Disk State; the state
    /// is the last column, the name the second (our names never contain
    /// whitespace — the name policy guarantees it).
    fn state(&self, cfg: &Config, name: &str) -> Option<String> {
        let out = super::run_bounded(
            Command::new(&cfg.vetu_bin).arg("list"),
            super::QUERY_TIMEOUT,
            "vetu list",
        )
        .ok()?;
        tart::parse_list_state(&String::from_utf8_lossy(&out.stdout), name)
    }

    fn state_checked(&self, cfg: &Config, name: &str) -> Result<Option<String>> {
        let out = super::run_bounded(
            Command::new(&cfg.vetu_bin).arg("list"),
            super::QUERY_TIMEOUT,
            "vetu list for VM status",
        )?;
        if !out.status.success() {
            bail!(
                "vetu list failed while checking VM '{name}' status ({})",
                out.status
            );
        }
        tart::parse_list_state_checked(&String::from_utf8_lossy(&out.stdout), name)
    }

    fn state_checked_timeout(
        &self,
        cfg: &Config,
        name: &str,
        timeout: std::time::Duration,
    ) -> Result<Option<String>> {
        let out = super::run_bounded(
            Command::new(&cfg.vetu_bin).arg("list"),
            timeout,
            "vetu list status query",
        )?;
        if !out.status.success() {
            bail!(
                "vetu list failed while checking VM '{name}' status ({})",
                out.status
            );
        }
        tart::parse_list_state_checked(&String::from_utf8_lossy(&out.stdout), name)
    }

    fn running(&self, cfg: &Config, name: &str) -> bool {
        self.state(cfg, name).as_deref() == Some("running")
    }

    /// stdout of `vetu ip NAME`, or empty on any failure.
    fn ip(&self, cfg: &Config, name: &str) -> Option<String> {
        let out = super::run_bounded(
            Command::new(&cfg.vetu_bin).args(["ip", name]),
            super::QUERY_TIMEOUT,
            "vetu ip",
        )
        .ok()?;
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        (!s.is_empty()).then_some(s)
    }

    fn require_running(&self, cfg: &Config, name: &str) -> Result<String> {
        if self.state_checked(cfg, name)?.as_deref() != Some("running") {
            bail!("VM '{name}' is not running. Try: vmcrate start {name}");
        }
        let out = super::run_bounded(
            Command::new(&cfg.vetu_bin).args(["ip", name]),
            super::QUERY_TIMEOUT,
            "vetu ip",
        )?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            bail!("vetu ip {name} failed ({}): {}", out.status, err.trim());
        }
        let ip = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if ip.is_empty() {
            bail!("VM '{name}' is running but has no IP yet — wait a few seconds");
        }
        Ok(ip)
    }

    /// `vetu pull IMAGE` with inherited stdio (progress on the terminal).
    fn pull(&self, cfg: &Config, image: &str) -> Result<()> {
        let status = Command::new(&cfg.vetu_bin)
            .args(["pull", image])
            .status()
            .context("failed to spawn vetu pull")?;
        if !status.success() {
            bail!("vetu pull {image} failed ({status})");
        }
        Ok(())
    }

    /// `vetu clone IMAGE NAME` with inherited stdio.
    fn clone(&self, cfg: &Config, image: &str, name: &str) -> Result<()> {
        let status = Command::new(&cfg.vetu_bin)
            .args(["clone", image, name])
            .status()
            .context("failed to spawn vetu clone")?;
        if !status.success() {
            bail!("vetu clone {image} {name} failed ({status})");
        }
        Ok(())
    }

    /// `vetu set NAME --cpu N --memory MIB` — persistent, like tart set.
    fn set_resources(&self, cfg: &Config, name: &str, cpu: &str, memory: &str) -> Result<()> {
        let out = super::run_bounded(
            Command::new(&cfg.vetu_bin).args(["set", name, "--cpu", cpu, "--memory", memory]),
            super::MUTATE_TIMEOUT,
            "vetu set",
        )?;
        if !out.status.success() {
            bail!("vetu set {name} failed ({})", out.status);
        }
        Ok(())
    }

    /// `vetu set NAME --disk-size GB` — grow-only, like tart.
    fn set_disk_size(&self, cfg: &Config, name: &str, disk_gb: &str) -> Result<()> {
        let out = super::run_bounded(
            Command::new(&cfg.vetu_bin).args(["set", name, "--disk-size", disk_gb]),
            super::MUTATE_TIMEOUT,
            "vetu set --disk-size",
        )?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            bail!("vetu set {name} --disk-size {disk_gb}: {}", err.trim());
        }
        Ok(())
    }

    /// `vetu stop NAME` (best effort).
    fn stop(&self, cfg: &Config, name: &str) {
        let _ = Command::new(&cfg.vetu_bin)
            .args(["stop", name])
            .stderr(Stdio::null())
            .status();
    }

    fn stop_checked(&self, cfg: &Config, name: &str, timeout: std::time::Duration) -> Result<()> {
        let out = super::run_bounded(
            Command::new(&cfg.vetu_bin).args(["stop", name]),
            timeout,
            "vetu stop",
        )?;
        let status = out.status;
        if !status.success() {
            bail!("vetu stop {name} failed ({status})");
        }
        Ok(())
    }

    /// `vetu delete NAME` (best effort; stdin carries a y just in case).
    fn delete(&self, cfg: &Config, name: &str) {
        let Ok(mut child) = Command::new(&cfg.vetu_bin)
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

    fn delete_checked_timeout(
        &self,
        cfg: &Config,
        name: &str,
        timeout: std::time::Duration,
    ) -> Result<()> {
        let out = super::run_bounded_input(
            Command::new(&cfg.vetu_bin).args(["delete", name]),
            timeout,
            "vetu delete",
            Some(b"y\n"),
        )?;
        if !out.status.success() {
            bail!("vetu delete {name} failed ({})", out.status);
        }
        Ok(())
    }

    /// The `nohup vetu run … > log 2>&1 &` analogue: own process group, the
    /// log and pid files behave exactly like the tart path.
    //
    // Detachment relies on Unix process groups; non-Unix hosts fail closed
    // instead of running unattached-to-any-group children (house pattern of
    // `fsx::windows`).
    #[cfg(unix)]
    fn run_detached(&self, cfg: &Config, args: &[String], log_file: &Path) -> Result<u32> {
        use std::os::unix::process::CommandExt;
        let log = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(log_file)
            .with_context(|| format!("cannot open the log file {}", log_file.display()))?;
        let stderr = log.try_clone().context("failed to clone the log handle")?;
        let child = Command::new(&cfg.vetu_bin)
            .arg("run")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(stderr))
            .process_group(0)
            .spawn()
            .with_context(|| format!("failed to spawn {} run", cfg.vetu_bin))?;
        Ok(child.id())
    }

    #[cfg(not(unix))]
    fn run_detached(&self, cfg: &Config, _args: &[String], _log_file: &Path) -> Result<u32> {
        bail!(
            "detached `{}` runs require Unix process groups; \
             Windows hosts are not supported yet",
            cfg.vetu_bin
        )
    }

    /// `vetu run NAME` cmdline probe: contains "vetu run" and ends with the
    /// VM name. Vetu has no graphics windows — the only possible mode is
    /// headless.
    fn run_mode_from_ps(&self, ps: &[String], name: &str) -> Option<RunMode> {
        for line in ps {
            if line.contains("vetu run") && line.split_whitespace().last() == Some(name) {
                return Some(RunMode::Headless);
            }
        }
        None
    }

    /// Pure assembly of the `vetu run` arguments: the name only. Resources
    /// persist via `set`, graphics/mounts/Rosetta are refused in the api
    /// capability policy before this is called.
    fn build_run_args(
        &self,
        _gui: bool,
        _os: &str,
        _rosetta: &str,
        _mounts: &[crate::state::Mount],
        _vm_sync_root: &Path,
    ) -> Vec<String> {
        Vec::new()
    }

    /// The `vetu run …` line exactly as it will be executed.
    fn describe_run(&self, cfg: &Config, args: &[String]) -> String {
        format!("{} run {}", cfg.vetu_bin, args.join(" "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_mode_is_always_headless() {
        let backend = VetuBackend;
        // the live cmdline: `vetu run NAME` — no graphics mode exists
        let ps = vec![
            "tmux client".to_string(),
            "/usr/local/bin/vetu run sandbox-dev".to_string(),
        ];
        assert_eq!(
            backend.run_mode_from_ps(&ps, "sandbox-dev"),
            Some(RunMode::Headless)
        );
        assert_eq!(backend.run_mode_from_ps(&ps, "other-vm"), None);
    }

    #[test]
    fn run_args_carry_only_the_name() {
        // resources persist via `set`; graphics/mounts/rosetta are refused in
        // the api capability policy — the run args are the bare name
        let m = crate::state::Mount {
            host: "/h".into(),
            alias: "a".into(),
            flags: "ro".into(),
        };
        let args =
            VetuBackend.build_run_args(true, "linux", "yes", &[m], std::path::Path::new("/sync"));
        assert!(args.is_empty(), "{args:?}");
    }

    #[test]
    fn list_state_reuses_the_tart_parser() {
        // vetu list renders `Source Name Disk State` — the same column order
        // the tart parser expects (state is the last token)
        let out = "Source Name Disk State\nlocal  vm1  60GB  running\nOCI  img  2GB  stopped";
        assert_eq!(
            tart::parse_list_state(out, "vm1").as_deref(),
            Some("running")
        );
        assert_eq!(
            tart::parse_list_state(out, "img").as_deref(),
            Some("stopped")
        );
        assert_eq!(tart::parse_list_state(out, "nope"), None);
    }
}
