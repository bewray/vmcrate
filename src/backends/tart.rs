//! The tart backend: thin wrappers over the tart CLI plus VM state/mode
//! detection. This is the implementation behind `crate::api` — domain code
//! never imports this module directly.

use super::{Backend, BackendKind, RunMode};
use crate::config::Config;
use crate::fsx::which;
use crate::platform::GuestOs;
use anyhow::{Context, Result, bail};
#[cfg(unix)]
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

/// The singleton tart backend (stateless — the configuration carries settings).
pub(crate) static TART: TartBackend = TartBackend;

/// cirruslabs tart via its CLI (macOS hosts, macOS/Linux guests).
pub(crate) struct TartBackend;

impl Backend for TartBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Tart
    }

    /// require_tart() analogue: the binary must exist (in PATH or by explicit path).
    fn require(&self, cfg: &Config) -> Result<()> {
        if which(&cfg.tart_bin).is_none() {
            bail!("Tart not found. Install it: brew install openai/tools/tart");
        }
        Ok(())
    }

    /// `tart --version` (or "ok" when the output cannot be read) — `init` prints it.
    fn version(&self, cfg: &Config) -> String {
        Command::new(&cfg.tart_bin)
            .arg("--version")
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "ok".to_string())
    }

    /// vm_exists_tart() analogue: `tart list --quiet | grep -qx NAME`.
    fn exists(&self, cfg: &Config, name: &str) -> Result<bool> {
        Ok(self.list(cfg)?.iter().any(|n| n == name))
    }

    /// `tart list --quiet`, one name per line. A failed command is an error,
    /// never an empty registry.
    fn list(&self, cfg: &Config) -> Result<Vec<String>> {
        let out = super::run_bounded(
            Command::new(&cfg.tart_bin).args(["list", "--quiet"]),
            super::QUERY_TIMEOUT,
            "tart list --quiet",
        )?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            bail!("tart list --quiet failed ({}): {}", out.status, err.trim());
        }
        Ok(String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect())
    }

    /// vm_state() analogue: the honest status from `tart list` — `tart ip` may
    /// return a stale DHCP lease after stop. 2.x format: Source Name … State (last column).
    fn state(&self, cfg: &Config, name: &str) -> Option<String> {
        let out = super::run_bounded(
            Command::new(&cfg.tart_bin).arg("list"),
            super::QUERY_TIMEOUT,
            "tart list",
        )
        .ok()?;
        parse_list_state(&String::from_utf8_lossy(&out.stdout), name)
    }

    fn state_checked(&self, cfg: &Config, name: &str) -> Result<Option<String>> {
        let out = super::run_bounded(
            Command::new(&cfg.tart_bin).arg("list"),
            super::QUERY_TIMEOUT,
            "tart list for VM status",
        )?;
        if !out.status.success() {
            bail!(
                "tart list failed while checking VM '{name}' status ({})",
                out.status
            );
        }
        parse_list_state_checked(&String::from_utf8_lossy(&out.stdout), name)
    }

    fn state_checked_timeout(
        &self,
        cfg: &Config,
        name: &str,
        timeout: std::time::Duration,
    ) -> Result<Option<String>> {
        let out = super::run_bounded(
            Command::new(&cfg.tart_bin).arg("list"),
            timeout,
            "tart list status query",
        )?;
        if !out.status.success() {
            bail!(
                "tart list failed while checking VM '{name}' status ({})",
                out.status
            );
        }
        parse_list_state_checked(&String::from_utf8_lossy(&out.stdout), name)
    }

    fn running(&self, cfg: &Config, name: &str) -> bool {
        self.state(cfg, name).as_deref() == Some("running")
    }

    /// vm_ip() analogue: stdout of `tart ip NAME`, or empty on any failure.
    fn ip(&self, cfg: &Config, name: &str) -> Option<String> {
        let out = super::run_bounded(
            Command::new(&cfg.tart_bin).args(["ip", name]),
            super::QUERY_TIMEOUT,
            "tart ip",
        )
        .ok()?;
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        (!s.is_empty()).then_some(s)
    }

    /// require_running(): the VM must be running and have an IP; returns the IP.
    fn require_running(&self, cfg: &Config, name: &str) -> Result<String> {
        if self.state_checked(cfg, name)?.as_deref() != Some("running") {
            bail!("VM '{name}' is not running. Try: vmcrate start {name}");
        }
        let out = super::run_bounded(
            Command::new(&cfg.tart_bin).args(["ip", name]),
            super::QUERY_TIMEOUT,
            "tart ip",
        )?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            bail!("tart ip {name} failed ({}): {}", out.status, err.trim());
        }
        let ip = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if ip.is_empty() {
            bail!("VM '{name}' is running but has no IP yet — wait a few seconds");
        }
        Ok(ip)
    }

    /// `tart pull IMAGE` with inherited stdio (progress goes to the terminal).
    fn pull(&self, cfg: &Config, image: &str) -> Result<()> {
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
    fn clone(&self, cfg: &Config, image: &str, name: &str) -> Result<()> {
        let status = Command::new(&cfg.tart_bin)
            .args(["clone", image, name])
            .status()
            .context("failed to spawn tart clone")?;
        if !status.success() {
            bail!("tart clone {image} {name} failed ({status})");
        }
        Ok(())
    }

    /// The `tart set NAME --cpu N --memory MB` analogue (resources are persistent in tart 2.x).
    fn set_resources(&self, cfg: &Config, name: &str, cpu: &str, memory: &str) -> Result<()> {
        let out = super::run_bounded(
            Command::new(&cfg.tart_bin).args(["set", name, "--cpu", cpu, "--memory", memory]),
            super::MUTATE_TIMEOUT,
            "tart set",
        )?;
        if !out.status.success() {
            bail!("tart set {name} failed ({})", out.status);
        }
        Ok(())
    }

    /// `tart set NAME --disk-size GB` — the new VM disk size.
    /// tart only grows a disk; shrinking fails (handled in create).
    fn set_disk_size(&self, cfg: &Config, name: &str, disk_gb: &str) -> Result<()> {
        let out = super::run_bounded(
            Command::new(&cfg.tart_bin).args(["set", name, "--disk-size", disk_gb]),
            super::MUTATE_TIMEOUT,
            "tart set --disk-size",
        )?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            bail!("tart set {name} --disk-size {disk_gb}: {}", err.trim());
        }
        Ok(())
    }

    /// `tart stop NAME 2>/dev/null || true` (best effort).
    fn stop(&self, cfg: &Config, name: &str) {
        let _ = Command::new(&cfg.tart_bin)
            .args(["stop", name])
            .stderr(Stdio::null())
            .status();
    }

    fn stop_checked(&self, cfg: &Config, name: &str, timeout: std::time::Duration) -> Result<()> {
        let out = super::run_bounded(
            Command::new(&cfg.tart_bin).args(["stop", name]),
            timeout,
            "tart stop",
        )?;
        let status = out.status;
        if !status.success() {
            bail!("tart stop {name} failed ({status})");
        }
        Ok(())
    }

    /// `printf 'y\n' | tart delete NAME 2>/dev/null || true` (best effort).
    fn delete(&self, cfg: &Config, name: &str) {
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

    fn delete_checked_timeout(
        &self,
        cfg: &Config,
        name: &str,
        timeout: std::time::Duration,
    ) -> Result<()> {
        let out = super::run_bounded_input(
            Command::new(&cfg.tart_bin).args(["delete", name]),
            timeout,
            "tart delete",
            Some(b"y\n"),
        )?;
        if !out.status.success() {
            bail!("tart delete {name} failed ({})", out.status);
        }
        Ok(())
    }

    /// The `nohup tart run … > log 2>&1 &` analogue: an own process group
    /// (terminal signals cannot reach it), stdout/stderr go to the log, the
    /// pid lands in the .pid file. The parent never waits, so the child is
    /// re-parented on exit — no zombies.
    //
    // Detachment is Unix-only by nature (process groups + the 0600 log
    // guarantee); non-Unix hosts fail closed instead of dropping either
    // guarantee (house pattern of `fsx::windows`).
    #[cfg(unix)]
    fn run_detached(&self, cfg: &Config, args: &[String], log_file: &Path) -> Result<u32> {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::process::CommandExt;
        let log = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(log_file)
            .with_context(|| format!("cannot open the log file {}", log_file.display()))?;
        let stderr = log.try_clone().context("failed to clone the log handle")?;
        let child = Command::new(&cfg.tart_bin)
            .arg("run") // detached: nohup semantics, own process group
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(stderr))
            .process_group(0)
            .spawn()
            .with_context(|| format!("failed to spawn {} run", cfg.tart_bin))?;
        Ok(child.id())
    }

    #[cfg(not(unix))]
    fn run_detached(&self, cfg: &Config, _args: &[String], _log_file: &Path) -> Result<u32> {
        bail!(
            "detached `{}` runs require Unix process groups and 0600 log files; \
             Windows hosts are not supported yet",
            cfg.tart_bin
        )
    }

    /// vm_run_mode() analogue: gui | headless from the live `tart run … NAME`
    /// cmdline. More reliable than guessing from the pid file.
    fn run_mode_from_ps(&self, ps: &[String], name: &str) -> Option<RunMode> {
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

    /// Pure assembly of the `tart run` arguments (security checks happen
    /// before this). tart format: --dir=NAME:HOST_PATH[:ro]; the last argument
    /// is the VM name.
    fn build_run_args(
        &self,
        gui: bool,
        os: &str,
        rosetta: &str,
        mounts: &[crate::state::Mount],
        vm_sync_root: &Path,
    ) -> Vec<String> {
        let mut args = Vec::new();
        if !gui {
            args.push("--no-graphics".to_string()); // tart 2.x has no --headless flag
        }
        if GuestOs::parse(os) == Some(GuestOs::Linux) && rosetta == "yes" {
            // tart detects the guest type from the VM config itself (--linux is gone in 2.x)
            args.push("--rosetta".to_string());
            args.push("rosetta".to_string());
        }
        for m in mounts {
            if m.host.is_empty() {
                continue;
            }
            // sanitized: the guest receives the secret-free copy, always read-only
            let host = if m.has_flag("sanitize") {
                vm_sync_root.join(&m.alias).to_string_lossy().to_string()
            } else {
                m.host.clone()
            };
            let mut spec = format!("{}:{}", m.alias, host);
            if m.has_flag("ro") || m.has_flag("sanitize") {
                spec.push_str(":ro");
            }
            args.push(format!("--dir={spec}"));
        }
        args
    }

    /// The `tart run …` line exactly as it will be executed.
    fn describe_run(&self, cfg: &Config, args: &[String]) -> String {
        format!("{} run {}", cfg.tart_bin, args.join(" "))
    }
}

/// Parse `tart list` output (a pure function, covered by tests).
pub(crate) fn parse_list_state(out: &str, name: &str) -> Option<String> {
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

/// Strict parser for lifecycle decisions. Empty or malformed output is an
/// error, distinct from a valid listing that does not contain the VM.
pub(crate) fn parse_list_state_checked(out: &str, name: &str) -> Result<Option<String>> {
    let mut lines = out.lines().filter(|line| !line.trim().is_empty());
    let header = lines
        .next()
        .ok_or_else(|| anyhow::anyhow!("backend list returned empty status output"))?;
    let header: Vec<_> = header.split_whitespace().collect();
    if !header
        .iter()
        .any(|field| field.eq_ignore_ascii_case("name"))
        || !header
            .iter()
            .any(|field| field.eq_ignore_ascii_case("state"))
    {
        bail!("backend list returned an unrecognized status header");
    }
    for (line_number, line) in lines.enumerate() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() < 4 {
            bail!(
                "backend list returned malformed status row {}",
                line_number + 2
            );
        }
        if fields[1] == name {
            return Ok(Some(fields[fields.len() - 1].to_string()));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST_OUT: &str = "Source Name                       Disk  Size  Accessed       State\n\
local  sandbox-dev                50 GB 32 GB 8 hours ago  running\n\
OCI    ghcr.io/cirruslabs/macos-tahoe-base:latest   50 GB 33 GB 10 hours ago stopped";

    #[test]
    fn parse_list_state_parses_rows() {
        // awk equivalent: NR>1 && $2==n {print $NF}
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
    fn checked_status_parser_distinguishes_absent_vm_from_malformed_output() {
        assert_eq!(
            parse_list_state_checked(LIST_OUT, "sandbox-dev")
                .unwrap()
                .as_deref(),
            Some("running")
        );
        assert_eq!(parse_list_state_checked(LIST_OUT, "missing").unwrap(), None);
        assert!(parse_list_state_checked("", "missing").is_err());
        assert!(parse_list_state_checked("some unrelated output\n", "missing").is_err());
        assert!(parse_list_state_checked("Source Name Disk State\nlocal vm\n", "vm").is_err());
    }

    #[test]
    fn run_mode_from_ps() {
        let backend = TartBackend;
        // a real cmdline: flags before the name, the name is the last word
        let ps = vec![
            "tmux client".to_string(),
            "/Applications/tart.app/Contents/MacOS/tart run --no-graphics sandbox-dev".to_string(),
        ];
        assert_eq!(
            backend.run_mode_from_ps(&ps, "sandbox-dev"),
            Some(RunMode::Headless)
        );

        let ps_gui = vec!["/opt/homebrew/bin/tart run sandbox-dev".to_string()];
        assert_eq!(
            backend.run_mode_from_ps(&ps_gui, "sandbox-dev"),
            Some(RunMode::Gui)
        );

        // noise without a match — no mode
        assert_eq!(backend.run_mode_from_ps(&ps, "other-vm"), None);

        // the last match wins (like the awk END block)
        let ps_mixed = vec![ps[0].clone(), ps_gui[0].clone(), ps[1].clone()];
        assert_eq!(
            backend.run_mode_from_ps(&ps_mixed, "sandbox-dev"),
            Some(RunMode::Headless)
        );
    }

    fn m(host: &str, alias: &str, flags: &str) -> crate::state::Mount {
        crate::state::Mount {
            host: host.into(),
            alias: alias.into(),
            flags: flags.into(),
        }
    }

    #[test]
    fn run_args_headless_macos() {
        let args = TartBackend.build_run_args(
            false,
            "macos",
            "no",
            &[
                m("/Users/u/Dev/proj", "proj", ""),
                m("/Users/u/docs", "ref", "ro"),
            ],
            Path::new("/sync"),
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
        let args = TartBackend.build_run_args(
            true,
            "linux",
            "yes",
            &[m("/h/x", "x", "ro,force")],
            Path::new("/sync"),
        );
        // force never reaches the args — it is a policy flag, not a tart one
        assert_eq!(args, vec!["--rosetta", "rosetta", "--dir=x:/h/x:ro"]);
    }

    #[test]
    fn run_args_sanitized_mount_uses_copy_ro() {
        // vm_sync_root = $STATE_DIR/sync/<vm name>; copy = <vm_sync_root>/<alias>
        // Argument assembly is pure; this does not run Tart on Windows.
        #[cfg(windows)]
        let (sync_root, expected) = (
            r"C:\state\sync\sandbox-x",
            r"--dir=proj:C:\state\sync\sandbox-x\proj:ro",
        );
        #[cfg(not(windows))]
        let (sync_root, expected) = (
            "/state/sync/sandbox-x",
            "--dir=proj:/state/sync/sandbox-x/proj:ro",
        );
        let args = TartBackend.build_run_args(
            false,
            "macos",
            "no",
            &[m("/Users/u/Dev/proj", "proj", "sanitize")],
            Path::new(sync_root),
        );
        assert_eq!(args, vec!["--no-graphics", expected]);
    }

    #[test]
    fn run_args_rosetta_is_linux_only() {
        // macos + rosetta=yes must NOT produce the tart --rosetta flag
        // (create warns about the mismatch and only stores ROSETTA=yes for
        // linux guests — this unit pins the backend side of that contract)
        let args = TartBackend.build_run_args(true, "macos", "yes", &[], Path::new("/sync"));
        assert!(args.is_empty(), "{args:?}");
    }
}
