//! The OpenVMM backend: thin wrappers over the OpenVMM CLI (Microsoft's Rust
//! VMM). Implementation behind `crate::api` — domain code never imports this
//! module directly.
//!
//! Disabled prototype. The host/guest combinations and capabilities below are
//! proposed adapter behavior, not a shipped or verified vmcrate contract.
//!
//! Proposed argv shape (unverified against an upstream CLI contract):
//! - `openvmm start NAME`, `openvmm stop NAME`, `openvmm delete NAME`,
//!   `openvmm ip NAME`, `openvmm list` — same shape as tart/vetu;
//! - `openvmm set NAME --cpu N --memory MB --disk-size GB` (grow-only disk);
//! - no `--graphics`, no `--dir` mounts, no rosetta flags.

use super::{Backend, BackendKind, RunMode};
use crate::config::Config;
use crate::fsx::which;
use anyhow::{Context, Result, bail};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

/// The singleton OpenVMM backend (stateless — the configuration carries settings).
pub(crate) static OPENVMM: OpenVmmBackend = OpenVmmBackend;

/// Microsoft OpenVMM via its CLI.
pub(crate) struct OpenVmmBackend;

fn backend_enabled() -> bool {
    false
}

fn unavailable<T>() -> Result<T> {
    bail!("OpenVMM backend is not enabled: its CLI contract awaits verified integration")
}

impl Backend for OpenVmmBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::OpenVmm
    }

    fn require(&self, cfg: &Config) -> Result<()> {
        if !backend_enabled() {
            return unavailable();
        }
        if which(&cfg.openvmm_bin).is_none() {
            bail!("OpenVMM not found. Install it: see https://github.com/microsoft/openvmm");
        }
        Ok(())
    }

    fn version(&self, cfg: &Config) -> String {
        if !backend_enabled() {
            return "unavailable".to_string();
        }
        Command::new(&cfg.openvmm_bin)
            .arg("--version")
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "ok".to_string())
    }

    fn list(&self, cfg: &Config) -> Result<Vec<String>> {
        if !backend_enabled() {
            return unavailable();
        }
        let out = Command::new(&cfg.openvmm_bin)
            .args(["list", "--quiet"])
            .output()
            .context("failed to run openvmm list --quiet")?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            bail!(
                "openvmm list --quiet failed ({}): {}",
                out.status,
                err.trim()
            );
        }
        Ok(String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect())
    }

    fn exists(&self, cfg: &Config, name: &str) -> Result<bool> {
        if !backend_enabled() {
            return unavailable();
        }
        Ok(self.list(cfg)?.iter().any(|n| n == name))
    }

    fn state(&self, cfg: &Config, name: &str) -> Option<String> {
        if !backend_enabled() {
            return None;
        }
        let out = Command::new(&cfg.openvmm_bin).arg("list").output().ok()?;
        super::tart::parse_list_state(&String::from_utf8_lossy(&out.stdout), name)
    }

    fn state_checked(&self, _cfg: &Config, _name: &str) -> Result<Option<String>> {
        unavailable()
    }

    fn state_checked_timeout(
        &self,
        _cfg: &Config,
        _name: &str,
        _timeout: std::time::Duration,
    ) -> Result<Option<String>> {
        unavailable()
    }

    fn running(&self, cfg: &Config, name: &str) -> bool {
        if !backend_enabled() {
            return false;
        }
        self.state(cfg, name).as_deref() == Some("running")
    }

    fn ip(&self, cfg: &Config, name: &str) -> Option<String> {
        if !backend_enabled() {
            return None;
        }
        let out = Command::new(&cfg.openvmm_bin)
            .args(["ip", name])
            .output()
            .ok()?;
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        (!s.is_empty()).then_some(s)
    }

    fn require_running(&self, cfg: &Config, name: &str) -> Result<String> {
        if !backend_enabled() {
            return unavailable();
        }
        if !self.running(cfg, name) {
            bail!("VM '{name}' is not running. Try: vmcrate start {name}");
        }
        let ip = self.ip(cfg, name).unwrap_or_default();
        if ip.is_empty() {
            bail!("VM '{name}' is running but has no IP yet — wait a few seconds");
        }
        Ok(ip)
    }

    fn pull(&self, cfg: &Config, image: &str) -> Result<()> {
        if !backend_enabled() {
            return unavailable();
        }
        let status = Command::new(&cfg.openvmm_bin)
            .args(["pull", image])
            .status()
            .context("failed to spawn openvmm pull")?;
        if !status.success() {
            bail!("openvmm pull {image} failed ({status})");
        }
        Ok(())
    }

    fn clone(&self, cfg: &Config, image: &str, name: &str) -> Result<()> {
        if !backend_enabled() {
            return unavailable();
        }
        let status = Command::new(&cfg.openvmm_bin)
            .args(["clone", image, name])
            .status()
            .context("failed to spawn openvmm clone")?;
        if !status.success() {
            bail!("openvmm clone {image} {name} failed ({status})");
        }
        Ok(())
    }

    fn set_resources(&self, cfg: &Config, name: &str, cpu: &str, memory: &str) -> Result<()> {
        if !backend_enabled() {
            return unavailable();
        }
        let status = Command::new(&cfg.openvmm_bin)
            .args(["set", name, "--cpu", cpu, "--memory", memory])
            .stdout(Stdio::null())
            .status()
            .context("failed to spawn openvmm set")?;
        if !status.success() {
            bail!("openvmm set {name} failed ({status})");
        }
        Ok(())
    }

    fn set_disk_size(&self, cfg: &Config, name: &str, disk_gb: &str) -> Result<()> {
        if !backend_enabled() {
            return unavailable();
        }
        let out = Command::new(&cfg.openvmm_bin)
            .args(["set", name, "--disk-size", disk_gb])
            .output()
            .context("failed to spawn openvmm set")?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            bail!("openvmm set {name} --disk-size {disk_gb}: {err}");
        }
        Ok(())
    }

    fn stop(&self, cfg: &Config, name: &str) {
        if !backend_enabled() {
            return;
        }
        let _ = Command::new(&cfg.openvmm_bin)
            .args(["stop", name])
            .stderr(Stdio::null())
            .status();
    }

    fn stop_checked(
        &self,
        _cfg: &Config,
        _name: &str,
        _timeout: std::time::Duration,
    ) -> Result<()> {
        unavailable()
    }

    fn delete(&self, cfg: &Config, name: &str) {
        if !backend_enabled() {
            return;
        }
        let Ok(mut child) = Command::new(&cfg.openvmm_bin)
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
        _cfg: &Config,
        _name: &str,
        _timeout: std::time::Duration,
    ) -> Result<()> {
        unavailable()
    }

    fn run_detached(&self, cfg: &Config, args: &[String], log_file: &Path) -> Result<u32> {
        if !backend_enabled() {
            return unavailable();
        }
        use std::os::unix::process::CommandExt;
        let log = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(log_file)
            .with_context(|| format!("cannot open the log file {}", log_file.display()))?;
        let stderr = log.try_clone().context("failed to clone the log handle")?;
        let child = Command::new(&cfg.openvmm_bin)
            .arg("start")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(stderr))
            .process_group(0)
            .spawn()
            .with_context(|| format!("failed to spawn {} start", cfg.openvmm_bin))?;
        Ok(child.id())
    }

    fn run_mode_from_ps(&self, ps: &[String], name: &str) -> Option<RunMode> {
        if !backend_enabled() {
            return None;
        }
        for line in ps {
            if line.contains("openvmm start") && line.split_whitespace().last() == Some(name) {
                return Some(RunMode::Headless);
            }
        }
        None
    }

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

    fn describe_run(&self, cfg: &Config, args: &[String]) -> String {
        if !backend_enabled() {
            return "OpenVMM backend is not enabled".to_string();
        }
        format!("{} start {}", cfg.openvmm_bin, args.join(" "))
    }
}

/// Write a small executable that acts as the openvmm CLI (test scaffolding).
#[cfg(all(test, unix))]
pub fn fake_openvmm(dir: &Path, body: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let bin = dir.join("openvmm");
    fs::write(&bin, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    bin
}

/// A Config whose openvmm_bin points at `bin` (test scaffolding; mirrors
/// api::tests::test_cfg).
#[cfg(all(test, unix))]
pub fn cfg_with_bin(bin: &Path) -> Config {
    Config {
        tart_bin: "tart".into(),
        vetu_bin: "vetu".into(),
        openvmm_bin: bin.to_string_lossy().to_string(),
        backend: BackendKind::OpenVmm,
        locale: crate::i18n::Locale::default(),
        vm_name_prefix: "sandbox-".into(),
        image_macos: String::new(),
        image_linux: String::new(),
        default_os: "macos".into(),
        default_ssh_user: String::new(),
        default_ssh_password: String::new(),
        default_cpu: "4".into(),
        default_memory_mb: "4096".into(),
        default_disk_gb: "60".into(),
        allowed_mount_roots_raw: String::new(),
        allowed_mount_roots: vec![],
        ip_wait_seconds: 180,
        secret_patterns: vec![],
        secret_policy: crate::config::SecretPolicy::Deny,
        secret_scan_depth: 4,
        ssh_config_sync: false,
        state_dir: std::path::PathBuf::new(),
        oauth_raw: std::collections::BTreeMap::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_mode_is_unavailable_until_integrated() {
        let backend = OpenVmmBackend;
        let ps = vec![
            "tmux client".to_string(),
            "/usr/local/bin/openvmm start sandbox-dev".to_string(),
        ];
        assert_eq!(backend.run_mode_from_ps(&ps, "sandbox-dev"), None);
        assert_eq!(backend.run_mode_from_ps(&ps, "other-vm"), None);
    }

    #[test]
    fn run_args_carry_only_the_name() {
        let m = crate::state::Mount {
            host: "/h".into(),
            alias: "a".into(),
            flags: "ro".into(),
        };
        let args = OpenVmmBackend.build_run_args(
            true,
            "linux",
            "yes",
            &[m],
            std::path::Path::new("/sync"),
        );
        assert!(args.is_empty(), "{args:?}");
    }

    #[test]
    fn list_state_reuses_the_tart_parser() {
        let out = "Source Name Disk State\nlocal  vm1  60GB  running\nOCI  img  2GB  stopped";
        assert_eq!(
            super::super::tart::parse_list_state(out, "vm1").as_deref(),
            Some("running")
        );
        assert_eq!(
            super::super::tart::parse_list_state(out, "img").as_deref(),
            Some("stopped")
        );
        assert_eq!(super::super::tart::parse_list_state(out, "nope"), None);
    }

    #[cfg(unix)]
    #[test]
    fn all_operations_fail_closed_without_executing_the_binary() {
        let dir =
            crate::testutil::TempDir::new(std::path::Path::new(&std::env::temp_dir()), "ovm-names");
        let marker = dir.path().join("invoked");
        let bin = fake_openvmm(
            dir.path(),
            &format!("echo invoked >> '{}'", marker.display()),
        );
        let cfg = cfg_with_bin(&bin);
        let name = "vm-one";
        assert!(OpenVmmBackend.require(&cfg).is_err());
        assert_eq!(OpenVmmBackend.version(&cfg), "unavailable");
        assert!(OpenVmmBackend.list(&cfg).is_err());
        assert!(OpenVmmBackend.exists(&cfg, name).is_err());
        assert_eq!(OpenVmmBackend.state(&cfg, name), None);
        assert!(!OpenVmmBackend.running(&cfg, name));
        assert_eq!(OpenVmmBackend.ip(&cfg, name), None);
        assert!(OpenVmmBackend.require_running(&cfg, name).is_err());
        assert!(OpenVmmBackend.pull(&cfg, "img").is_err());
        assert!(OpenVmmBackend.clone(&cfg, "img", name).is_err());
        assert!(
            OpenVmmBackend
                .set_resources(&cfg, name, "2", "2048")
                .is_err()
        );
        assert!(OpenVmmBackend.set_disk_size(&cfg, name, "40").is_err());
        OpenVmmBackend.stop(&cfg, name);
        OpenVmmBackend.delete(&cfg, name);
        assert!(
            OpenVmmBackend
                .run_detached(&cfg, &[name.into()], &dir.path().join("vm.log"))
                .is_err()
        );
        assert!(!marker.exists(), "OpenVMM executable was invoked");
    }
}
