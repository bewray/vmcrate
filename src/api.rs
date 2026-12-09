//! The external VM API — the only surface through which commands and domain
//! modules talk to a hypervisor backend.
//!
//! Layering follows the gogpu/wgpu principle: "If implementation CAN be
//! hidden — it MUST be hidden." Callers see backend-agnostic operations;
//! the backends themselves live under `backends/` and are selected at the
//! platform level through the configuration. The re-exports below are the
//! thin interop surface (the `BackendKind`/`RunMode` equivalents of hal).

pub use crate::backends::{BackendKind, RunMode};

use crate::backends::{self, Backend};
use crate::config::Config;
use anyhow::{Result, bail};
use std::path::Path;

/// The backend chosen by the configuration. Reserved kinds fail closed here —
/// the single admission decision lives in `backends::select`.
fn backend(cfg: &Config) -> Result<&'static dyn Backend> {
    backends::select(cfg.backend)
}

/// The backend binary must exist (in PATH or by explicit path).
pub fn require_backend(cfg: &Config) -> Result<()> {
    backend(cfg)?.require(cfg)
}

/// The backend version string (`init` prints it).
pub fn version(cfg: &Config) -> String {
    backend(cfg)
        .map(|b| b.version(cfg))
        .unwrap_or_else(|_| "unavailable".to_string())
}

/// All VM names known to the backend.
pub fn list_quiet(cfg: &Config) -> Result<Vec<String>> {
    backend(cfg)?.list(cfg)
}

/// The VM exists in the backend's registry.
pub fn vm_exists(cfg: &Config, name: &str) -> Result<bool> {
    backend(cfg)?.exists(cfg, name)
}

/// The honest status from `list` — `ip` may return a stale DHCP lease after
/// stop, the list state does not.
pub fn vm_state(cfg: &Config, name: &str) -> Option<String> {
    backend(cfg).ok()?.state(cfg, name)
}

/// The VM is running (in our shared state vocabulary).
pub fn vm_running(cfg: &Config, name: &str) -> bool {
    backend(cfg).map(|b| b.running(cfg, name)).unwrap_or(false)
}

/// The VM IP, or None while unknown/unavailable.
pub fn vm_ip(cfg: &Config, name: &str) -> Option<String> {
    backend(cfg).ok()?.ip(cfg, name)
}

/// The VM must be running and have an IP; returns the IP.
pub fn require_running(cfg: &Config, name: &str) -> Result<String> {
    backend(cfg)?.require_running(cfg, name)
}

/// Download a base image into the local cache.
pub fn pull(cfg: &Config, image: &str) -> Result<()> {
    backend(cfg)?.pull(cfg, image)
}

/// Clone a base image into a new VM.
pub fn clone(cfg: &Config, image: &str, name: &str) -> Result<()> {
    backend(cfg)?.clone(cfg, image, name)
}

/// Persistent CPU/memory settings of a VM.
pub fn set_resources(cfg: &Config, name: &str, cpu: &str, memory: &str) -> Result<()> {
    backend(cfg)?.set_resources(cfg, name, cpu, memory)
}

/// The new VM disk size (the backend may only grow a disk).
pub fn set_disk_size(cfg: &Config, name: &str, disk_gb: &str) -> Result<()> {
    backend(cfg)?.set_disk_size(cfg, name, disk_gb)
}

/// Best-effort stop (quiet — errors are not command failures).
pub fn stop_quiet(cfg: &Config, name: &str) {
    if let Ok(b) = backend(cfg) {
        b.stop(cfg, name);
    }
}

/// Best-effort delete of the VM in the backend's registry.
pub fn delete_quiet(cfg: &Config, name: &str) {
    if let Ok(b) = backend(cfg) {
        b.delete(cfg, name);
    }
}

/// Start the VM detached (own process group, output into the log file).
/// Returns the pid.
pub fn run_detached(cfg: &Config, args: &[String], log_file: &Path) -> Result<u32> {
    backend(cfg)?.run_detached(cfg, args, log_file)
}

/// Pure assembly of the backend's run arguments (security checks happen
/// before this); the last argument is the VM name.
pub fn build_run_args(
    cfg: &Config,
    gui: bool,
    os: &str,
    rosetta: &str,
    mounts: &[crate::state::Mount],
    vm_sync_root: &Path,
) -> Result<Vec<String>> {
    let backend = backend(cfg)?;
    // backend capability policy lives here (the dispatcher), not in commands:
    // vetu cannot do graphics windows, host mounts or Rosetta
    if backend.kind() == BackendKind::Vetu {
        if gui {
            bail!(
                "backend 'vetu' does not support graphics windows — the guest console is headless-only"
            );
        }
        if !mounts.is_empty() {
            bail!(
                "backend 'vetu' does not support host directory mounts yet — pending upstream support (ROADMAP §7.1)"
            );
        }
        if rosetta == "yes" {
            bail!(
                "backend 'vetu' does not support Rosetta — Linux binary translation is not wired yet"
            );
        }
    }
    Ok(backend.build_run_args(gui, os, rosetta, mounts, vm_sync_root))
}

/// The guest OS policy per backend (fail closed before any state is created).
/// tart runs macOS and Linux guests; vetu (Linux hosts) runs Linux guests
/// only — Cloud Hypervisor cannot run macOS.
pub fn guest_supported(cfg: &Config, guest: crate::platform::GuestOs) -> Result<()> {
    use crate::platform::GuestOs;
    let ok = match backend(cfg)?.kind() {
        BackendKind::Tart => matches!(guest, GuestOs::Macos | GuestOs::Linux),
        BackendKind::Vetu => matches!(guest, GuestOs::Linux),
        _ => false,
    };
    if !ok {
        bail!(
            "backend '{}' runs Linux guests only — {} guests are a tart/macOS capability",
            cfg.backend.as_conf(),
            guest.as_conf()
        );
    }
    Ok(())
}

/// The human-readable command line about to be started (`up` echoes it).
pub fn describe_run(cfg: &Config, args: &[String]) -> String {
    backend(cfg)
        .map(|b| b.describe_run(cfg, args))
        .unwrap_or_else(|_| "<backend unavailable>".to_string())
}

/// vm_run_mode() analogue: gui | headless | not running (None). Best effort —
/// an unavailable backend simply reports "no mode".
pub fn detect_run_mode(
    cfg: &Config,
    state: Option<&str>,
    ps: &[String],
    name: &str,
) -> Option<RunMode> {
    if state != Some("running") {
        return None;
    }
    backend(cfg).ok()?.run_mode_from_ps(ps, name)
}

/// Lines of `ps` — the host probe run-mode detection consumes. The argument
/// style comes from the platform layer (BSD vs procps).
pub fn ps_lines() -> Vec<String> {
    std::process::Command::new("ps")
        .args(crate::platform::ps_cmd_args())
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backends::BackendKind;
    use crate::config::SecretPolicy;
    use std::path::PathBuf;

    /// A full Config without touching the environment. The api layer never
    /// touches the state dir, so an empty path is fine here.
    fn test_cfg(backend: BackendKind) -> Config {
        Config {
            tart_bin: "tart".into(),
            vetu_bin: "vetu".into(),
            backend,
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
            secret_policy: SecretPolicy::Deny,
            secret_scan_depth: 4,
            ssh_config_sync: false,
            state_dir: PathBuf::new(),
            oauth_raw: std::collections::BTreeMap::new(),
        }
    }

    #[test]
    fn reserved_backend_fails_closed_in_every_result_op() {
        let cfg = test_cfg(BackendKind::Avf);
        let expect = |err: anyhow::Error| {
            let msg = err.to_string();
            assert!(msg.contains("not supported yet"), "{msg}");
        };
        expect(require_backend(&cfg).unwrap_err());
        expect(list_quiet(&cfg).unwrap_err());
        expect(vm_exists(&cfg, "vm").unwrap_err());
        expect(require_running(&cfg, "vm").unwrap_err());
        expect(pull(&cfg, "img").unwrap_err());
        expect(clone(&cfg, "img", "vm").unwrap_err());
        expect(set_resources(&cfg, "vm", "2", "2048").unwrap_err());
        expect(set_disk_size(&cfg, "vm", "40").unwrap_err());
        expect(
            run_detached(
                &cfg,
                &["vm".to_string()],
                std::path::Path::new("/unused.log"),
            )
            .unwrap_err(),
        );
        expect(
            build_run_args(
                &cfg,
                false,
                "macos",
                "no",
                &[],
                std::path::Path::new("/sync"),
            )
            .unwrap_err(),
        );
    }

    #[test]
    fn best_effort_ops_degrade_quietly_for_a_reserved_backend() {
        let cfg = test_cfg(BackendKind::Avf);
        assert_eq!(vm_state(&cfg, "vm"), None);
        assert!(!vm_running(&cfg, "vm"));
        assert_eq!(vm_ip(&cfg, "vm"), None);
        assert_eq!(version(&cfg), "unavailable");
        let ps = vec!["/opt/homebrew/bin/tart run sandbox-dev".to_string()];
        assert_eq!(
            detect_run_mode(&cfg, Some("running"), &ps, "sandbox-dev"),
            None
        );
        // no-ops: must not panic and must not spawn anything
        stop_quiet(&cfg, "vm");
        delete_quiet(&cfg, "vm");
    }

    #[test]
    fn detect_run_mode_needs_a_running_state() {
        let cfg = test_cfg(BackendKind::Tart);
        let ps = vec!["/opt/homebrew/bin/tart run sandbox-dev".to_string()];
        // the guard fires before the backend is consulted — no tart process starts
        assert_eq!(
            detect_run_mode(&cfg, Some("stopped"), &ps, "sandbox-dev"),
            None
        );
        assert_eq!(detect_run_mode(&cfg, None, &ps, "sandbox-dev"), None);
    }

    #[test]
    fn describe_run_formats_the_backend_command_line() {
        let cfg = test_cfg(BackendKind::Tart);
        let args = vec!["--no-graphics".to_string(), "sandbox-dev".to_string()];
        assert_eq!(
            describe_run(&cfg, &args),
            "tart run --no-graphics sandbox-dev"
        );
        // a reserved backend degrades instead of panicking
        assert_eq!(
            describe_run(&test_cfg(BackendKind::Qemu), &args),
            "<backend unavailable>"
        );
    }
}
