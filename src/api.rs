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

/// Resolve a VM's persisted backend, falling back to the selected default for
/// legacy state files and image names that have no VM metadata.
fn vm_backend(cfg: &Config, name: &str) -> Result<&'static dyn Backend> {
    let kind = vm_backend_kind(cfg, name)?;
    backends::select(kind)
}

/// Resolve a VM's backend kind from metadata; names that are not valid VM
/// names (for example OCI image references) use the process default.
pub fn vm_backend_kind(cfg: &Config, name: &str) -> Result<BackendKind> {
    let value = if crate::security::check_vm_name(name).is_ok() {
        let path = cfg.state_dir.join(format!("{name}.conf"));
        match std::fs::read_to_string(&path) {
            Ok(src) => crate::state::parse_conf(&src).remove("BACKEND"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(error).map_err(|e| {
                    anyhow::anyhow!("cannot read VM metadata {}: {e}", path.display())
                });
            }
        }
    } else {
        None
    };
    let kind = match value.as_deref() {
        Some(value) => BackendKind::parse(value)
            .ok_or_else(|| anyhow::anyhow!("VM '{name}' has unknown BACKEND='{value}'"))?,
        None => cfg.backend,
    };
    Ok(kind)
}

/// The backend binary must exist (in PATH or by explicit path).
pub fn require_backend(cfg: &Config) -> Result<()> {
    backend(cfg)?.require(cfg)
}

/// Probe adapters available on this host without changing the configured
/// default. `init` uses this to show valid setup choices on first install.
pub fn available_backends(cfg: &Config) -> Vec<BackendKind> {
    [BackendKind::Tart, BackendKind::Vetu, BackendKind::OpenVmm]
        .into_iter()
        .filter(|kind| {
            let mut selected = cfg.clone();
            selected.backend = *kind;
            backend_host_supported_for_kind(cfg, *kind).is_ok()
                && backends::select(*kind)
                    .and_then(|adapter| adapter.require(&selected))
                    .is_ok()
        })
        .collect()
}

/// Validate a backend against the current host OS and CPU architecture before
/// any project or VM mutation.
pub fn backend_host_supported_for_kind(_cfg: &Config, kind: BackendKind) -> Result<()> {
    match kind {
        BackendKind::Microvm => match (crate::platform::detect_host(), std::env::consts::ARCH) {
            (crate::platform::HostOs::Linux, "x86_64" | "aarch64") => Ok(()),
            (crate::platform::HostOs::Macos, "aarch64") => Ok(()),
            _ => bail!(
                "backend 'microvm' supports Linux x86_64/aarch64 with KVM and macOS Apple Silicon with Hypervisor.framework; this host is unsupported"
            ),
        },
        BackendKind::Tart => match crate::platform::detect_host() {
            crate::platform::HostOs::Macos | crate::platform::HostOs::Linux => Ok(()),
            _ => bail!("backend 'tart' is not supported on this host"),
        },
        BackendKind::Vetu if crate::platform::detect_host() == crate::platform::HostOs::Linux => {
            Ok(())
        }
        BackendKind::Vetu => bail!("backend 'vetu' requires a Linux host"),
        BackendKind::Avf | BackendKind::Qemu => backends::select(kind).map(|_| ()),
        BackendKind::OpenVmm => match (crate::platform::detect_host(), std::env::consts::ARCH) {
            // OpenVMM: Linux KVM (x64/aarch64), Windows WHP (x64/aarch64), macOS HVF (aarch64 only)
            (crate::platform::HostOs::Linux, "x86_64" | "aarch64") => Ok(()),
            (crate::platform::HostOs::Windows, "x86_64" | "aarch64") => Ok(()),
            (crate::platform::HostOs::Macos, "aarch64") => Ok(()),
            _ => bail!(
                "backend 'openvmm' supports Linux x86_64/aarch64 with KVM, Windows x86_64/aarch64 with WHP, and macOS ARM64 with Hypervisor.framework; this host is unsupported"
            ),
        },
    }
}

/// The backend version string (`init` prints it).
pub fn version(cfg: &Config) -> String {
    backend(cfg)
        .map(|b| b.version(cfg))
        .unwrap_or_else(|_| "unavailable".to_string())
}

/// All VM names known to the backend.
pub fn list_quiet(cfg: &Config) -> Result<Vec<String>> {
    // Validate the selected default before enumerating every installed adapter.
    backend(cfg)?;
    let mut names = Vec::new();
    for kind in [BackendKind::Tart, BackendKind::Vetu, BackendKind::OpenVmm] {
        let b = backends::select(kind)?;
        if b.require(cfg).is_ok() {
            names.extend(b.list(cfg)?);
        }
    }
    names.sort();
    names.dedup();
    Ok(names)
}

/// The VM exists in the backend's registry.
pub fn vm_exists(cfg: &Config, name: &str) -> Result<bool> {
    vm_backend(cfg, name)?.exists(cfg, name)
}

/// The honest status from `list` — `ip` may return a stale DHCP lease after
/// stop, the list state does not.
pub fn vm_state(cfg: &Config, name: &str) -> Option<String> {
    vm_backend(cfg, name).ok()?.state(cfg, name)
}

/// Checked status query for lifecycle operations. Unlike `vm_state`, backend
/// command failures remain visible to the caller.
pub fn vm_state_checked(cfg: &Config, name: &str) -> Result<Option<String>> {
    vm_backend(cfg, name)?.state_checked(cfg, name)
}

/// Checked status query with a caller-owned deadline, used by stop lifecycle.
pub fn vm_state_checked_timeout(
    cfg: &Config,
    name: &str,
    timeout: std::time::Duration,
) -> Result<Option<String>> {
    vm_backend(cfg, name)?.state_checked_timeout(cfg, name, timeout)
}

/// Bounded budget for read-only backend status queries used by preflight and
/// recovery commands.
pub fn backend_query_timeout() -> Result<std::time::Duration> {
    const DEFAULT_SECONDS: u64 = 30;
    const MAX_SECONDS: u64 = 86_400;
    match std::env::var("VMCRATE_BACKEND_QUERY_TIMEOUT_SECONDS") {
        Ok(raw) => {
            let seconds = raw.parse::<u64>().map_err(|_| anyhow::anyhow!("VMCRATE_BACKEND_QUERY_TIMEOUT_SECONDS must be an integer from 1 to {MAX_SECONDS}"))?;
            if seconds == 0 || seconds > MAX_SECONDS {
                anyhow::bail!(
                    "VMCRATE_BACKEND_QUERY_TIMEOUT_SECONDS must be an integer from 1 to {MAX_SECONDS}"
                );
            }
            Ok(std::time::Duration::from_secs(seconds))
        }
        Err(std::env::VarError::NotPresent) => Ok(std::time::Duration::from_secs(DEFAULT_SECONDS)),
        Err(error) => Err(error.into()),
    }
}

/// The VM is running (in our shared state vocabulary).
pub fn vm_running(cfg: &Config, name: &str) -> bool {
    vm_backend(cfg, name)
        .map(|b| b.running(cfg, name))
        .unwrap_or(false)
}

/// The VM IP, or None while unknown/unavailable.
pub fn vm_ip(cfg: &Config, name: &str) -> Option<String> {
    let raw = vm_backend(cfg, name).ok()?.ip(cfg, name)?;
    let address: std::net::IpAddr = raw.trim().parse().ok()?;
    Some(address.to_string())
}

/// The VM must be running and have an IP; returns the IP.
pub fn require_running(cfg: &Config, name: &str) -> Result<String> {
    let raw = vm_backend(cfg, name)?.require_running(cfg, name)?;
    let address: std::net::IpAddr = raw
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("backend returned an invalid IP address"))?;
    Ok(address.to_string())
}

/// Download a base image into the local cache.
pub fn pull(cfg: &Config, image: &str) -> Result<()> {
    backend(cfg)?.pull(cfg, image)
}

/// Download an image using an explicitly selected backend. Compose uses this
/// when services in one project target different runtimes.
pub fn pull_for_backend(cfg: &Config, kind: BackendKind, image: &str) -> Result<()> {
    let mut selected = cfg.clone();
    selected.backend = kind;
    backend(&selected)?.pull(&selected, image)
}

/// Clone a base image into a new VM.
pub fn clone(cfg: &Config, image: &str, name: &str) -> Result<()> {
    backend(cfg)?.clone(cfg, image, name)
}

/// Persistent CPU/memory settings of a VM.
pub fn set_resources(cfg: &Config, name: &str, cpu: &str, memory: &str) -> Result<()> {
    vm_backend(cfg, name)?.set_resources(cfg, name, cpu, memory)
}

/// The new VM disk size (the backend may only grow a disk).
pub fn set_disk_size(cfg: &Config, name: &str, disk_gb: &str) -> Result<()> {
    vm_backend(cfg, name)?.set_disk_size(cfg, name, disk_gb)
}

/// Best-effort stop (quiet — errors are not command failures).
pub fn stop_quiet(cfg: &Config, name: &str) {
    if let Ok(b) = vm_backend(cfg, name) {
        b.stop(cfg, name);
    }
}

/// Stop a VM and preserve backend command errors for lifecycle callers.
pub fn stop_checked(cfg: &Config, name: &str, timeout: std::time::Duration) -> Result<()> {
    vm_backend(cfg, name)?.stop_checked(cfg, name, timeout)
}

/// Delete a VM and preserve backend command failures for lifecycle callers.
pub fn delete_checked_timeout(
    cfg: &Config,
    name: &str,
    timeout: std::time::Duration,
) -> Result<()> {
    vm_backend(cfg, name)?.delete_checked_timeout(cfg, name, timeout)
}

/// Best-effort delete of the VM in the backend's registry.
pub fn delete_quiet(cfg: &Config, name: &str) {
    if let Ok(b) = vm_backend(cfg, name) {
        b.delete(cfg, name);
    }
}

/// Start the VM detached (own process group, output into the log file).
/// Returns the pid.
pub fn run_detached(cfg: &Config, args: &[String], log_file: &Path) -> Result<u32> {
    let name = args.last().map(String::as_str).unwrap_or_default();
    vm_backend(cfg, name)?.run_detached(cfg, args, log_file)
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
    let guest = crate::platform::validate_guest_os(os)?;
    guest_supported(cfg, guest)?;
    validate_features(cfg, gui, rosetta, mounts)?;
    Ok(backend.build_run_args(gui, os, rosetta, mounts, vm_sync_root))
}

/// Reject settings the selected backend cannot honor. Commands call this
/// before mutating state or creating a VM; `build_run_args` repeats it as a
/// final guard at the backend boundary.
pub fn validate_features(
    cfg: &Config,
    gui: bool,
    rosetta: &str,
    mounts: &[crate::state::Mount],
) -> Result<()> {
    if !matches!(
        backend(cfg)?.kind(),
        BackendKind::Vetu | BackendKind::OpenVmm
    ) {
        return Ok(());
    }
    if gui {
        bail!(
            "backend '{}' does not support graphics windows — the guest console is headless-only",
            cfg.backend.as_conf()
        );
    }
    if !mounts.is_empty() {
        bail!(
            "backend '{}' does not support host directory mounts",
            cfg.backend.as_conf()
        );
    }
    if rosetta == "yes" {
        bail!(
            "backend '{}' does not support Rosetta",
            cfg.backend.as_conf()
        );
    }
    Ok(())
}

/// Capability check for a command targeting an explicit backend instead of
/// the process default (for example, a per-service Compose backend).
pub fn validate_features_for_backend(
    cfg: &Config,
    kind: BackendKind,
    gui: bool,
    rosetta: &str,
    mounts: &[crate::state::Mount],
) -> Result<()> {
    let mut selected = cfg.clone();
    selected.backend = kind;
    validate_features(&selected, gui, rosetta, mounts)
}

/// vmcrate's managed peer-IP networking currently relies on Tart guests being
/// reachable on the shared NAT network. Vetu's default networking is local to
/// the host; vmcrate does not configure bridges or guest routing for it.
/// OpenVMM's default networking is also host-local.
pub fn require_peer_network(cfg: &Config) -> Result<()> {
    let kind = backend(cfg)?.kind();
    if kind == BackendKind::Vetu {
        bail!(
            "managed guest-to-guest networking is not available with vetu's default network; configure guest networking outside vmcrate or use Tart"
        );
    }
    if kind == BackendKind::OpenVmm {
        bail!(
            "managed guest-to-guest networking is not available with openvmm's default network; configure guest networking outside vmcrate or use Tart"
        );
    }
    Ok(())
}

/// Peer-network capability check for an explicitly selected backend.
pub fn require_peer_network_for_backend(cfg: &Config, kind: BackendKind) -> Result<()> {
    let mut selected = cfg.clone();
    selected.backend = kind;
    require_peer_network(&selected)
}

/// Validate managed networking against a VM's persisted backend.
pub fn require_vm_peer_network(cfg: &Config, name: &str) -> Result<()> {
    let kind = vm_backend(cfg, name)?.kind();
    if kind == BackendKind::Vetu {
        bail!(
            "managed guest-to-guest networking is unavailable with vetu's default host-local network"
        );
    }
    if kind == BackendKind::OpenVmm {
        bail!(
            "managed guest-to-guest networking is unavailable with openvmm's default host-local network"
        );
    }
    Ok(())
}

/// The guest OS policy per backend (fail closed before any state is created).
/// tart runs macOS and Linux guests; vetu (Linux hosts) runs Linux guests
/// only — Cloud Hypervisor cannot run macOS.
pub fn guest_supported(cfg: &Config, guest: crate::platform::GuestOs) -> Result<()> {
    use crate::platform::GuestOs;
    let ok = match backend(cfg)?.kind() {
        BackendKind::Tart => matches!(guest, GuestOs::Macos | GuestOs::Linux),
        BackendKind::Vetu => matches!(guest, GuestOs::Linux),
        BackendKind::OpenVmm => matches!(guest, GuestOs::Linux),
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

/// Guest OS capability check for an explicitly selected backend.
pub fn guest_supported_for_backend(
    cfg: &Config,
    kind: BackendKind,
    guest: crate::platform::GuestOs,
) -> Result<()> {
    let mut selected = cfg.clone();
    selected.backend = kind;
    guest_supported(&selected, guest)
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
    vm_backend(cfg, name).ok()?.run_mode_from_ps(ps, name)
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
    use crate::backends::{BackendKind, select};
    use crate::config::SecretPolicy;
    use std::path::PathBuf;

    /// A full Config without touching the environment. The api layer never
    /// touches the state dir, so an empty path is fine here.
    fn test_cfg(backend: BackendKind) -> Config {
        Config {
            tart_bin: "tart".into(),
            vetu_bin: "vetu".into(),
            openvmm_bin: "openvmm".into(),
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

    #[cfg(unix)]
    #[test]
    fn list_quiet_skips_unavailable_adapters_and_returns_tart_vms() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::testutil::TempDir::new(
            std::path::Path::new(&std::env::temp_dir()),
            "api-list-backends",
        );
        let tart = dir.path().join("tart");
        std::fs::write(&tart, "#!/bin/sh\nprintf 'vm-one\\nvm-two\\n'\n").unwrap();
        std::fs::set_permissions(&tart, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut cfg = test_cfg(BackendKind::Tart);
        cfg.tart_bin = tart.to_string_lossy().into_owned();
        cfg.vetu_bin = dir
            .path()
            .join("missing-vetu")
            .to_string_lossy()
            .into_owned();
        cfg.openvmm_bin = dir
            .path()
            .join("missing-openvmm")
            .to_string_lossy()
            .into_owned();

        assert_eq!(list_quiet(&cfg).unwrap(), ["vm-one", "vm-two"]);
    }

    #[test]
    fn vm_backend_uses_metadata_and_falls_back_for_legacy_state() {
        let dir = std::env::temp_dir().join(format!("vmcrate-api-backend-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = test_cfg(BackendKind::Tart);
        cfg.state_dir = dir.clone();
        assert_eq!(
            vm_backend(&cfg, "legacy").unwrap().kind(),
            BackendKind::Tart
        );
        std::fs::write(dir.join("linux-vm.conf"), "BACKEND=vetu\n").unwrap();
        assert_eq!(
            vm_backend(&cfg, "linux-vm").unwrap().kind(),
            BackendKind::Vetu
        );
        std::fs::write(dir.join("bad-vm.conf"), "BACKEND=unknown\n").unwrap();
        assert!(vm_backend(&cfg, "bad-vm").is_err());
        std::fs::create_dir(dir.join("unreadable-vm.conf")).unwrap();
        assert!(vm_backend(&cfg, "unreadable-vm").is_err());
        std::fs::remove_dir_all(dir).unwrap();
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

    #[test]
    fn vetu_capabilities_fail_before_run_or_peer_networking() {
        let cfg = test_cfg(BackendKind::Vetu);
        let mount = crate::state::Mount {
            host: "/tmp/project".into(),
            alias: "project".into(),
            flags: String::new(),
        };
        let err = validate_features(&cfg, false, "no", &[mount])
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("does not support host directory mounts"),
            "{err}"
        );
        let err = validate_features(&cfg, false, "yes", &[])
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not support Rosetta"), "{err}");
        let err = require_peer_network(&cfg).unwrap_err().to_string();
        assert!(err.contains("not available with vetu"), "{err}");
    }

    #[test]
    fn openvmm_capabilities_fail_before_run_or_peer_networking() {
        let cfg = test_cfg(BackendKind::OpenVmm);
        let mount = crate::state::Mount {
            host: "/tmp/project".into(),
            alias: "project".into(),
            flags: String::new(),
        };
        let err = validate_features(&cfg, false, "no", &[mount])
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("does not support host directory mounts"),
            "{err}"
        );
        let err = validate_features(&cfg, false, "yes", &[])
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not support Rosetta"), "{err}");
        let err = require_peer_network(&cfg).unwrap_err().to_string();
        assert!(err.contains("not available with openvmm"), "{err}");
    }

    #[test]
    fn openvmm_guest_supported_linux_only() {
        use crate::platform::GuestOs;
        let cfg = test_cfg(BackendKind::OpenVmm);
        // linux guest is supported
        assert!(guest_supported(&cfg, GuestOs::Linux).is_ok());
        // macos and windows guests are rejected
        let err = guest_supported(&cfg, GuestOs::Macos)
            .unwrap_err()
            .to_string();
        assert!(err.contains("runs Linux guests only"), "{err}");
        let err = guest_supported(&cfg, GuestOs::Windows)
            .unwrap_err()
            .to_string();
        assert!(err.contains("runs Linux guests only"), "{err}");
    }

    #[test]
    fn openvmm_validate_features_for_backend() {
        let cfg = test_cfg(BackendKind::Tart);
        // explicit OpenVmm backend rejects gui
        let err = validate_features_for_backend(&cfg, BackendKind::OpenVmm, true, "no", &[])
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not support graphics windows"), "{err}");
        // explicit OpenVmm backend rejects mounts
        let mount = crate::state::Mount {
            host: "/tmp/project".into(),
            alias: "project".into(),
            flags: String::new(),
        };
        let err = validate_features_for_backend(&cfg, BackendKind::OpenVmm, false, "no", &[mount])
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("does not support host directory mounts"),
            "{err}"
        );
    }

    #[test]
    fn openvmm_describe_run_reports_disabled_backend_with_default_args() {
        let cfg = test_cfg(BackendKind::OpenVmm);
        let args = vec!["sandbox-dev".to_string()];
        assert_eq!(describe_run(&cfg, &args), "OpenVMM backend is not enabled");
    }

    #[test]
    fn openvmm_is_not_reserved_select_succeeds() {
        assert_eq!(
            select(BackendKind::OpenVmm).unwrap().kind(),
            BackendKind::OpenVmm
        );
    }

    // ---- host-gate for OpenVmm ----------------------------------------------

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn openvmm_host_supported_linux_x86_64_and_aarch64() {
        let cfg = test_cfg(BackendKind::OpenVmm);
        assert!(backend_host_supported_for_kind(&cfg, BackendKind::OpenVmm).is_ok());
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn openvmm_host_supported_macos_aarch64() {
        let cfg = test_cfg(BackendKind::OpenVmm);
        assert!(backend_host_supported_for_kind(&cfg, BackendKind::OpenVmm).is_ok());
    }

    #[cfg(all(
        target_os = "windows",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn openvmm_host_supported_windows_x86_64_and_aarch64() {
        let cfg = test_cfg(BackendKind::OpenVmm);
        assert!(backend_host_supported_for_kind(&cfg, BackendKind::OpenVmm).is_ok());
    }

    #[cfg(not(any(
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ),
        all(
            target_os = "windows",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ),
        all(target_os = "macos", target_arch = "aarch64"),
    )))]
    #[test]
    fn openvmm_host_unsupported_on_other_platforms() {
        let cfg = test_cfg(BackendKind::OpenVmm);
        let err = backend_host_supported_for_kind(&cfg, BackendKind::OpenVmm)
            .unwrap_err()
            .to_string();
        assert!(err.contains("unsupported"), "{err}");
    }

    #[cfg(target_os = "macos")]
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn openvmm_host_unsupported_macos_x86_64() {
        let cfg = test_cfg(BackendKind::OpenVmm);
        let err = backend_host_supported_for_kind(&cfg, BackendKind::OpenVmm)
            .unwrap_err()
            .to_string();
        assert!(err.contains("unsupported"), "{err}");
    }

    // ---- guest_supported: Linux only ----------------------------------------

    #[test]
    fn openvmm_guest_supported_boundary() {
        use crate::platform::GuestOs;
        let cfg = test_cfg(BackendKind::OpenVmm);
        assert!(guest_supported(&cfg, GuestOs::Linux).is_ok());
        assert!(guest_supported(&cfg, GuestOs::Macos).is_err());
        assert!(guest_supported(&cfg, GuestOs::Windows).is_err());
    }

    #[test]
    fn openvmm_guest_supported_for_backend_explicit() {
        use crate::platform::GuestOs;
        let cfg = test_cfg(BackendKind::Tart);
        assert!(guest_supported_for_backend(&cfg, BackendKind::OpenVmm, GuestOs::Linux).is_ok());
        assert!(guest_supported_for_backend(&cfg, BackendKind::OpenVmm, GuestOs::Macos).is_err());
    }

    // ---- validate_features: rejects gui, mounts, rosetta ---------------------

    #[test]
    fn openvmm_validate_features_rejects_gui() {
        let cfg = test_cfg(BackendKind::OpenVmm);
        let err = validate_features(&cfg, true, "no", &[])
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not support graphics windows"), "{err}");
    }

    #[test]
    fn openvmm_validate_features_rejects_mounts() {
        let cfg = test_cfg(BackendKind::OpenVmm);
        let mount = crate::state::Mount {
            host: "/tmp/project".into(),
            alias: "project".into(),
            flags: String::new(),
        };
        let err = validate_features(&cfg, false, "no", &[mount])
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("does not support host directory mounts"),
            "{err}"
        );
    }

    #[test]
    fn openvmm_validate_features_rejects_rosetta() {
        let cfg = test_cfg(BackendKind::OpenVmm);
        let err = validate_features(&cfg, false, "yes", &[])
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not support Rosetta"), "{err}");
    }

    #[test]
    fn openvmm_validate_features_ok_for_headless_linux_no_mounts() {
        let cfg = test_cfg(BackendKind::OpenVmm);
        assert!(validate_features(&cfg, false, "no", &[]).is_ok());
    }

    // ---- require_peer_network: rejected for OpenVmm --------------------------

    #[test]
    fn openvmm_require_peer_network_rejected() {
        let cfg = test_cfg(BackendKind::OpenVmm);
        let err = require_peer_network(&cfg).unwrap_err().to_string();
        assert!(err.contains("not available with openvmm"), "{err}");
    }

    #[test]
    fn openvmm_require_peer_network_for_backend_explicit() {
        let cfg = test_cfg(BackendKind::Tart);
        let err = require_peer_network_for_backend(&cfg, BackendKind::OpenVmm)
            .unwrap_err()
            .to_string();
        assert!(err.contains("not available with openvmm"), "{err}");
    }

    #[test]
    fn openvmm_require_vm_peer_network_rejected() {
        let dir = std::env::temp_dir().join(format!("vmcrate-api-peer-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = test_cfg(BackendKind::OpenVmm);
        cfg.state_dir = dir.clone();
        std::fs::write(dir.join("vm.conf"), "BACKEND=openvmm\n").unwrap();
        let err = require_vm_peer_network(&cfg, "vm").unwrap_err().to_string();
        assert!(err.contains("unavailable with openvmm"), "{err}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    // ---- describe_run --------------------------------------------------------

    #[test]
    fn openvmm_describe_run_reports_disabled_backend_with_flags() {
        let cfg = test_cfg(BackendKind::OpenVmm);
        let args = vec!["--no-graphics".to_string(), "sandbox-dev".to_string()];
        assert_eq!(describe_run(&cfg, &args), "OpenVMM backend is not enabled");
    }
}
