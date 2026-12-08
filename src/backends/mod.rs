//! Backend abstraction — the HAL between the public API and the hypervisor
//! implementations (the gogpu/wgpu `internal/hal` analogue).
//!
//! Backends are selected at the platform level: the configuration carries a
//! [`BackendKind`], [`select`] maps it to the implementation. Backend modules
//! are crate-internal — they are not part of the external API; everything
//! outside goes through `crate::api`.

use crate::config::Config;
use anyhow::{Result, bail};
use std::path::Path;

pub mod tart;
pub mod vetu;

/// Which hypervisor backend drives the VMs (the `BACKEND` config key).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BackendKind {
    /// cirruslabs tart (macOS hosts, macOS/Linux guests) — the only backend today.
    #[default]
    Tart,
    /// Apple Virtualization.framework — reserved for a native macOS backend.
    Avf,
    /// QEMU — reserved for a cross-platform backend.
    Qemu,
    /// Vetu — the tart-style Linux-host virtualization toolset (openai/vetu,
    /// Cloud Hypervisor). Recognized so Linux-host configs can be shared,
    /// fails closed until a backend lands.
    Vetu,
}

impl BackendKind {
    /// Parse the `BACKEND` conf value. Reserved kinds parse fine and fail
    /// later in [`select`] — the same pattern as the reserved `windows` guest OS.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "tart" => Some(Self::Tart),
            "avf" | "apple" => Some(Self::Avf),
            "qemu" => Some(Self::Qemu),
            "vetu" => Some(Self::Vetu),
            _ => None,
        }
    }

    /// Canonical conf spelling.
    pub fn as_conf(&self) -> &'static str {
        match self {
            Self::Tart => "tart",
            Self::Avf => "avf",
            Self::Qemu => "qemu",
            Self::Vetu => "vetu",
        }
    }
}

/// The default backend while only one exists. When a second backend lands,
/// the per-host default moves into `platform.rs` (the platform layer owns
/// OS-specific defaults).
pub fn default_backend() -> BackendKind {
    BackendKind::default()
}

/// Map the configured kind to the implementation. Reserved kinds fail closed
/// here — the single decision point for backend admission (the same pattern
/// as the "Windows guests are not supported yet" message).
pub(crate) fn select(kind: BackendKind) -> Result<&'static dyn Backend> {
    match kind {
        BackendKind::Tart => Ok(&tart::TART),
        BackendKind::Avf => bail!(
            "backend 'avf' (Apple Virtualization.framework) is not supported yet — 'tart' is the only backend today"
        ),
        BackendKind::Qemu => {
            bail!("backend 'qemu' is not supported yet — 'tart' is the only backend today")
        }
        BackendKind::Vetu => Ok(&vetu::VETU),
    }
}

/// The operations every hypervisor backend must provide. All methods take the
/// configuration: backends are stateless, settings live in `Config`.
pub trait Backend {
    /// The kind tag (the thin interop surface, like hal's `BackendKind`).
    fn kind(&self) -> BackendKind;

    /// The backend binary must exist (in PATH or by explicit path).
    fn require(&self, cfg: &Config) -> Result<()>;

    /// The backend version string (`init` prints it); "ok" as the fallback.
    fn version(&self, cfg: &Config) -> String;

    /// All VM names known to the backend.
    fn list(&self, cfg: &Config) -> Result<Vec<String>>;

    /// The VM exists in the backend's registry.
    fn exists(&self, cfg: &Config, name: &str) -> Result<bool>;

    /// The honest status from `list` — IP queries may return a stale DHCP
    /// lease after stop, the list state does not.
    fn state(&self, cfg: &Config, name: &str) -> Option<String>;

    /// The VM is running (in our shared state vocabulary).
    fn running(&self, cfg: &Config, name: &str) -> bool;

    /// The VM IP, or None while unknown/unavailable.
    fn ip(&self, cfg: &Config, name: &str) -> Option<String>;

    /// The VM must be running and have an IP; returns the IP.
    fn require_running(&self, cfg: &Config, name: &str) -> Result<String>;

    /// Download a base image into the local cache (progress on the terminal).
    fn pull(&self, cfg: &Config, image: &str) -> Result<()>;

    /// Clone a base image into a new VM.
    fn clone(&self, cfg: &Config, image: &str, name: &str) -> Result<()>;

    /// Persistent CPU/memory settings of a VM.
    fn set_resources(&self, cfg: &Config, name: &str, cpu: &str, memory: &str) -> Result<()>;

    /// The new VM disk size (backends may only grow a disk).
    fn set_disk_size(&self, cfg: &Config, name: &str, disk_gb: &str) -> Result<()>;

    /// Best-effort stop (quiet — errors are not command failures).
    fn stop(&self, cfg: &Config, name: &str);

    /// Best-effort delete of the VM in the backend's registry.
    fn delete(&self, cfg: &Config, name: &str);

    /// Start the VM detached: own process group (terminal signals cannot
    /// reach it), stdout/stderr into the log file, pid returned. The parent
    /// never waits, so the child is re-parented on exit — no zombies.
    fn run_detached(&self, cfg: &Config, args: &[String], log_file: &Path) -> Result<u32>;

    /// Run-mode detection from ps lines (the backend knows its own cmdline
    /// signature); None when the VM is not running.
    fn run_mode_from_ps(&self, ps: &[String], name: &str) -> Option<RunMode>;

    /// Pure assembly of the backend's run arguments (security checks happen
    /// before this); the last argument is the VM name.
    fn build_run_args(
        &self,
        gui: bool,
        os: &str,
        rosetta: &str,
        mounts: &[crate::state::Mount],
        vm_sync_root: &Path,
    ) -> Vec<String>;

    /// The human-readable command line about to be started (`up` echoes it),
    /// e.g. `tart run --no-graphics name`.
    fn describe_run(&self, cfg: &Config, args: &[String]) -> String;
}

/// Display mode of a running instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunMode {
    Gui,
    Headless,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_kind_parses_and_roundtrips() {
        assert_eq!(BackendKind::parse("tart"), Some(BackendKind::Tart));
        assert_eq!(BackendKind::parse("avf"), Some(BackendKind::Avf));
        assert_eq!(BackendKind::parse("apple"), Some(BackendKind::Avf));
        assert_eq!(BackendKind::parse("qemu"), Some(BackendKind::Qemu));
        // vetu: the tart-style Linux-host toolset — recognized, fails closed
        assert_eq!(BackendKind::parse("vetu"), Some(BackendKind::Vetu));
        assert_eq!(BackendKind::parse("virtualbox"), None);
        assert_eq!(BackendKind::default(), BackendKind::Tart);
        assert_eq!(BackendKind::Avf.as_conf(), "avf");
        assert_eq!(BackendKind::Vetu.as_conf(), "vetu");
    }

    #[test]
    fn reserved_kinds_fail_closed_in_select() {
        // .err() instead of unwrap_err(): the ok type is a trait object
        // without a Debug bound
        let err = select(BackendKind::Avf).err().unwrap().to_string();
        assert!(err.contains("not supported yet"), "{err}");
        let err = select(BackendKind::Qemu).err().unwrap().to_string();
        assert!(err.contains("not supported yet"), "{err}");
        assert_eq!(select(BackendKind::Tart).unwrap().kind(), BackendKind::Tart);
        // vetu is implemented now: select succeeds and returns the vetu kind
        assert_eq!(select(BackendKind::Vetu).unwrap().kind(), BackendKind::Vetu);
    }
}
