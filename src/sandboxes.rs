//! Capability-aware catalog of supported and reserved sandbox profiles.

use crate::{
    backends::BackendKind,
    config::Config,
    platform::{GuestOs, HostOs},
};
use anyhow::{Result, bail};
use serde::Serialize;

/// Capabilities claimed by a sandbox profile.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Capabilities {
    /// Guest graphical session support.
    pub gui: bool,
    /// Rosetta translation support.
    pub rosetta: bool,
    /// Host directory mounts.
    pub host_mounts: bool,
    /// Host Docker socket forwarding.
    pub docker_forward: bool,
    /// Managed guest networking.
    pub managed_networking: bool,
    /// Nested virtualization.
    pub nested_virt: bool,
    /// VM snapshots.
    pub snapshots: bool,
}

/// The machine mode a VM runs in (M1.4): the full-VM drivers (tart, vetu,
/// hyperv) boot a complete guest machine, the micro driver boots a microVM
/// through the pinned external vmicro binary. Derived from the driver/profile
/// at create time and persisted as the per-VM `MODE=` conf key so `ps` and
/// the TUI can display it without probing the backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmMode {
    /// A complete guest machine (tart, vetu, hyperv).
    FullVm,
    /// A microVM via the pinned vmicro binary (docs/micro/contract.md).
    Micro,
}

impl VmMode {
    /// Canonical conf spelling for the persisted `MODE=` key.
    pub fn as_conf(&self) -> &'static str {
        match self {
            Self::FullVm => "full",
            Self::Micro => "micro",
        }
    }

    /// Parse the persisted `MODE=` conf value. `None` for unknown spellings —
    /// the display layer degrades honestly (to `?`) instead of guessing.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "full" => Some(Self::FullVm),
            "micro" => Some(Self::Micro),
            _ => None,
        }
    }

    /// The mode a driver kind runs: every micro profile is a microVM, the
    /// tart/vetu/hyperv drivers are full VMs.
    pub fn for_backend(kind: BackendKind) -> Self {
        match kind {
            BackendKind::Micro => Self::Micro,
            _ => Self::FullVm,
        }
    }
}

/// A named sandbox profile and its host and guest requirements.
#[derive(Debug, Clone, Copy)]
pub struct SandboxProfile {
    /// Stable profile name.
    pub name: &'static str,
    /// VM backend driver.
    pub backend: BackendKind,
    /// The machine mode this profile targets (M1.4): derived from the driver.
    pub mode: VmMode,
    /// Guest operating system.
    pub guest: GuestOs,
    /// Supported host label or reservation marker.
    pub host: &'static str,
    /// Config key for the profile's default image.
    pub default_image_key: &'static str,
    /// Advertised profile capabilities.
    pub capabilities: Capabilities,
    /// Whether the profile is reserved.
    pub reserved: bool,
    /// Whether the profile requires Rosetta.
    pub rosetta_required: bool,
}

const TART_CAPS: Capabilities = Capabilities {
    gui: true,
    rosetta: true,
    host_mounts: true,
    docker_forward: true,
    managed_networking: true,
    nested_virt: false,
    snapshots: false,
};
const TART_MACOS_CAPS: Capabilities = Capabilities {
    docker_forward: false,
    rosetta: false,
    ..TART_CAPS
};
// Tart Linux graphics have not been live-verified.
const TART_LINUX_CAPS: Capabilities = Capabilities {
    gui: false,
    ..TART_CAPS
};
const LINUX_CAPS: Capabilities = Capabilities {
    gui: false,
    rosetta: false,
    host_mounts: false,
    // Vetu host-Docker forwarding compatibility has not been established.
    docker_forward: false,
    managed_networking: false,
    nested_virt: false,
    snapshots: false,
};
// Hyper-V evidence level: the Windows host adapter is `implemented
// (shim-tested)` (GUI rides the vmconnect Enhanced Session viewer for the
// Windows guest), but there is no live Windows-host proof in this workspace.
// Until the adapter is live-verified on a Windows host the reserved profiles
// advertise no capabilities.
const HYPERV_RESERVED_CAPS: Capabilities = Capabilities {
    gui: false,
    rosetta: false,
    host_mounts: false,
    docker_forward: false,
    managed_networking: false,
    nested_virt: false,
    snapshots: false,
};

// Micro evidence level: the vmicro adapter is `implemented (shim-tested)`
// (M1.3 — a thin adapter over the pinned external vmicro binary); there is
// no live vmicro run in this workspace yet, and the v1 microVM path is
// headless, mount-less and NIC-less by contract (docs/micro/contract.md).
// All capabilities stay honestly false.
const MICRO_CAPS: Capabilities = Capabilities {
    gui: false,
    rosetta: false,
    host_mounts: false,
    docker_forward: false,
    managed_networking: false,
    nested_virt: false,
    snapshots: false,
};

// nested virtualization and VM snapshots are false because the source and docs
// do not verify these as vmcrate capabilities.
/// Known supported and reserved sandbox profiles.
pub const PROFILES: &[SandboxProfile] = &[
    SandboxProfile {
        name: "tart-macos",
        backend: BackendKind::Tart,
        mode: VmMode::FullVm,
        guest: GuestOs::Macos,
        host: "macOS/Linux",
        default_image_key: "image_macos",
        capabilities: TART_MACOS_CAPS,
        reserved: false,
        rosetta_required: false,
    },
    SandboxProfile {
        name: "tart-linux",
        backend: BackendKind::Tart,
        mode: VmMode::FullVm,
        guest: GuestOs::Linux,
        host: "macOS/Linux",
        default_image_key: "image_linux",
        capabilities: TART_LINUX_CAPS,
        reserved: false,
        rosetta_required: false,
    },
    SandboxProfile {
        name: "tart-linux-rosetta",
        backend: BackendKind::Tart,
        mode: VmMode::FullVm,
        guest: GuestOs::Linux,
        host: "macOS/Linux",
        default_image_key: "image_linux",
        capabilities: TART_LINUX_CAPS,
        reserved: false,
        rosetta_required: true,
    },
    SandboxProfile {
        name: "vetu-linux",
        backend: BackendKind::Vetu,
        mode: VmMode::FullVm,
        guest: GuestOs::Linux,
        host: "Linux",
        default_image_key: "image_linux",
        capabilities: LINUX_CAPS,
        reserved: false,
        rosetta_required: false,
    },
    // Reserved until the Hyper-V adapter is live-verified on a Windows host
    // (evidence: implemented (shim-tested) host adapter, no live host
    // proof). `hyperv-windows` targets GUI through the vmconnect Enhanced
    // Session viewer; there is no Windows image config key yet, so the
    // default image key stays empty instead of inventing one.
    SandboxProfile {
        name: "hyperv-windows",
        backend: BackendKind::HyperV,
        mode: VmMode::FullVm,
        guest: GuestOs::Windows,
        host: "reserved",
        default_image_key: "",
        capabilities: HYPERV_RESERVED_CAPS,
        reserved: true,
        rosetta_required: false,
    },
    SandboxProfile {
        name: "hyperv-linux",
        backend: BackendKind::HyperV,
        mode: VmMode::FullVm,
        guest: GuestOs::Linux,
        host: "reserved",
        default_image_key: "image_linux",
        capabilities: HYPERV_RESERVED_CAPS,
        reserved: true,
        rosetta_required: false,
    },
    // M1.3: not reserved — the adapter landed — but honestly unavailable on
    // any host without the pinned vmicro binary: `catalog`/`resolve` mark it
    // unavailable through `available_backends` until `MICRO_BIN` resolves.
    SandboxProfile {
        name: "micro-linux",
        backend: BackendKind::Micro,
        mode: VmMode::Micro,
        guest: GuestOs::Linux,
        host: "vmicro runtime",
        default_image_key: "image_linux",
        capabilities: MICRO_CAPS,
        reserved: false,
        rosetta_required: false,
    },
];

#[derive(Debug, Serialize)]
/// Availability information for one sandbox profile.
pub struct CatalogEntry {
    /// Profile identifier.
    pub name: &'static str,
    /// Backend driver spelling.
    pub backend: &'static str,
    /// Guest operating system spelling.
    pub guest: &'static str,
    /// Host requirement label.
    pub host: &'static str,
    /// Whether the profile can currently be selected.
    pub available: bool,
    /// Reason the profile is unavailable, if any.
    pub reason: Option<String>,
    /// Config key for the profile's default image.
    pub default_image_key: &'static str,
    /// Capabilities advertised for this profile.
    pub capabilities: Capabilities,
}

/// Return profile availability for the current configuration.
pub fn catalog(cfg: &Config) -> Vec<CatalogEntry> {
    let available_backends = crate::api::available_backends(cfg);
    PROFILES
        .iter()
        .map(|p| {
            let support = crate::api::backend_host_supported_for_kind(cfg, p.backend)
                .and_then(|()| crate::api::guest_supported_for_backend(cfg, p.backend, p.guest));
            let reason = if p.reserved {
                Some("reserved; backend runtime is not available".to_string())
            } else if let Err(error) = support {
                Some(format!("{error:#}"))
            } else if !available_backends.contains(&p.backend) {
                Some(format!(
                    "{} backend runtime is unavailable",
                    p.backend.as_conf()
                ))
            } else {
                None
            };
            CatalogEntry {
                name: p.name,
                backend: p.backend.as_conf(),
                guest: p.guest.as_conf(),
                host: p.host,
                available: reason.is_none(),
                reason,
                default_image_key: p.default_image_key,
                capabilities: p.capabilities,
            }
        })
        .collect()
}

/// Resolve a profile name or explain why it is unknown or unavailable.
pub fn resolve(name: &str, cfg: &Config) -> Result<&'static SandboxProfile> {
    let p = PROFILES.iter().find(|p| p.name == name).ok_or_else(|| {
        anyhow::anyhow!(
            "unknown sandbox profile '{name}' (expected: {})",
            PROFILES
                .iter()
                .map(|p| p.name)
                .collect::<Vec<_>>()
                .join(", ")
        )
    })?;
    if p.reserved {
        bail!(
            "sandbox profile '{name}' is unavailable: reserved; backend runtime is not available"
        );
    }
    crate::api::backend_host_supported_for_kind(cfg, p.backend).map_err(|e| {
        anyhow::anyhow!("sandbox profile '{name}' is unavailable on this host: {e:#}")
    })?;
    crate::api::guest_supported_for_backend(cfg, p.backend, p.guest)
        .map_err(|e| anyhow::anyhow!("sandbox profile '{name}' is unavailable: {e:#}"))?;
    if !crate::api::available_backends(cfg).contains(&p.backend) {
        bail!(
            "sandbox profile '{name}' is unavailable: {} backend runtime is unavailable",
            p.backend.as_conf()
        );
    }
    if p.rosetta_required && !p.capabilities.rosetta {
        bail!("sandbox profile '{name}' requires Rosetta");
    }
    Ok(p)
}

/// Return a display label for the detected host operating system.
pub fn host_label() -> &'static str {
    match crate::platform::detect_host() {
        HostOs::Macos => "macOS",
        HostOs::Linux => "Linux",
        HostOs::Windows => "Windows",
        HostOs::Other => "Other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn test_cfg() -> Config {
        // Profile metadata tests do not require a live host PowerShell probe.
        // The current test executable is a file, so a child below it cannot
        // exist; the slash keeps the executable lookup off PATH.
        let absent_powershell = format!(
            "{}/powershell.exe",
            std::env::current_exe().unwrap().display()
        );
        Config {
            tart_bin: "tart".into(),
            vetu_bin: "vetu".into(),
            micro_bin: String::new(),
            hyperv_powershell: absent_powershell,
            hyperv_vmconnect: String::new(),
            backend: BackendKind::Tart,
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
    #[test]
    fn catalog_invariants_and_json_shape() {
        let cfg = test_cfg();
        let entries = catalog(&cfg);
        let names: std::collections::HashSet<_> = entries.iter().map(|e| e.name).collect();
        assert_eq!(names.len(), PROFILES.len());
        let value = serde_json::to_value(serde_json::json!({"sandboxes": entries})).unwrap();
        let entry = &value["sandboxes"][0];
        for key in [
            "name",
            "backend",
            "guest",
            "host",
            "available",
            "reason",
            "default_image_key",
            "capabilities",
        ] {
            assert!(entry.get(key).is_some(), "{key}");
        }
        for key in [
            "gui",
            "rosetta",
            "host_mounts",
            "docker_forward",
            "managed_networking",
            "nested_virt",
            "snapshots",
        ] {
            assert!(entry["capabilities"].get(key).is_some(), "{key}");
        }
        assert_eq!(entry["host"], "macOS/Linux");
        let tart_macos = entries_caps("tart-macos");
        assert!(tart_macos.gui);
        assert!(!tart_macos.rosetta, "macOS guests do not support Rosetta");
        let tart_linux = entries_caps("tart-linux");
        assert!(!tart_linux.gui);
        assert!(tart_linux.host_mounts && tart_linux.rosetta && tart_linux.docker_forward);
        assert!(!entries_caps("vetu-linux").docker_forward);
    }
    #[test]
    fn profile_resolution_and_unknown() {
        let mut cfg = test_cfg();
        cfg.tart_bin = std::env::current_exe()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let resolved = resolve("tart-linux-rosetta", &cfg);
        if matches!(
            crate::platform::detect_host(),
            HostOs::Macos | HostOs::Linux
        ) {
            assert_eq!(resolved.unwrap().guest, GuestOs::Linux);
        } else {
            assert_eq!(
                resolved.unwrap_err().to_string(),
                "sandbox profile 'tart-linux-rosetta' is unavailable on this host: backend 'tart' is not supported on this host"
            );
        }
        assert!(
            resolve("made-up", &cfg)
                .unwrap_err()
                .to_string()
                .contains("unknown sandbox profile")
        );
        // the hyper-v profiles stay reserved and bail before any host gate
        for name in ["hyperv-windows", "hyperv-linux"] {
            let error = resolve(name, &cfg).unwrap_err().to_string();
            assert!(error.contains("reserved"), "{name}: {error}");
        }
        let host_supported =
            crate::api::backend_host_supported_for_kind(&cfg, BackendKind::Vetu).is_ok();
        let mut vetu_cfg = cfg.clone();
        vetu_cfg.backend = BackendKind::Vetu;
        let backend_executable_resolvable =
            crate::api::available_backends(&vetu_cfg).contains(&BackendKind::Vetu);
        // available == host_supported && backend_executable_resolvable.
        assert_eq!(
            catalog(&cfg)
                .iter()
                .find(|e| e.name == "vetu-linux")
                .unwrap()
                .available,
            host_supported && backend_executable_resolvable
        );
    }

    #[test]
    fn missing_backend_executable_makes_profiles_unavailable() {
        let mut cfg = test_cfg();
        let dir = crate::testutil::TempDir::new(&std::env::temp_dir(), "missing-vmcrate-test");
        cfg.tart_bin = dir.path().join("tart").display().to_string();
        cfg.vetu_bin = dir.path().join("vetu").display().to_string();
        let entries = catalog(&cfg);
        for name in [
            "tart-macos",
            "tart-linux",
            "tart-linux-rosetta",
            "vetu-linux",
        ] {
            let entry = entries.iter().find(|entry| entry.name == name).unwrap();
            assert!(!entry.available, "{name} must require its backend binary");
        }
        let error = resolve("tart-linux", &cfg).unwrap_err().to_string();
        let expected = if matches!(
            crate::platform::detect_host(),
            HostOs::Macos | HostOs::Linux
        ) {
            "sandbox profile 'tart-linux' is unavailable: tart backend runtime is unavailable"
        } else {
            "sandbox profile 'tart-linux' is unavailable on this host: backend 'tart' is not supported on this host"
        };
        assert_eq!(error, expected);
    }

    /// B3.4: the Hyper-V profiles stay reserved with no capability claims
    /// until the shim-tested adapter is live-verified on a Windows host.
    #[test]
    fn hyperv_profiles_stay_reserved_without_capability_claims() {
        let cfg = test_cfg();
        let windows = PROFILES
            .iter()
            .find(|p| p.name == "hyperv-windows")
            .unwrap();
        let linux = PROFILES.iter().find(|p| p.name == "hyperv-linux").unwrap();
        assert!(windows.reserved && linux.reserved);
        assert_eq!(windows.guest, GuestOs::Windows);
        assert_eq!(linux.guest, GuestOs::Linux);
        for name in ["hyperv-windows", "hyperv-linux"] {
            let caps = entries_caps(name);
            let all = [
                caps.gui,
                caps.rosetta,
                caps.host_mounts,
                caps.docker_forward,
                caps.managed_networking,
                caps.nested_virt,
                caps.snapshots,
            ];
            assert!(
                all.iter().all(|cap| !*cap),
                "{name} must advertise no capabilities while reserved: {all:?}"
            );
            let entries = catalog(&cfg);
            let entry = entries.iter().find(|e| e.name == name).unwrap();
            assert!(!entry.available, "{name} stays reserved");
            assert_eq!(
                entry.reason.as_deref(),
                Some("reserved; backend runtime is not available"),
                "{name}"
            );
        }
    }

    fn entries_caps(name: &str) -> Capabilities {
        PROFILES
            .iter()
            .find(|profile| profile.name == name)
            .unwrap()
            .capabilities
    }

    /// M1.3: `micro-linux` is live (not reserved) but honestly unavailable
    /// without the pinned vmicro binary — the catalog marks it unavailable
    /// through `available_backends`, and `resolve` fails with that reason.
    #[test]
    fn micro_linux_profile_is_live_but_unavailable_without_the_pinned_binary() {
        let mut cfg = test_cfg();
        let profile = PROFILES.iter().find(|p| p.name == "micro-linux").unwrap();
        assert!(!profile.reserved, "the vmicro adapter landed (M1.3)");
        assert_eq!(profile.backend, BackendKind::Micro);
        assert_eq!(profile.guest, GuestOs::Linux);
        // no capability claims: headless, mount-less, NIC-less by contract
        let caps = entries_caps("micro-linux");
        let all = [
            caps.gui,
            caps.rosetta,
            caps.host_mounts,
            caps.docker_forward,
            caps.managed_networking,
            caps.nested_virt,
            caps.snapshots,
        ];
        assert!(
            all.iter().all(|cap| !*cap),
            "micro-linux must advertise no capabilities: {all:?}"
        );

        // without the pinned binary: unavailable with the honest reason
        cfg.micro_bin = "/missing-vmcrate-test/vmicro".into();
        let entries = catalog(&cfg);
        let entry = entries.iter().find(|e| e.name == "micro-linux").unwrap();
        assert!(!entry.available, "no pinned vmicro binary, no availability");
        assert_eq!(
            entry.reason.as_deref(),
            Some("micro backend runtime is unavailable"),
            "{entry:?}"
        );
        let error = resolve("micro-linux", &cfg).unwrap_err().to_string();
        assert!(
            error.contains(
                "sandbox profile 'micro-linux' is unavailable: micro backend runtime is unavailable"
            ),
            "{error}"
        );
    }

    /// M1.4: the mode axis is derived from the driver — every micro profile
    /// is a microVM, the tart/vetu/hyperv drivers are full VMs — and the
    /// persisted `MODE=` spelling round-trips through `parse`.
    #[test]
    fn vm_mode_follows_the_driver_and_roundtrips() {
        assert_eq!(VmMode::FullVm.as_conf(), "full");
        assert_eq!(VmMode::Micro.as_conf(), "micro");
        assert_eq!(VmMode::parse("full"), Some(VmMode::FullVm));
        assert_eq!(VmMode::parse("micro"), Some(VmMode::Micro));
        assert_eq!(VmMode::parse("nonsense"), None);
        for profile in PROFILES {
            let expected = VmMode::for_backend(profile.backend);
            assert_eq!(profile.mode, expected, "{}", profile.name);
            assert_eq!(
                VmMode::parse(profile.mode.as_conf()),
                Some(expected),
                "{}",
                profile.name
            );
        }
        // spot-check the mapping itself, not only its consistency
        assert_eq!(
            VmMode::for_backend(BackendKind::Micro),
            VmMode::Micro,
            "micro runs microVMs"
        );
        for kind in [BackendKind::Tart, BackendKind::Vetu, BackendKind::HyperV] {
            assert_eq!(
                VmMode::for_backend(kind),
                VmMode::FullVm,
                "{kind:?} runs full VMs"
            );
        }
    }
}
