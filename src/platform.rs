//! Platform layer — the single seam for host-OS and guest-OS specifics.
//!
//! vmcrate runs on macOS hosts through Tart and Linux hosts through vetu.
//! Windows guests and unsupported hosts will plug in here without touching the
//! command layer: nothing outside this module may hardcode an OS path or an
//! OS-specific default.

use anyhow::{Result, bail};
use std::path::PathBuf;

/// Guest operating system of a VM (stored as `OS=` in `<name>.conf`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestOs {
    Macos,
    Linux,
    Windows,
}

impl GuestOs {
    /// Parse the `OS=` conf value.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "macos" | "mac" => Some(Self::Macos),
            "linux" => Some(Self::Linux),
            "windows" | "win" => Some(Self::Windows),
            _ => None,
        }
    }

    /// Canonical conf spelling.
    pub fn as_conf(&self) -> &'static str {
        match self {
            Self::Macos => "macos",
            Self::Linux => "linux",
            Self::Windows => "windows",
        }
    }

    /// Where the hypervisor attaches shared folders inside the guest.
    /// The Windows value is provisional until a Windows backend lands.
    pub fn mount_root(&self) -> &'static str {
        match self {
            Self::Macos => "/Volumes/My Shared Files",
            Self::Linux => "/mnt/shared",
            Self::Windows => r"Z:\",
        }
    }

    /// Full guest-side path of one shared folder.
    pub fn guest_mount_path(&self, alias: &str) -> String {
        match self {
            Self::Windows => format!("Z:\\{alias}"),
            other => format!("{}/{}", other.mount_root(), alias),
        }
    }

    /// Rosetta exists for Linux guests only.
    pub fn supports_rosetta(&self) -> bool {
        matches!(self, Self::Linux)
    }

    /// The hosts file inside the guest (the windows value is provisional).
    pub fn guest_hosts_path(&self) -> &'static str {
        match self {
            Self::Macos | Self::Linux | Self::Windows => "/etc/hosts",
        }
    }
}

/// Host operating system vmcrate itself runs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostOs {
    Macos,
    Windows,
    Linux,
    Other,
}

/// Detect the host OS (compile-time, cheap).
pub fn detect_host() -> HostOs {
    if cfg!(target_os = "macos") {
        HostOs::Macos
    } else if cfg!(target_os = "windows") {
        HostOs::Windows
    } else if cfg!(target_os = "linux") {
        HostOs::Linux
    } else {
        HostOs::Other
    }
}

/// Paths that must never be mounted, per host OS.
///
/// `exact` holds whole paths denied as-is ("/" cannot be a prefix rule — it
/// would match everything); `prefixes` denies whole subtrees. Prefix matching
/// is case-sensitive — revisit when a Windows host backend lands.
pub struct SystemZones {
    pub exact: &'static [&'static str],
    pub prefixes: &'static [&'static str],
}

pub fn system_zones(host: HostOs) -> SystemZones {
    match host {
        HostOs::Macos => SystemZones {
            exact: &["/", "/Users"],
            prefixes: &[
                "/System", "/Library", "/private", "/etc", "/usr", "/bin", "/sbin", "/var", "/opt",
            ],
        },
        // Per-user homes stay protected via the home-dir exact rule in
        // security::is_mount_allowed, not via a C:\Users prefix denial.
        HostOs::Windows => SystemZones {
            exact: &[],
            prefixes: &[
                "C:\\Windows",
                "C:\\Program Files",
                "C:\\Program Files (x86)",
                "C:\\ProgramData",
            ],
        },
        HostOs::Linux | HostOs::Other => SystemZones {
            exact: &["/"],
            prefixes: &[
                "/etc", "/usr", "/bin", "/sbin", "/var", "/boot", "/proc", "/sys", "/dev", "/run",
            ],
        },
    }
}

/// The user home directory across hosts ($HOME, %USERPROFILE%).
pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_default()
}

/// The `ps` argument style differs per host OS: BSD (macOS) vs procps (Linux).
pub fn ps_cmd_args() -> &'static [&'static str] {
    match detect_host() {
        HostOs::Macos => &["-ww", "-axo", "command="],
        HostOs::Linux | HostOs::Windows | HostOs::Other => &["-eo", "args="],
    }
}

/// Where the guest keeps vmcrate-delivered secrets (macos/linux now, windows
/// provisional). Values arrive via scp with 0600 — never via mounts.
pub fn guest_secrets_dir() -> &'static str {
    "~/vmcrate-secrets"
}

/// Validate a guest OS value coming from the CLI or config.
pub fn validate_guest_os(value: &str) -> Result<GuestOs> {
    match GuestOs::parse(value) {
        Some(GuestOs::Windows) => {
            bail!(
                "Windows guests are not supported yet (Tart supports macOS/Linux guests; vetu and OpenVMM support Linux guests)"
            )
        }
        Some(guest) => Ok(guest),
        None => bail!("unknown guest OS '{value}' (expected: macos | linux)"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_os_parsing_and_conf_roundtrip() {
        assert_eq!(GuestOs::parse("macos"), Some(GuestOs::Macos));
        assert_eq!(GuestOs::parse("mac"), Some(GuestOs::Macos));
        assert_eq!(GuestOs::parse("linux"), Some(GuestOs::Linux));
        assert_eq!(GuestOs::parse("win"), Some(GuestOs::Windows));
        assert_eq!(GuestOs::parse("beos"), None);
        assert_eq!(GuestOs::parse("linux").unwrap().as_conf(), "linux");
        assert_eq!(GuestOs::parse("mac").unwrap().as_conf(), "macos");
    }

    #[test]
    fn guest_mount_paths_per_os() {
        assert_eq!(
            GuestOs::Macos.guest_mount_path("work"),
            "/Volumes/My Shared Files/work"
        );
        assert_eq!(GuestOs::Linux.guest_mount_path("work"), "/mnt/shared/work");
        assert_eq!(GuestOs::Windows.guest_mount_path("work"), r"Z:\work");
        assert_eq!(GuestOs::Linux.mount_root(), "/mnt/shared");
    }

    #[test]
    fn rosetta_only_for_linux() {
        assert!(GuestOs::Linux.supports_rosetta());
        assert!(!GuestOs::Macos.supports_rosetta());
        assert!(!GuestOs::Windows.supports_rosetta());
    }

    #[test]
    fn system_zones_per_host() {
        let macos = system_zones(HostOs::Macos);
        assert!(macos.exact.contains(&"/"));
        assert!(macos.exact.contains(&"/Users"));
        assert!(macos.prefixes.contains(&"/System"));
        assert!(!macos.prefixes.contains(&"C:\\Windows"));

        let windows = system_zones(HostOs::Windows);
        assert!(windows.prefixes.contains(&"C:\\Windows"));
        assert!(windows.prefixes.contains(&"C:\\Program Files"));
        assert!(!windows.prefixes.contains(&"/System"));

        let linux = system_zones(HostOs::Linux);
        assert!(linux.exact.contains(&"/"));
        assert!(linux.prefixes.contains(&"/etc"));
    }

    #[test]
    fn windows_guest_validation_is_rejected() {
        let err = validate_guest_os("windows").unwrap_err().to_string();
        assert!(
            err.contains("Windows guests are not supported yet"),
            "{err}"
        );
        assert_eq!(validate_guest_os("linux").unwrap(), GuestOs::Linux);
        assert_eq!(validate_guest_os("mac").unwrap(), GuestOs::Macos);
        let err = validate_guest_os("beos").unwrap_err().to_string();
        assert!(err.contains("unknown guest OS"), "{err}");
    }
}
