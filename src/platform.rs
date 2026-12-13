//! Platform layer — the single seam for host-OS and guest-OS specifics.
//!
//! vmcrate runs on macOS hosts through Tart and Linux hosts through vetu.
//! Windows hosts plug in here the same way: system-zone prefixes, process
//! probes (`tasklist`/WMI — no procps, no `/proc`) and path normalization are
//! defined per host OS in this module, so the Hyper-V backend (Track A) never
//! hardcodes an OS path outside it. Unsupported combinations fail closed with
//! a clear error — the house pattern of `fsx::windows` and
//! `backends::BackendKind::select`.

use anyhow::{Result, bail};
use std::path::PathBuf;

/// Guest operating system of a VM (stored as `OS=` in `<name>.conf`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestOs {
    /// Apple macOS guest.
    Macos,
    /// Linux guest.
    Linux,
    /// Windows guest.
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
    /// Apple macOS host.
    Macos,
    /// Microsoft Windows host.
    Windows,
    /// Linux host.
    Linux,
    /// Host operating system not otherwise classified.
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
/// would match everything); `prefixes` denies whole subtrees. The lists are
/// FS-only: registry hives and other non-FS Windows state are not
/// path-reachable and need no zone entry.
///
/// Prefix matching is case-sensitive byte comparison. On a Windows host —
/// where NTFS compares names case-insensitively — callers must run both sides
/// through [`normalize_zone_path`] first; the static `C:\` defaults here are
/// also refined per machine by `windows_zone_prefixes_from_env`.
pub struct SystemZones {
    /// Exact timezone identifiers.
    pub exact: &'static [&'static str],
    /// Timezone identifier prefixes.
    pub prefixes: &'static [&'static str],
}

/// Return timezone identifiers known for the given host OS.
pub fn system_zones(host: HostOs) -> SystemZones {
    match host {
        HostOs::Macos => SystemZones {
            exact: &["/", "/Users"],
            prefixes: &[
                "/System", "/Library", "/private", "/etc", "/usr", "/bin", "/sbin", "/var", "/opt",
            ],
        },
        // Per-user homes stay protected via the home-dir exact rule in
        // security::is_mount_allowed, not via a C:\Users prefix denial
        // (home_dir() reads %USERPROFILE% on Windows). The C:\ literals are
        // the machine-independent fallback; windows_zone_prefixes_from_env
        // resolves the live %SystemRoot%/%ProgramFiles% values per machine.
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

/// The `ps` argument style per host OS: BSD (macOS) vs procps (Linux).
/// Parametrized by host so every style stays testable from any build;
/// [`ps_cmd_args`] is the current-host wrapper.
pub fn ps_cmd_args_for(host: HostOs) -> &'static [&'static str] {
    match host {
        HostOs::Macos => &["-ww", "-axo", "command="],
        HostOs::Linux | HostOs::Other => &["-eo", "args="],
        // No ps(1) exists on Windows: return an empty argument list instead of
        // mimicking procps syntax. Windows hosts read processes through the
        // probe seam below (tasklist / Get-CimInstance), never through ps.
        HostOs::Windows => &[],
    }
}

/// The `ps` argument style for the host vmcrate runs on (BSD vs procps).
pub fn ps_cmd_args() -> &'static [&'static str] {
    ps_cmd_args_for(detect_host())
}

/// A host process probe as a command shape: `program` plus argv.
///
/// The platform layer only *describes* the probe — it never spawns anything.
/// Spawning stays with the callers under the usual subprocess rules (today
/// `api::ps_lines` runs the ps probes; the Windows backend wires the same
/// pattern for the WMI probes). Args are one argv entry per element — no
/// shell in between — so probe output stays parseable and nothing is
/// re-interpreted by cmd.exe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessProbe {
    /// Program to spawn (the caller resolves it through PATH).
    pub program: &'static str,
    /// Direct argv entries, never a joined shell command line.
    pub args: Vec<String>,
}

/// Full command lines of every host process, one line per process — the input
/// run-mode detection (`Backend::run_mode_from_ps`) consumes. macOS: BSD `ps`;
/// Linux: procps `ps`; Windows: `Get-CimInstance Win32_Process` (WMI) —
/// there is no procps and no `/proc` on Windows. Other hosts fail closed.
pub fn cmdline_list_probe(host: HostOs) -> Result<ProcessProbe> {
    match host {
        HostOs::Windows => Ok(ProcessProbe {
            program: "powershell",
            args: vec![
                "-NoProfile".to_string(),
                "-NonInteractive".to_string(),
                "-Command".to_string(),
                "Get-CimInstance Win32_Process | Select-Object -ExpandProperty CommandLine"
                    .to_string(),
            ],
        }),
        HostOs::Macos | HostOs::Linux => Ok(ProcessProbe {
            program: "ps",
            args: ps_cmd_args_for(host)
                .iter()
                .map(|s| s.to_string())
                .collect(),
        }),
        HostOs::Other => bail!(
            "process probing is not supported on this host OS (HostOs::Other) yet — no ps-equivalent seam exists for it"
        ),
    }
}

/// Liveness listing without the WMI round-trip: an image name + pid per
/// process. Unix keeps ps (pid + command); Windows uses `tasklist` in
/// headerless CSV form (`"image","pid",…`). Other hosts fail closed.
pub fn process_list_probe(host: HostOs) -> Result<ProcessProbe> {
    match host {
        HostOs::Windows => Ok(ProcessProbe {
            program: "tasklist",
            args: ["/FO", "CSV", "/NH"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
        }),
        HostOs::Macos => Ok(ps_probe(&["-ww", "-axo", "pid=,command="])),
        HostOs::Linux => Ok(ps_probe(&["-eo", "pid=,args="])),
        HostOs::Other => bail!(
            "process probing is not supported on this host OS (HostOs::Other) yet — no ps-equivalent seam exists for it"
        ),
    }
}

/// Full command line of one pid without `/proc`: `ps -p PID` on Unix, a WQL
/// `ProcessId = N` filter on Windows (`N` is a u32, so the query text can
/// never carry anything but digits). Other hosts fail closed.
pub fn cmdline_probe_of_pid(host: HostOs, pid: u32) -> Result<ProcessProbe> {
    match host {
        HostOs::Windows => {
            let script = format!(
                "(Get-CimInstance -Query \"SELECT CommandLine FROM Win32_Process WHERE ProcessId = {pid}\").CommandLine"
            );
            Ok(ProcessProbe {
                program: "powershell",
                args: vec![
                    "-NoProfile".to_string(),
                    "-NonInteractive".to_string(),
                    "-Command".to_string(),
                    script,
                ],
            })
        }
        HostOs::Macos => Ok(ProcessProbe {
            program: "ps",
            args: vec![
                "-p".to_string(),
                pid.to_string(),
                "-ww".to_string(),
                "-o".to_string(),
                "command=".to_string(),
            ],
        }),
        HostOs::Linux => Ok(ProcessProbe {
            program: "ps",
            args: vec![
                "-p".to_string(),
                pid.to_string(),
                "-eo".to_string(),
                "args=".to_string(),
            ],
        }),
        HostOs::Other => bail!(
            "process probing is not supported on this host OS (HostOs::Other) yet — no ps-equivalent seam exists for it"
        ),
    }
}

/// A ps-based probe: `ps` with a fixed, static argument list.
fn ps_probe(args: &[&'static str]) -> ProcessProbe {
    ProcessProbe {
        program: "ps",
        args: args.iter().map(|s| s.to_string()).collect(),
    }
}

/// Fold a path for system-zone comparison on this host OS. Windows volumes
/// are case-insensitive (NTFS stores the case but compares it away), so zone
/// prefix checks on a Windows host must compare case-folded strings; Unix
/// paths stay byte-exact. Pure string handling — no filesystem access.
///
/// The security layer's matching is case-sensitive on every host today; the
/// Windows host wiring (Hyper-V backend, Track A) applies this fold on both
/// the path and the zone prefix before matching.
pub fn normalize_zone_path(host: HostOs, path: &str) -> String {
    match host {
        HostOs::Windows => path.to_lowercase(),
        HostOs::Macos | HostOs::Linux | HostOs::Other => path.to_string(),
    }
}

/// Windows system-zone prefixes resolved from the live environment
/// (%SystemRoot%, %ProgramFiles%, %ProgramFiles(x86)%, %ProgramData%), so a
/// machine with a non-C: system drive or relocated Program Files is honored.
/// Unset or empty variables fall back to the static `C:\` defaults from
/// [`system_zones`]; every prefix passes through [`normalize_zone_path`]
/// (lowercase) so case-insensitive prefix matching can compare it directly.
///
/// `lookup` is injected to keep the derivation pure — unit-testable on every
/// host, like the whole Windows seam.
#[cfg(any(target_os = "windows", test))]
pub fn windows_zone_prefixes_from_env(lookup: impl Fn(&str) -> Option<String>) -> Vec<String> {
    // Paired positionally with the static Windows prefixes in system_zones().
    const VARS: [&str; 4] = [
        "SystemRoot",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramData",
    ];
    let defaults = system_zones(HostOs::Windows).prefixes;
    assert_eq!(
        VARS.len(),
        defaults.len(),
        "Windows zone env vars and static fallbacks must stay paired"
    );
    VARS.iter()
        .zip(defaults.iter())
        .map(|(var, default)| {
            let resolved = lookup(var)
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| (*default).to_string());
            normalize_zone_path(HostOs::Windows, &resolved)
        })
        .collect()
}

/// Live-environment variant for a real Windows host. No caller yet — the
/// Hyper-V backend (Track A) wires it into the mount-zone check.
// Mirror of the pure seam (same surface); silence dead_code until wired.
#[cfg(target_os = "windows")]
#[allow(dead_code)]
pub fn windows_zone_prefixes() -> Vec<String> {
    windows_zone_prefixes_from_env(|var| std::env::var(var).ok())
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
                "Windows guests are not supported yet (Tart supports macOS/Linux guests; vetu supports Linux guests)"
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

    // ---- ps styles: unix behavior pinned, Windows refuses procps mimicry ----

    #[test]
    #[cfg(unix)]
    fn ps_cmd_args_unix_styles_are_unchanged() {
        assert_eq!(ps_cmd_args_for(HostOs::Macos), &["-ww", "-axo", "command="]);
        assert_eq!(ps_cmd_args_for(HostOs::Linux), &["-eo", "args="]);
    }

    #[test]
    fn ps_cmd_args_wrapper_tracks_the_current_host() {
        assert_eq!(ps_cmd_args(), ps_cmd_args_for(detect_host()));
    }

    #[test]
    fn ps_cmd_args_windows_is_empty_not_procps() {
        assert!(
            ps_cmd_args_for(HostOs::Windows).is_empty(),
            "Windows has no ps(1); the probe seam (tasklist/WMI) is the answer there"
        );
    }

    // ---- process probes: command shapes only, no spawning ----

    #[test]
    fn cmdline_list_probe_unix_matches_ps_cmd_args() {
        for host in [HostOs::Macos, HostOs::Linux] {
            let probe = cmdline_list_probe(host).unwrap();
            assert_eq!(probe.program, "ps");
            let expected: Vec<String> = ps_cmd_args_for(host)
                .iter()
                .map(|s| s.to_string())
                .collect();
            assert_eq!(probe.args, expected, "for {host:?}");
        }
    }

    #[test]
    fn cmdline_list_probe_windows_is_wmi_without_procps_or_proc() {
        let probe = cmdline_list_probe(HostOs::Windows).unwrap();
        assert_eq!(probe.program, "powershell");
        assert_eq!(probe.args.len(), 4, "argv-only shape, no shell wrapper");
        assert_eq!(
            &probe.args[..3],
            ["-NoProfile", "-NonInteractive", "-Command"]
        );
        let script = &probe.args[3];
        assert!(script.contains("Get-CimInstance"), "{script}");
        assert!(script.contains("Win32_Process"), "{script}");
        assert!(script.contains("CommandLine"), "{script}");
    }

    #[test]
    fn process_list_probe_shapes_per_host() {
        let macos = process_list_probe(HostOs::Macos).unwrap();
        assert_eq!(macos.program, "ps");
        assert_eq!(macos.args, vec!["-ww", "-axo", "pid=,command="]);

        let linux = process_list_probe(HostOs::Linux).unwrap();
        assert_eq!(linux.program, "ps");
        assert_eq!(linux.args, vec!["-eo", "pid=,args="]);

        let windows = process_list_probe(HostOs::Windows).unwrap();
        assert_eq!(windows.program, "tasklist");
        assert_eq!(windows.args, vec!["/FO", "CSV", "/NH"]);
    }

    #[test]
    fn cmdline_probe_of_pid_shapes_on_unix_without_proc() {
        let macos = cmdline_probe_of_pid(HostOs::Macos, 4242).unwrap();
        assert_eq!(macos.program, "ps");
        assert_eq!(macos.args, vec!["-p", "4242", "-ww", "-o", "command="]);

        let linux = cmdline_probe_of_pid(HostOs::Linux, 4242).unwrap();
        assert_eq!(linux.program, "ps");
        assert_eq!(linux.args, vec!["-p", "4242", "-eo", "args="]);
    }

    #[test]
    fn cmdline_probe_of_pid_windows_filters_wql_by_numeric_pid() {
        let probe = cmdline_probe_of_pid(HostOs::Windows, 4242).unwrap();
        assert_eq!(probe.program, "powershell");
        assert_eq!(probe.args.len(), 4, "argv-only shape, no shell wrapper");
        assert_eq!(
            &probe.args[..3],
            ["-NoProfile", "-NonInteractive", "-Command"]
        );
        let script = &probe.args[3];
        assert!(script.contains("Win32_Process"), "{script}");
        // a pid is a u32 — the filter carries nothing but digits
        assert!(script.contains("WHERE ProcessId = 4242"), "{script}");
    }

    #[test]
    fn process_probes_fail_closed_on_unknown_hosts() {
        let errors = [
            cmdline_list_probe(HostOs::Other),
            process_list_probe(HostOs::Other),
            cmdline_probe_of_pid(HostOs::Other, 1),
        ];
        for error in errors {
            let error = error.unwrap_err().to_string();
            assert!(error.contains("not supported"), "{error}");
        }
    }

    // ---- Windows system zones: case folding + per-machine env refinement ----

    #[test]
    fn zone_normalization_folds_case_only_on_windows() {
        assert_eq!(
            normalize_zone_path(HostOs::Windows, r"C:\WINDOWS\System32"),
            r"c:\windows\system32"
        );
        assert_eq!(
            normalize_zone_path(HostOs::Macos, "/System/Library"),
            "/System/Library"
        );
        assert_eq!(normalize_zone_path(HostOs::Linux, "/ETC"), "/ETC");
        assert_eq!(normalize_zone_path(HostOs::Other, "/X"), "/X");
    }

    #[test]
    fn windows_zone_prefixes_default_to_the_static_zones() {
        let prefixes = windows_zone_prefixes_from_env(|_| None);
        let folded: Vec<String> = system_zones(HostOs::Windows)
            .prefixes
            .iter()
            .map(|p| p.to_lowercase())
            .collect();
        assert_eq!(prefixes, folded, "unset env must fall back to system_zones");
    }

    #[test]
    fn windows_zone_prefixes_honor_environment_overrides() {
        let prefixes = windows_zone_prefixes_from_env(|var| match var {
            // A machine with the system volume on D:
            "SystemRoot" => Some(r"D:\Windows".to_string()),
            // An empty value counts as unset
            "ProgramFiles" => Some(String::new()),
            _ => None,
        });
        assert_eq!(prefixes.len(), 4);
        assert!(
            prefixes.contains(&r"d:\windows".to_string()),
            "{prefixes:?}"
        );
        assert!(
            !prefixes.contains(&r"c:\windows".to_string()),
            "{prefixes:?}"
        );
        assert!(
            prefixes.contains(&r"c:\program files".to_string()),
            "empty env falls back to the static zone: {prefixes:?}"
        );
        assert!(
            prefixes.contains(&r"c:\programdata".to_string()),
            "{prefixes:?}"
        );
    }
}
