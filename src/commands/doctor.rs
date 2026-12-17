//! Read-only, bounded status and journal observation for one named VM.
//!
//! This is deliberately not reconciliation: it does not infer process
//! ownership from PID markers and never changes host or backend state.
//!
//! A3.2: before the per-VM verdict the doctor also emits host hypervisor
//! diagnostics, one honest `pass`/`warn`/`fail` line per check with an
//! actionable hint in the failure detail. The checks are advisory: they never
//! change the VM verdict or the exit code, and they ride existing seams only —
//! the adapters' `require` through `crate::api` (so the Hyper-V
//! feature/`Get-VM` probe stays the hyperv adapter's). Nothing here
//! re-implements admission logic or probes host facilities the adapters do
//! not own.

use crate::api;
use crate::config::Config;
use crate::ctx::Ctx;
use crate::operation_journal::{self, JournalObservation};
use anyhow::Result;

#[cfg(windows)]
mod windows_state;

enum StateRootSnapshot {
    #[cfg(windows)]
    Verified,
    #[cfg(windows)]
    NotPrivate,
    #[cfg(windows)]
    Unavailable,
    Unsupported,
}

/// Report a root-only snapshot for an explicit path without loading config,
/// opening state contents, or allowing any later state writes.
pub fn print_state_root(path: &std::path::Path) -> i32 {
    #[cfg(windows)]
    let snapshot = windows_state::inspect(path);
    #[cfg(not(windows))]
    let snapshot = {
        let _ = path;
        StateRootSnapshot::Unsupported
    };
    let (status, code) = match snapshot {
        #[cfg(windows)]
        StateRootSnapshot::Verified => ("verified_private_snapshot", 0),
        #[cfg(windows)]
        StateRootSnapshot::NotPrivate => ("not_private_under_owner_only_policy", 1),
        #[cfg(windows)]
        StateRootSnapshot::Unavailable => ("unavailable_or_unverified", 1),
        StateRootSnapshot::Unsupported => ("unsupported", 2),
    };
    println!("state_root: {status}");
    println!("scope: root metadata only; no state writes or downstream access authorized");
    code
}

#[cfg(any(windows, test))]
#[path = "doctor/windows_state/prepare_record_flow.rs"]
mod prepare_record_flow;

#[cfg(windows)]
use prepare_record_flow::{RecordOutcome, RecordStage};

#[cfg(windows)]
enum StatePreparation {
    Existing,
    Created,
    Refused,
    Collision,
    Unverified,
    Record {
        logs_created: bool,
        outcome: StateRecord,
    },
}

#[cfg(windows)]
enum StateRecord {
    RefusedBeforeCreate,
    Collision,
    UnverifiedCreate,
    Created(RecordOutcome),
}

#[cfg(windows)]
impl StateRecord {
    fn status(&self) -> (&'static str, i32) {
        use RecordStage::*;
        match self {
            Self::Created(RecordOutcome::Confirmed) => ("created_flushed_and_readback", 0),
            Self::RefusedBeforeCreate => ("refused_before_create", 1),
            Self::Collision => ("collision_no_retry", 1),
            Self::UnverifiedCreate => ("unverified_create_preserved", 1),
            Self::Created(RecordOutcome::Unverified(stage)) => (
                match stage {
                    VerifyEmpty => "unverified_empty_proof_preserved",
                    Write => "unverified_write_preserved",
                    Flush => "unverified_flush_preserved",
                    VerifyWritten => "unverified_written_proof_preserved",
                    ReadBack => "unverified_readback_preserved",
                },
                1,
            ),
        }
    }
}

/// Experimental opt-in: prepare only the fixed logs leaf below a verified
/// existing Windows root, and optionally create one preparation receipt.
/// No initialization of the config, Ctx, general logger, or runtime.
pub fn prepare_explicit_state_root(path: &std::path::Path, record: bool) -> i32 {
    #[cfg(windows)]
    let (status, record_status, code) = match windows_state::prepare_logs(path, record) {
        StatePreparation::Existing => ("existing_private", "not_attempted", 0),
        StatePreparation::Created => ("created_private", "not_attempted", 0),
        StatePreparation::Refused => ("refused", "not_attempted", 1),
        StatePreparation::Collision => ("collision_no_retry", "not_attempted", 1),
        StatePreparation::Unverified => ("unverified_preserved", "not_attempted", 1),
        StatePreparation::Record {
            logs_created,
            outcome,
        } => {
            let logs = if logs_created {
                "created_private"
            } else {
                "existing_private"
            };
            let (record_status, code) = outcome.status();
            (logs, record_status, code)
        }
    };
    #[cfg(not(windows))]
    let (status, record_status, code) = {
        let _ = path;
        ("unsupported", "unsupported", 2)
    };
    println!("state_prepare_logs: {status}");
    if record {
        println!("state_prepare_record: {record_status}");
        println!(
            "scope: only explicit root, logs, and fixed receipt; no application state or directory durability claim"
        );
    } else {
        println!(
            "scope: explicit existing root and logs only; no application state or durability claim"
        );
    }
    code
}

/// Preview one Windows OpenSSH stanza using two explicit private authorities.
pub fn preview_windows_ssh_config(
    home: &std::path::Path,
    state_root: &std::path::Path,
    vm: &str,
) -> Result<i32> {
    #[cfg(windows)]
    {
        use std::io::Write;
        let preview = windows_state::preview_ssh_config(home, state_root, vm)?;
        std::io::stdout().lock().write_all(preview.as_bytes())?;
        Ok(0)
    }
    #[cfg(not(windows))]
    {
        let _ = (home, state_root, vm);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "explicit NTFS SSH config preview requires Windows",
        )
        .into())
    }
}

/// Print bounded host and VM health observations without changing state.
pub fn run(ctx: &Ctx, raw_name: &str) -> Result<i32> {
    let name = ctx.normalize_name(raw_name)?;
    println!("vm: {name}");
    // Host checks come first so they are emitted on every verdict path below
    // (including the early returns for unavailable metadata): a doctor run on
    // an unhealthy VM must still show whether the host facility is sound.
    print_host_checks(&host_checks(&ctx.cfg));

    // This is a bounded read-only snapshot for the explicitly named VM. A
    // prepared record can describe a live or interrupted command; never infer
    // which from PID markers or try to reconcile it here.
    let operation = operation_journal::read_for_vm(&ctx.state, &name);

    // Do not expose metadata contents or parse errors: `.conf` can include
    // credentials, and even an invalid BACKEND value is untrusted input.
    let metadata = match ctx.state.read_conf(&name) {
        Ok(_) => "readable",
        Err(_) => {
            return Ok(report(
                "unavailable",
                "unresolved",
                "unknown",
                "unhealthy (metadata_unavailable)",
                &operation,
            ));
        }
    };

    let cfg = match ctx.config_for_vm(&name) {
        Ok(cfg) => cfg,
        Err(_) => {
            return Ok(report(
                metadata,
                "unresolved",
                "unknown",
                "unhealthy (backend_metadata_invalid)",
                &operation,
            ));
        }
    };
    let backend = cfg.backend.as_conf();

    if api::require_backend(&cfg).is_err() {
        return Ok(report(
            metadata,
            backend,
            "unknown",
            "unhealthy (backend_unavailable)",
            &operation,
        ));
    }

    let timeout = match api::backend_query_timeout() {
        Ok(timeout) => timeout,
        Err(_) => {
            return Ok(report(
                metadata,
                backend,
                "unknown",
                "unhealthy (query_timeout_invalid)",
                &operation,
            ));
        }
    };

    match api::vm_state_checked_timeout(&cfg, &name, timeout) {
        Ok(Some(state)) if state == "running" || state == "stopped" => {
            Ok(report(metadata, backend, &state, "healthy", &operation))
        }
        Ok(None) => Ok(report(
            metadata,
            backend,
            "missing",
            "unhealthy (backend_entry_missing)",
            &operation,
        )),
        Ok(Some(_)) => {
            // State strings come from an external backend. Report a bounded
            // category rather than echoing arbitrary output to the terminal.
            Ok(report(
                metadata,
                backend,
                "unknown",
                "unhealthy (backend_state_unrecognized)",
                &operation,
            ))
        }
        Err(_) => {
            // Keep backend stderr and metadata out of the diagnostic. The
            // checked API preserves the distinction internally; doctor
            // reports a generic probe failure rather than calling it absent.
            Ok(report(
                metadata,
                backend,
                "unknown",
                "unhealthy (backend_query_failed_or_timed_out)",
                &operation,
            ))
        }
    }
}

// ---- host hypervisor diagnostics (A3.2) ------------------------------------

/// One host diagnostic result. `Pass` means the probed facility is usable,
/// `Warn` means usable with a caveat worth acting on, `Fail` means the probed
/// facility is missing or unusable; `detail` carries the hint (for failures,
/// the owning adapter's own actionable error — never re-worded here).
#[derive(Debug)]
struct HostCheck {
    name: &'static str,
    status: HostStatus,
    detail: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostStatus {
    Pass,
    Warn,
    Fail,
}

impl HostStatus {
    fn as_label(&self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::Fail => "fail",
        }
    }
}

impl HostCheck {
    fn pass(name: &'static str) -> Self {
        Self {
            name,
            status: HostStatus::Pass,
            detail: None,
        }
    }

    fn pass_with(name: &'static str, detail: impl Into<String>) -> Self {
        Self {
            name,
            status: HostStatus::Pass,
            detail: Some(detail.into()),
        }
    }

    fn warn(name: &'static str, detail: impl Into<String>) -> Self {
        Self {
            name,
            status: HostStatus::Warn,
            detail: Some(detail.into()),
        }
    }

    fn fail(name: &'static str, detail: impl Into<String>) -> Self {
        Self {
            name,
            status: HostStatus::Fail,
            detail: Some(detail.into()),
        }
    }
}

fn print_host_checks(checks: &[HostCheck]) {
    for check in checks {
        match &check.detail {
            Some(detail) => println!(
                "host_check {}: {} ({detail})",
                check.name,
                check.status.as_label()
            ),
            None => println!("host_check {}: {}", check.name, check.status.as_label()),
        }
    }
}

/// The host hypervisor diagnostics for the host vmcrate runs on. Parametrized
/// by host so every branch stays testable from any build (the platform-layer
/// seam pattern): the dispatch is runtime, not cfg, so the macOS/Linux/
/// Windows check lists compile everywhere and only the current host's list
/// runs.
fn host_checks(cfg: &Config) -> Vec<HostCheck> {
    match crate::platform::detect_host() {
        crate::platform::HostOs::Macos => macos_checks(cfg),
        crate::platform::HostOs::Linux => linux_checks(cfg),
        crate::platform::HostOs::Windows => windows_checks(cfg),
        crate::platform::HostOs::Other => vec![HostCheck::warn(
            "host_os",
            "unknown host OS: vmcrate has no hypervisor diagnostics for it",
        )],
    }
}

/// Probe one backend kind's adapter `require` through the api layer and turn
/// the result into a host check. The adapter owns the probe (binary presence
/// for tart/vetu; Hyper-V feature + `Get-VM` for hyperv) and its
/// error message is already the actionable hint — doctor only relays it.
fn adapter_require_check(name: &'static str, cfg: &Config, kind: api::BackendKind) -> HostCheck {
    let mut selected = cfg.clone();
    selected.backend = kind;
    match api::require_backend(&selected) {
        Ok(()) => HostCheck::pass(name),
        Err(error) => HostCheck::fail(name, error.to_string()),
    }
}

/// macOS checks: Hypervisor.framework availability (structural — every
/// aarch64 macOS host ships HVF, so nothing is opened here) and tart
/// presence through the adapter's own `require` probe.
fn macos_checks(cfg: &Config) -> Vec<HostCheck> {
    vec![
        hypervisor_framework_check(),
        adapter_require_check("tart", cfg, api::BackendKind::Tart),
    ]
}

/// Hypervisor.framework is structural on aarch64 macOS hosts: report the
/// status instead of opening any device. Non-ARM64 Macs are refused by the
/// host gates — doctor says so explicitly.
fn hypervisor_framework_check() -> HostCheck {
    if std::env::consts::ARCH == "aarch64" {
        HostCheck::pass_with(
            "hypervisor_framework",
            "structural: every ARM64 macOS host ships Hypervisor.framework",
        )
    } else {
        HostCheck::fail(
            "hypervisor_framework",
            "vmcrate's macOS host gates require an ARM64 Mac (Hypervisor.framework \
             diagnostics are structural there); this host is unsupported",
        )
    }
}

/// Linux checks: vetu presence through the adapter's own `require` probe.
fn linux_checks(cfg: &Config) -> Vec<HostCheck> {
    vec![adapter_require_check("vetu", cfg, api::BackendKind::Vetu)]
}

/// Windows checks: the Hyper-V optional feature and the `Get-VM` cmdlet.
/// The hyperv adapter's `require` IS that probe (exit 21 = feature off, exit
/// 22 = management tools missing) — doctor calls it through the api layer and
/// relays the adapter's actionable message verbatim.
fn windows_checks(cfg: &Config) -> Vec<HostCheck> {
    let mut selected = cfg.clone();
    selected.backend = api::BackendKind::HyperV;
    let check = match api::require_backend(&selected) {
        Ok(()) => HostCheck::pass_with("hyperv", "Hyper-V feature enabled, Get-VM cmdlet present"),
        Err(error) => HostCheck::fail("hyperv", error.to_string()),
    };
    vec![check]
}

fn report(
    metadata: &str,
    backend: &str,
    state: &str,
    backend_result: &str,
    operation: &JournalObservation,
) -> i32 {
    println!("metadata: {metadata}");
    println!("backend: {backend}");
    println!("state: {state}");
    println!("backend_result: {backend_result}");
    let (operation_label, operation_reason) = match operation {
        JournalObservation::Clean => ("clean", None),
        JournalObservation::Unfinished => (
            "unfinished_intent_observed",
            Some("unfinished_intent_observed"),
        ),
        JournalObservation::Invalid => ("invalid", Some("journal_invalid")),
        JournalObservation::Unavailable => ("unavailable", Some("journal_unavailable")),
    };
    println!("operation: {operation_label}");

    if backend_result == "healthy" {
        if let Some(reason) = operation_reason {
            println!("result: unhealthy ({reason})");
            return 1;
        }
        println!("result: healthy");
        0
    } else {
        println!("result: {backend_result}");
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SecretPolicy;
    #[cfg(not(windows))]
    use crate::testutil::TempDir;
    #[cfg(unix)]
    use std::path::Path;
    use std::path::PathBuf;

    /// A full Config without touching the environment (api.rs test_cfg shape).
    /// `state_dir` stays empty: the host checks never touch VM state.
    fn test_cfg(tart: &str, vetu: &str) -> Config {
        Config {
            tart_bin: tart.into(),
            vetu_bin: vetu.into(),
            micro_bin: String::new(),
            hyperv_powershell: String::new(),
            hyperv_vmconnect: String::new(),
            backend: api::BackendKind::Tart,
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

    /// All binaries missing: every adapter `require` check fails closed
    /// without spawning anything (they are which() probes), so this config
    /// keeps every host-check list hermetic.
    fn missing_bins_cfg() -> Config {
        test_cfg("/missing-vmcrate-test/tart", "/missing-vmcrate-test/vetu")
    }

    #[cfg(unix)]
    fn status_of<'a>(checks: &'a [HostCheck], name: &str) -> &'a HostCheck {
        checks
            .iter()
            .find(|c| c.name == name)
            .unwrap_or_else(|| panic!("no host_check '{name}' in {checks:?}"))
    }

    // ---- hypervisor_framework: the structural HVF posture --------------------

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn hypervisor_framework_is_a_structural_pass_on_arm64() {
        let check = hypervisor_framework_check();
        assert_eq!(check.status, HostStatus::Pass);
        let detail = check.detail.unwrap_or_default();
        assert!(detail.contains("structural"), "{detail}");
    }

    #[cfg(not(target_arch = "aarch64"))]
    #[test]
    fn hypervisor_framework_fails_closed_off_arm64() {
        let check = hypervisor_framework_check();
        assert_eq!(check.status, HostStatus::Fail);
        let detail = check.detail.unwrap_or_default();
        assert!(detail.contains("ARM64"), "{detail}");
    }

    // ---- macos_checks ---------------------------------------------------------

    /// macOS checks are the structural Hypervisor.framework line and the tart
    /// presence probe; the list shape is pinned so a silently dropped check is
    /// a test failure, not a missing diagnostic.
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_checks_report_hypervisor_framework_and_tart_presence() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new(Path::new(&std::env::temp_dir()), "doctor-macos");
        // tart is a presence-only check: the file is never executed
        let tart = dir.path().join("tart");
        std::fs::write(&tart, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&tart, std::fs::Permissions::from_mode(0o755)).unwrap();
        let cfg = test_cfg(tart.to_str().unwrap(), "/missing-vmcrate-test/vetu");
        let checks = macos_checks(&cfg);
        let names: Vec<&str> = checks.iter().map(|c| c.name).collect();
        assert_eq!(names, ["hypervisor_framework", "tart"]);
        assert_eq!(status_of(&checks, "tart").status, HostStatus::Pass);
    }

    // ---- linux_checks ----------------------------------------------------------

    /// Linux checks are the vetu presence probe; the list shape is pinned so a
    /// silently dropped check is a test failure, not a missing diagnostic.
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_checks_report_vetu_presence() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new(Path::new(&std::env::temp_dir()), "doctor-linux");
        let vetu = dir.path().join("vetu");
        std::fs::write(&vetu, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&vetu, std::fs::Permissions::from_mode(0o755)).unwrap();
        let cfg = test_cfg("/missing-vmcrate-test/tart", vetu.to_str().unwrap());
        let checks = linux_checks(&cfg);
        let names: Vec<&str> = checks.iter().map(|c| c.name).collect();
        assert_eq!(names, ["vetu"]);
        assert_eq!(status_of(&checks, "vetu").status, HostStatus::Pass);
    }

    // ---- windows_checks --------------------------------------------------------

    /// Exercise the test adapter's missing-PowerShell probe in a separate
    /// process so sibling shims cannot change its PowerShell override.
    #[cfg(not(windows))]
    #[test]
    fn windows_checks_fail_closed_without_powershell() {
        const CASE: &str = "commands::doctor::tests::windows_checks_fail_closed_without_powershell";
        const CHILD: &str = "VMCRATE_TEST_DOCTOR_MISSING_POWERSHELL_CHILD";
        const POWERSHELL: &str = "VMCRATE_HYPERV_POWERSHELL";
        const VERIFIED: &str = "doctor verified missing PowerShell";

        if std::env::var_os(CHILD).as_deref() != Some(std::ffi::OsStr::new("1")) {
            let dir = TempDir::new(&std::env::temp_dir(), "doctor-missing-powershell");
            let missing_binary = dir
                .path()
                .canonicalize()
                .unwrap()
                .join("missing-powershell.exe");
            assert!(missing_binary.is_absolute() && !missing_binary.exists());
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", CASE, "--nocapture"])
                .env(CHILD, "1")
                .env(POWERSHELL, &missing_binary)
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                output.status.success() && stdout.contains(VERIFIED),
                "isolated doctor check failed: {}\n{stdout}\n{stderr}",
                output.status
            );
            return;
        }

        let missing = PathBuf::from(std::env::var_os(POWERSHELL).unwrap());
        assert!(missing.is_absolute() && !missing.exists());
        let checks = windows_checks(&missing_bins_cfg());
        assert_eq!(checks.len(), 1, "{checks:?}");
        assert_eq!(checks[0].name, "hyperv");
        assert_eq!(checks[0].status, HostStatus::Fail, "{checks:?}");
        let detail = checks[0].detail.as_deref().unwrap_or_default();
        assert!(
            detail.contains("PowerShell") && detail.contains("not found"),
            "{detail}"
        );
        println!("{VERIFIED}");
    }

    // ---- dispatch shape --------------------------------------------------------

    /// Every host branch produces a non-empty, name-complete check list — a
    /// silent empty host section would be an honesty regression.
    #[test]
    fn host_checks_are_never_empty_and_carry_unique_names() {
        let checks = host_checks(&missing_bins_cfg());
        assert!(!checks.is_empty(), "{checks:?}");
        let mut names: Vec<&str> = checks.iter().map(|c| c.name).collect();
        let count = names.len();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), count, "duplicate host_check names: {checks:?}");
    }

    #[test]
    fn host_status_labels_are_the_documented_vocabulary() {
        assert_eq!(HostStatus::Pass.as_label(), "pass");
        assert_eq!(HostStatus::Warn.as_label(), "warn");
        assert_eq!(HostStatus::Fail.as_label(), "fail");
    }
}
