//! Backend abstraction — the HAL between the public API and the hypervisor
//! implementations (the gogpu/wgpu `internal/hal` analogue).
//!
//! Backends are selected at the platform level: the configuration carries a
//! [`BackendKind`], [`select`] maps it to the implementation. Backend modules
//! are crate-internal — they are not part of the external API; everything
//! outside goes through `crate::api`.

use crate::config::Config;
use anyhow::{Result, bail};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use std::{fs, io::Read};

pub(crate) mod hyperv;
pub(crate) mod micro;
pub(crate) mod tart;
pub(crate) mod vetu;

/// Which hypervisor backend drives the VMs (the `BACKEND` config key).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BackendKind {
    /// cirruslabs tart (macOS hosts, macOS/Linux guests).
    #[default]
    Tart,
    /// Apple Virtualization.framework — reserved for a native macOS backend.
    Avf,
    /// QEMU — reserved for a cross-platform backend.
    Qemu,
    /// Vetu (Linux host, Linux guests, Cloud Hypervisor).
    Vetu,
    /// Microsoft Hyper-V (Windows hosts, Windows/Linux guests). The adapter
    /// (`hyperv.rs`) drives the PowerShell surface (`Get-VM`/`Start-VM`/
    /// `vmconnect`); the Windows-only host gate
    /// (`api::backend_host_supported_for_kind`) refuses every other host, and
    /// off-Windows the adapter itself fails closed per operation.
    HyperV,
    /// MicroVM runtime via the pinned external `vmicro` binary (ADR-0001
    /// external-pinned-binary house pattern; M1.3). The adapter
    /// (`micro.rs`) shells out per operation over the documented CLI /
    /// exit-code contract (`docs/micro/contract.md`). vmicro itself is
    /// cross-platform, so every host is structurally allowed and
    /// availability is decided by the adapter's binary-level `require`
    /// probe. Control-channel transport only: no guest IP, Linux guests.
    Micro,
}

impl BackendKind {
    /// Parse the `BACKEND` conf value. Reserved kinds parse fine and fail
    /// later in `select` — the same pattern as the reserved `windows` guest OS.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "tart" => Some(Self::Tart),
            "avf" | "apple" => Some(Self::Avf),
            "qemu" => Some(Self::Qemu),
            "vetu" => Some(Self::Vetu),
            // Both spellings parse; the canonical one is `hyperv`. Parsing
            // succeeds and the Windows-only host gate + adapter admission
            // fail closed later, on the wrong host.
            "hyperv" | "hyper-v" => Some(Self::HyperV),
            // M1.3: the vmicro adapter landed. The removed microVM names
            // (`microvm`, `micro-vm`, …) stay in the removal mapping below —
            // they do NOT parse as `micro`.
            "micro" => Some(Self::Micro),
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
            Self::HyperV => "hyperv",
            Self::Micro => "micro",
        }
    }

    /// The fail-closed error for the backend names removed with the microVM
    /// runtime (R0.4c): parsing them as `--driver`/`--backend` (deprecated
    /// alias) or `BACKEND=` must name the removal and point at the vmicro
    /// project instead of answering with a generic unknown-backend message.
    /// `None` for every other spelling — callers fall through to their
    /// unknown-backend error.
    pub fn removed_backend_error(value: &str) -> Option<String> {
        match value {
            "openvmm" | "microvm" | "micro-vm" | "microsandbox" => Some(format!(
                "backend '{value}' was removed; the microVM runtime moved to the vmicro \
                 project (see docs/plan/micro-runner-backlog.md)"
            )),
            _ => None,
        }
    }
}

/// Select the backend that matches this host when the user has not configured
/// one explicitly.
pub fn default_backend() -> BackendKind {
    match crate::platform::detect_host() {
        crate::platform::HostOs::Linux => BackendKind::Vetu,
        crate::platform::HostOs::Macos => BackendKind::Tart,
        // No backend is supported on Windows or other hosts yet. The legacy
        // Tart default keeps this function total; the host-capability gate
        // (`api::backend_host_supported_for_kind`) rejects it with a clear
        // message before any VM mutation.
        _ => BackendKind::Tart,
    }
}

/// Map the configured kind to the implementation. Reserved kinds fail closed
/// here — the single decision point for backend admission (the same pattern
/// as the "Windows guests are not supported yet" message).
pub(crate) fn select(kind: BackendKind) -> Result<&'static dyn Backend> {
    match kind {
        BackendKind::Tart => Ok(&tart::TART),
        BackendKind::Avf => bail!(
            "backend 'avf' (Apple Virtualization.framework) is not supported yet — available backends: tart, vetu, hyperv, micro"
        ),
        BackendKind::Qemu => bail!(
            "backend 'qemu' is not supported yet — available backends: tart, vetu, hyperv, micro"
        ),
        BackendKind::Vetu => Ok(&vetu::VETU),
        // A2.2: the Hyper-V adapter landed. Admission is layered: the
        // Windows-only host gate (`api::backend_host_supported_for_kind`)
        // refuses every other host first, and off-Windows the adapter itself
        // fails closed per operation (the `hyperv::other_impl` stub); on
        // Windows the adapter's `require` probes the Hyper-V feature and the
        // `Get-VM` cmdlet before anything else may run.
        BackendKind::HyperV => Ok(&hyperv::HYPERV),
        // M1.3: the vmicro adapter landed. Admission is layered like
        // Hyper-V's, minus the host gate: vmicro is cross-platform, so
        // `select` returns the adapter on every host and the adapter's
        // `require` probe (the pinned binary's presence, `MICRO_BIN` /
        // `VMCRATE_MICRO_BIN`) decides availability per host.
        BackendKind::Micro => Ok(&micro::MICRO),
    }
}

/// The operations every hypervisor backend must provide. All methods take the
/// configuration: backends are stateless, settings live in `Config`.
pub(crate) trait Backend {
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

    /// Checked status query for lifecycle decisions. `None` means the backend
    /// successfully returned a list without this VM; command/parse failures
    /// must be returned as errors rather than collapsed into `None`.
    fn state_checked(&self, cfg: &Config, name: &str) -> Result<Option<String>>;

    /// Status query with a caller-owned deadline. Lifecycle code uses this
    /// so a stalled backend CLI cannot outlive the stop operation's budget.
    fn state_checked_timeout(
        &self,
        cfg: &Config,
        name: &str,
        timeout: Duration,
    ) -> Result<Option<String>>;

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

    /// Stop and report command failures to lifecycle callers.
    fn stop_checked(&self, cfg: &Config, name: &str, timeout: Duration) -> Result<()>;

    /// Best-effort delete of the VM in the backend's registry.
    fn delete(&self, cfg: &Config, name: &str);

    /// Delete a VM while honoring the caller's lifecycle deadline.
    fn delete_checked_timeout(&self, cfg: &Config, name: &str, timeout: Duration) -> Result<()>;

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

const BOUNDED_OUTPUT_LIMIT: u64 = 4 * 1024 * 1024;
/// Deadline for one bounded backend query.
pub(crate) const QUERY_TIMEOUT: Duration = Duration::from_secs(30);
/// Deadline for one bounded backend mutation.
pub(crate) const MUTATE_TIMEOUT: Duration = Duration::from_secs(120);

/// Run a backend query/stop command with a hard deadline and bounded captured
/// stdout. Output goes to a private temporary file, so a full pipe cannot
/// deadlock the child while the caller polls its status.
pub(crate) fn run_bounded(
    command: &mut Command,
    timeout: Duration,
    operation: &str,
) -> Result<Output> {
    run_bounded_input(command, timeout, operation, None)
}

/// Bounded command variant for CLIs that require a small confirmation response.
pub(crate) fn run_bounded_input(
    command: &mut Command,
    timeout: Duration,
    operation: &str,
    input: Option<&[u8]>,
) -> Result<Output> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| anyhow::anyhow!("{operation} timeout is out of range"))?;
    let (stdout_path, stdout_file) = temp_output("stdout", operation)?;
    let (stderr_path, stderr_file) = temp_output("stderr", operation)?;
    let _stdout_guard = TempOutput(stdout_path.clone());
    let _stderr_guard = TempOutput(stderr_path.clone());
    command
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file));
    command.stdin(if input.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = command
        .spawn()
        .map_err(anyhow::Error::from)
        .map_err(|e| e.context(format!("failed to spawn {operation}")))?;
    if let Some(input) = input
        && let Some(mut stdin) = child.stdin.take()
    {
        use std::io::Write as _;
        if let Err(error) = stdin.write_all(input)
            && error.kind() != std::io::ErrorKind::BrokenPipe
        {
            terminate_group(&mut child);
            return Err(anyhow::anyhow!("failed to answer {operation}: {error}"));
        }
    }
    loop {
        let stdout_size = match output_size(&stdout_path, operation) {
            Ok(size) => size,
            Err(error) => {
                terminate_group(&mut child);
                return Err(error);
            }
        };
        let stderr_size = match output_size(&stderr_path, operation) {
            Ok(size) => size,
            Err(error) => {
                terminate_group(&mut child);
                return Err(error);
            }
        };
        if stdout_size > BOUNDED_OUTPUT_LIMIT || stderr_size > BOUNDED_OUTPUT_LIMIT {
            terminate_group(&mut child);
            bail!("{operation} output exceeded the {BOUNDED_OUTPUT_LIMIT}-byte limit");
        }
        let child_status = match child.try_wait() {
            Ok(status) => status,
            Err(error) => {
                terminate_group(&mut child);
                return Err(anyhow::anyhow!("cannot wait for {operation}: {error}"));
            }
        };
        if let Some(status) = child_status {
            if Instant::now() >= deadline {
                bail!("{operation} timed out after {}s", timeout.as_secs());
            }
            return Ok(Output {
                status,
                stdout: read_bounded_output(&stdout_path, operation)?,
                stderr: read_bounded_output(&stderr_path, operation)?,
            });
        }
        if Instant::now() >= deadline {
            terminate_group(&mut child);
            bail!("{operation} timed out after {}s", timeout.as_secs());
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn temp_output(kind: &str, operation: &str) -> Result<(PathBuf, fs::File)> {
    static TEMP_ID: AtomicU64 = AtomicU64::new(0);
    loop {
        let id = TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("vmcrate-{}-{id}.{kind}", std::process::id()));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(anyhow::anyhow!(
                    "cannot create private output for {operation}: {error}"
                ));
            }
        }
    }
}

fn output_size(path: &Path, operation: &str) -> Result<u64> {
    fs::metadata(path)
        .map(|metadata| metadata.len())
        .map_err(|error| anyhow::anyhow!("cannot inspect {operation} output: {error}"))
}

fn read_bounded_output(path: &Path, operation: &str) -> Result<Vec<u8>> {
    let size = output_size(path, operation)?;
    if size > BOUNDED_OUTPUT_LIMIT {
        bail!("{operation} output exceeded the {BOUNDED_OUTPUT_LIMIT}-byte limit");
    }
    let mut bytes = Vec::with_capacity(size as usize);
    fs::File::open(path)
        .and_then(|file| file.take(BOUNDED_OUTPUT_LIMIT + 1).read_to_end(&mut bytes))
        .map_err(|error| anyhow::anyhow!("cannot read {operation} output: {error}"))?;
    if bytes.len() as u64 > BOUNDED_OUTPUT_LIMIT {
        bail!("{operation} output exceeded the {BOUNDED_OUTPUT_LIMIT}-byte limit");
    }
    Ok(bytes)
}

struct TempOutput(PathBuf);

impl Drop for TempOutput {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn terminate_group(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        // SAFETY: run_bounded starts this child in a new process group; its
        // positive pid is therefore the group id. Negative pid targets only
        // that isolated group, never the caller's group.
        unsafe extern "C" {
            fn kill(pid: i32, signal: i32) -> i32;
        }
        if let Ok(pid) = i32::try_from(child.id()) {
            let _ = unsafe { kill(-pid, 9) };
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Display mode of a running instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunMode {
    /// Start the VM with its graphical console attached.
    Gui,
    /// Start the VM without opening a graphical console.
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
        // vetu is a supported Linux-host backend
        assert_eq!(BackendKind::parse("vetu"), Some(BackendKind::Vetu));
        // micro is the vmicro adapter kind (M1.3)
        assert_eq!(BackendKind::parse("micro"), Some(BackendKind::Micro));
        assert_eq!(BackendKind::parse("virtualbox"), None);
        assert_eq!(BackendKind::default(), BackendKind::Tart);
        assert_eq!(BackendKind::Avf.as_conf(), "avf");
        assert_eq!(BackendKind::Vetu.as_conf(), "vetu");
        assert_eq!(BackendKind::Micro.as_conf(), "micro");
        assert_eq!(
            BackendKind::parse(BackendKind::Micro.as_conf()),
            Some(BackendKind::Micro)
        );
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

    /// The Hyper-V kind parses both conf spellings and round-trips its
    /// canonical one (`hyperv`).
    #[test]
    fn hyperv_kind_parses_both_aliases_and_roundtrips() {
        assert_eq!(BackendKind::parse("hyperv"), Some(BackendKind::HyperV));
        assert_eq!(BackendKind::parse("hyper-v"), Some(BackendKind::HyperV));
        assert_eq!(BackendKind::HyperV.as_conf(), "hyperv");
        assert_eq!(
            BackendKind::parse(BackendKind::HyperV.as_conf()),
            Some(BackendKind::HyperV)
        );
        // parse is exact-match lowercase: near-miss spellings stay unknown
        assert_eq!(BackendKind::parse("HyperV"), None);
        assert_eq!(BackendKind::parse("hyper"), None);
    }

    /// A2.2: the Hyper-V adapter landed — `select` returns it on every host.
    /// The fail-closed behavior moved into the adapter: off Windows the
    /// stub's `require` names the Windows-host requirement (covered by the
    /// api and shim tests), and the host gate refuses even earlier.
    #[test]
    fn hyperv_select_returns_the_adapter() {
        assert_eq!(
            select(BackendKind::HyperV).unwrap().kind(),
            BackendKind::HyperV
        );
    }

    /// R0.4c: the `Microvm`/`OpenVmm` kinds are gone — the removed names no
    /// longer parse, and the parse-level error mapping produces the specific
    /// removal message (pointing at the vmicro project) instead of a generic
    /// unknown-backend error. Every conf/flag parse site routes through
    /// `removed_backend_error` before its unknown-backend fallback.
    #[test]
    fn removed_backend_names_fail_closed_at_parse_with_the_vmicro_pointer() {
        for name in ["openvmm", "microvm", "micro-vm", "microsandbox"] {
            // the variants are gone: none of the removed spellings parses
            assert_eq!(BackendKind::parse(name), None, "{name}");
            let err = BackendKind::removed_backend_error(name)
                .unwrap_or_else(|| panic!("{name} must map to the removal error"));
            assert!(
                err.contains(&format!("backend '{name}' was removed")),
                "{err}"
            );
            assert!(err.contains("vmicro project"), "{err}");
            assert!(err.contains("micro-runner-backlog.md"), "{err}");
        }
        // live and reserved spellings stay outside the removal mapping
        assert_eq!(BackendKind::removed_backend_error("tart"), None);
        assert_eq!(BackendKind::removed_backend_error("vetu"), None);
        assert_eq!(BackendKind::removed_backend_error("hyperv"), None);
        assert_eq!(BackendKind::removed_backend_error("avf"), None);
        assert_eq!(BackendKind::removed_backend_error("qemu"), None);
        // M1.3: `micro` is the live vmicro adapter kind — deliberately
        // distinct from the removed `microvm`/`micro-vm` names above
        assert_eq!(BackendKind::removed_backend_error("micro"), None);
        assert_eq!(BackendKind::removed_backend_error("virtualbox"), None);
    }

    /// M1.3: the vmicro adapter landed — `select` returns it on every host
    /// (vmicro is cross-platform; availability is the adapter's `require`
    /// probe, see the shim suite in `backends::micro`).
    #[test]
    fn micro_select_returns_the_adapter() {
        assert_eq!(
            select(BackendKind::Micro).unwrap().kind(),
            BackendKind::Micro
        );
    }
}
