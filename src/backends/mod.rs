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
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use std::{fs, io::Read};

pub(crate) mod openvmm;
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
    /// Microsandbox local runtime (KVM Linux / HVF macOS ARM64 microVMs).
    Microvm,
    /// Microsoft OpenVMM (Linux KVM, Windows WHP, macOS ARM64 HVF; Linux guests only).
    OpenVmm,
}

impl BackendKind {
    /// Parse the `BACKEND` conf value. Reserved kinds parse fine and fail
    /// later in [`select`] — the same pattern as the reserved `windows` guest OS.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "tart" => Some(Self::Tart),
            "avf" | "apple" => Some(Self::Avf),
            "qemu" => Some(Self::Qemu),
            "vetu" | "microvm" | "micro-vm" | "microsandbox" => Some(Self::Vetu),
            "openvmm" => Some(Self::OpenVmm),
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
            Self::Microvm => "microvm",
            Self::OpenVmm => "openvmm",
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
            "backend 'avf' (Apple Virtualization.framework) is not supported yet — available backends: tart, vetu"
        ),
        BackendKind::Qemu => {
            bail!("backend 'qemu' is not supported yet — available backends: tart, vetu")
        }
        BackendKind::Vetu => Ok(&vetu::VETU),
        BackendKind::Microvm => {
            bail!("backend 'microvm' is reserved pending runtime compatibility assessment")
        }
        BackendKind::OpenVmm => Ok(&openvmm::OPENVMM),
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

fn temp_output(kind: &str, operation: &str) -> Result<(std::path::PathBuf, std::fs::File)> {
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

struct TempOutput(std::path::PathBuf);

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
        // vetu is a supported Linux-host backend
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
        // openvmm is implemented: select succeeds and returns the openvmm kind
        assert_eq!(
            select(BackendKind::OpenVmm).unwrap().kind(),
            BackendKind::OpenVmm
        );
    }

    #[test]
    fn openvmm_kind_parses_and_roundtrips() {
        assert_eq!(BackendKind::parse("openvmm"), Some(BackendKind::OpenVmm));
        assert_eq!(BackendKind::OpenVmm.as_conf(), "openvmm");
    }
}
