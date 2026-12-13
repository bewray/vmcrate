//! The micro backend: a thin adapter over the pinned external `vmicro`
//! binary (ADR-0001 external-pinned-binary house pattern). Implementation
//! behind `crate::api` — domain code never imports this module directly.
//!
//! Status: `implemented (shim-tested)`. Every operation is covered by the
//! shim suite in this module and in `tests/cli.rs` (a fake `vmicro` that
//! logs argv and models the contract surface with per-VM state files plus
//! `FAKE_MICRO_*` failure modes). No live vmicro run is exercised by CI —
//! live runs follow the vmicro project's own milestones.
//!
//! Contract (short pointer copy: `docs/micro/contract.md`; authoritative
//! copy lives in the vmicro repo):
//! - `vmicro spawn` takes the JSON spawn spec on **stdin**
//!   (image, cpu, memory_mb, vsock endpoint) — never argv, so
//!   parameters do not appear in process listings;
//! - `vmicro status --name <vm>` prints the one-line state
//!   (`booting`/`running`/`stopped`/`failed`) + socket path;
//! - `vmicro stop --name <vm>` is idempotent (stop on a stopped VM
//!   succeeds) and releases the VM state;
//! - exit codes `0..=125` are guest command codes (exec); `126..=130` are
//!   reserved transport/tool errors and are mapped to named error strings;
//! - `vmicro --version` prints `vmicro <semver> sha256-<hex>`; consumers pin
//!   both values (`MICRO_BIN` config key, env `VMCRATE_MICRO_BIN`).
//!
//! vmicro owns the disks and the image management: `clone` only records the
//! image reference in the registry (no copy-on-write at adapter level) and
//! `pull` accepts local paths only — remote/OCI references fail closed with
//! the vmicro-owned message. Headless and NIC-less by contract: `ip` always
//! returns `None` and `require_running` fails with the explicit
//! control-channel error (the same contract the removed openvmm backend
//! carried); exec/files/secrets travel over the vmicro serial control
//! channel, never SSH.
//!
//! Per-VM layout: `$STATE_DIR/micro/<vm>/instance.conf` (0600 marker:
//! BINARY, PID, CPU, MEMORY_MB, IMAGE) and vmicro's
//! `$VMICRO_STATE_DIR/<vm>/instance.json`, where `VMICRO_STATE_DIR` is set to
//! `$STATE_DIR/micro`. The control-socket path `<dir>/rpc.sock` is handed to
//! vmicro through the spawn spec. The vmcrate marker is the source of truth
//! for `list`/`exists`; liveness comes from `vmicro status`.
//!
//! cfg posture: the `vmicro` binary itself is cross-platform, so the adapter
//! compiles on every host and the host gate
//! (`api::backend_host_supported_for_kind`) allows all three hosts
//! structurally — availability is decided per host by `require` (binary
//! presence). Only the detached spawn leans on Unix process groups; on
//! non-Unix hosts `run_detached` is the fail-closed stub (the vetu seam
//! pattern) until a vmicro release pins a Windows detachment story.

use super::{Backend, BackendKind, QUERY_TIMEOUT, RunMode};
use crate::config::Config;
use crate::fsx::which;
use anyhow::{Context, Result, anyhow, bail};
use std::collections::BTreeMap;
use std::fs;
#[cfg(unix)]
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// The singleton micro backend (stateless — the configuration carries settings).
pub(crate) static MICRO: MicroBackend = MicroBackend;

/// The vmicro adapter: shells out to the pinned external `vmicro` binary.
pub(crate) struct MicroBackend;

/// Per-VM state root under the vmcrate state dir (the vmicro socket layout
/// nests the control socket inside this directory, see [`SOCKET_NAME`]).
const REGISTRY_ROOT: &str = "micro";
/// The registry marker inside a per-VM dir (`clone` writes it).
const INSTANCE_FILE: &str = "instance.conf";
/// The control socket handed to vmicro through the spawn spec (the contract
/// socket layout: `…/micro/<vm-id>/rpc.sock`).
#[cfg(unix)]
const SOCKET_NAME: &str = "rpc.sock";

/// Reserved vmicro exit codes (docs/micro/contract.md) — must stay in sync
/// with the contract table and the shims.
const EXIT_PROTOCOL: i32 = 126;
const EXIT_DIAL: i32 = 127;
const EXIT_DEADLINE: i32 = 128;
const EXIT_UNKNOWN_INSTANCE: i32 = 129;
const EXIT_CANCELLED: i32 = 130;

/// How long `run_detached` watches a freshly spawned `vmicro spawn` for an
/// early exit before trusting the detach (a broken binary or a rejected
/// spec dies within milliseconds; a healthy boot outlives the window).
#[cfg(unix)]
const SPAWN_EXIT_PATIENCE: Duration = Duration::from_secs(2);
/// Poll interval of the early-exit watch.
#[cfg(unix)]
const SPAWN_POLL: Duration = Duration::from_millis(50);

/// `$STATE_DIR/micro` — the per-VM registry root.
fn instance_root(cfg: &Config) -> PathBuf {
    cfg.state_dir.join(REGISTRY_ROOT)
}

/// `$STATE_DIR/micro/<vm>` — one instance dir (marker + control socket).
fn instance_dir(cfg: &Config, name: &str) -> PathBuf {
    instance_root(cfg).join(name)
}

/// Build every vmicro command with the registry root vmcrate owns. vmicro
/// stores each record at `$VMICRO_STATE_DIR/<name>/instance.json`.
pub(crate) fn vmicro_command(cfg: &Config) -> Command {
    let mut command = Command::new(&cfg.micro_bin);
    command.env("VMICRO_STATE_DIR", instance_root(cfg));
    command
}

/// A VM name must be one safe path component: it becomes the registry
/// directory name under `$STATE_DIR/micro`.
fn validate_instance_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        bail!("VM name '{name}' is not a safe micro instance name");
    }
    Ok(())
}

/// All names with an `instance.conf` registry marker, sorted. A missing
/// registry root is an empty registry (nothing was created yet); anything
/// else fails closed.
fn registry_names(cfg: &Config) -> Result<Vec<String>> {
    let entries = match fs::read_dir(instance_root(cfg)) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Vec::new());
        }
        Err(error) => {
            return Err(anyhow::Error::new(error).context(format!(
                "cannot enumerate the micro instance registry in {}",
                instance_root(cfg).display()
            )));
        }
    };
    let mut names = Vec::new();
    for entry in entries {
        let path = entry.map_err(anyhow::Error::from)?.path();
        if path.join(INSTANCE_FILE).is_file()
            && let Some(name) = path.file_name()
        {
            names.push(name.to_string_lossy().to_string());
        }
    }
    names.sort();
    Ok(names)
}

fn registry_exists(cfg: &Config, name: &str) -> Result<bool> {
    validate_instance_name(name)?;
    Ok(instance_dir(cfg, name).join(INSTANCE_FILE).is_file())
}

/// Read the instance metadata (0600 `instance.conf`, written by `clone` /
/// `run_detached` / `set_resources`).
fn read_instance(cfg: &Config, name: &str) -> Result<BTreeMap<String, String>> {
    validate_instance_name(name)?;
    let path = instance_dir(cfg, name).join(INSTANCE_FILE);
    let src = fs::read_to_string(&path).with_context(|| {
        format!(
            "VM '{name}' is not a micro instance (missing {}); clone it first",
            path.display()
        )
    })?;
    Ok(crate::state::parse_conf(&src))
}

#[cfg(unix)]
fn instance_value<'a>(inst: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str> {
    inst.get(key)
        .map(String::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| anyhow!("micro instance metadata is missing {key}"))
}

/// Serialize instance metadata as KEY=value lines (sorted by key, matching
/// `State::write_conf`).
fn conf_text(kv: &BTreeMap<String, String>) -> String {
    let mut s = String::new();
    for (k, v) in kv {
        s.push_str(k);
        s.push('=');
        s.push_str(v);
        s.push('\n');
    }
    s
}

/// A private per-VM dir (0700 on Unix — the registry marker and the control
/// socket live here; the Windows state layer itself fails closed through
/// `fsx::windows`, so the plain mode-less creation there never runs in
/// production until that seam lands).
fn private_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .with_context(|| format!("cannot create the private dir {}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(path)
            .with_context(|| format!("cannot create the private dir {}", path.display()))?;
    }
    Ok(())
}

/// Map a finished vmicro invocation to an error string: the reserved
/// transport/tool exit codes (126..=130) get their named contract meanings,
/// everything else fails closed with the raw status + stderr.
fn micro_exit_error(operation: &str, status: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&status.stderr);
    let detail = stderr.trim();
    let meaning = match status.status.code() {
        Some(EXIT_PROTOCOL) => Some((EXIT_PROTOCOL, "frame/protocol violation")),
        Some(EXIT_DIAL) => Some((EXIT_DIAL, "dial/connect failure")),
        Some(EXIT_DEADLINE) => Some((EXIT_DEADLINE, "deadline timeout")),
        Some(EXIT_UNKNOWN_INSTANCE) => Some((EXIT_UNKNOWN_INSTANCE, "unknown instance")),
        Some(EXIT_CANCELLED) => Some((EXIT_CANCELLED, "cancelled")),
        _ => None,
    };
    match meaning {
        Some((code, meaning)) => format!(
            "{operation} failed ({code}: {meaning}): {detail} \
             (vmicro contract exit code {code}, see docs/micro/contract.md)"
        ),
        None => format!("{operation} failed ({}): {detail}", status.status),
    }
}

/// Parse the JSON record printed by `vmicro status`. The vmicro state value
/// maps directly into vmcrate's lifecycle vocabulary; other fields are
/// validated for the real record shape but are not consumed.
fn parse_status(out: &str, name: &str) -> Result<Option<String>> {
    let invalid = || anyhow!("unrecognized vmicro status for VM '{name}': {out}");
    let value: serde_json::Value = serde_json::from_str(out).map_err(|_| invalid())?;
    let record = value.as_object().ok_or_else(invalid)?;
    if !record.get("name").is_some_and(serde_json::Value::is_string)
        || !record
            .get("pid")
            .is_some_and(|pid| pid.is_number() || pid.is_null())
        || !record
            .get("image")
            .is_some_and(|image| image.is_string() || image.is_null())
    {
        return Err(invalid());
    }
    let state = record
        .get("state")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(invalid)?;
    match state {
        "running" | "stopped" | "unknown" => Ok(Some(state.to_string())),
        _ => Err(invalid()),
    }
}

/// Positive vCPU count for the spawn spec.
fn cpu_count(cpu: &str) -> Result<u32> {
    let parsed: u32 = cpu
        .trim()
        .parse()
        .map_err(|_| anyhow!("cpu '{cpu}': expected a positive integer (vCPU count)"))?;
    if parsed == 0 {
        bail!("cpu must be positive");
    }
    Ok(parsed)
}

/// MiB amount for the spawn spec.
fn memory_mib(memory: &str) -> Result<u64> {
    let mib: u64 = memory
        .trim()
        .parse()
        .map_err(|_| anyhow!("memory '{memory}': expected a positive integer (MiB)"))?;
    if mib == 0 {
        bail!("memory must be positive");
    }
    Ok(mib)
}

/// The JSON spawn spec (contract: JSON on stdin, never argv). Carries the
/// recorded image reference, the persisted resources and the per-VM control
/// socket endpoint (inside this VM's registry dir, so the socket follows the
/// layout vmcrate already manages).
#[cfg(unix)]
fn spawn_spec_json(
    inst: &BTreeMap<String, String>,
    name: &str,
    socket: &Path,
    overlay: &Path,
) -> Result<String> {
    let image = instance_value(inst, "IMAGE")?;
    let cpu: u32 = cpu_count(instance_value(inst, "CPU")?)?;
    let memory_mb = memory_mib(instance_value(inst, "MEMORY_MB")?)?;
    let mut spec = serde_json::json!({
        "name": name,
        "image": image,
        "cpu": cpu,
        "memory_mb": memory_mb,
        "vsock_socket": socket.to_string_lossy(),
        "vsock_port_id": 1024,
        "overlay": overlay.to_string_lossy(),
    });
    if let Some(delegation) = inst.get("DELEGATION") {
        let parsed: serde_json::Value =
            serde_json::from_str(delegation).context("invalid delegation metadata")?;
        spec["delegation"] = parsed;
    }
    Ok(spec.to_string())
}

pub(crate) fn set_delegation(
    cfg: &Config,
    name: &str,
    owner_run_id: &str,
    cmd: &[String],
) -> Result<()> {
    let mut inst = read_instance(cfg, name)?;
    let data = serde_json::json!({"owner_run_id": owner_run_id, "cmd": cmd});
    inst.insert("OWNER_RUN_ID".into(), owner_run_id.into());
    inst.insert("DELEGATION".into(), data.to_string());
    let path = instance_dir(cfg, name).join(INSTANCE_FILE);
    crate::fsx::write_atomic(&path, &conf_text(&inst), 0o600)
        .with_context(|| format!("cannot update {}", path.display()))
}

pub(crate) fn delegated_for_owner(cfg: &Config, owner: &str) -> Result<Vec<String>> {
    let mut matches = Vec::new();
    for name in registry_names(cfg)? {
        let inst = read_instance(cfg, &name)?;
        if inst.get("OWNER_RUN_ID").is_some_and(|v| v == owner) {
            matches.push(name);
        }
    }
    Ok(matches)
}

impl Backend for MicroBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Micro
    }

    /// Availability probe: the pinned `vmicro` binary must exist (PATH or
    /// explicit path via the `MICRO_BIN` config key). vmicro itself decides
    /// its runtime capabilities per host — everything beyond binary presence
    /// is its contract, not ours.
    fn require(&self, cfg: &Config) -> Result<()> {
        if which(&cfg.micro_bin).is_none() {
            bail!(
                "vmicro binary not found ('{}') — the micro backend shells out to the pinned \
                 vmicro binary (docs/micro/contract.md); install it or set the MICRO_BIN \
                 config key (env: VMCRATE_MICRO_BIN)",
                cfg.micro_bin
            );
        }
        Ok(())
    }

    /// `vmicro --version` passthrough (`vmicro <semver> sha256-<hex>`), or
    /// "ok" when the output cannot be read — tart/vetu parity.
    fn version(&self, cfg: &Config) -> String {
        vmicro_command(cfg)
            .arg("--version")
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "ok".to_string())
    }

    /// The vmcrate-managed registry: one name per instance dir. VMs vmicro
    /// runs outside this registry never leak into the listing.
    fn list(&self, cfg: &Config) -> Result<Vec<String>> {
        registry_names(cfg)
    }

    fn exists(&self, cfg: &Config, name: &str) -> Result<bool> {
        registry_exists(cfg, name)
    }

    /// Honest status from the registry + `vmicro status` (best effort).
    fn state(&self, cfg: &Config, name: &str) -> Option<String> {
        self.state_checked(cfg, name).ok().flatten()
    }

    fn state_checked(&self, cfg: &Config, name: &str) -> Result<Option<String>> {
        self.state_checked_timeout(cfg, name, QUERY_TIMEOUT)
    }

    fn state_checked_timeout(
        &self,
        cfg: &Config,
        name: &str,
        timeout: Duration,
    ) -> Result<Option<String>> {
        if !registry_exists(cfg, name)? {
            return Ok(None);
        }
        let out = super::run_bounded(
            vmicro_command(cfg).args(["status", "--name", name]),
            timeout,
            "vmicro status",
        )?;
        if !out.status.success() {
            // The contract's `129` (unknown instance) means vmicro holds no
            // state for this VM: combined with our registry marker that
            // reads as "never spawned / state released" — definitively not
            // running, i.e. stopped (the same reading as a `stop` that
            // answers 129). Every other failure keeps the checked path loud.
            if out.status.code() == Some(EXIT_UNKNOWN_INSTANCE) {
                return Ok(Some("stopped".to_string()));
            }
            bail!(
                "{}",
                micro_exit_error(&format!("vmicro status for VM '{name}'"), &out)
            );
        }
        parse_status(&String::from_utf8_lossy(&out.stdout), name)
    }

    fn running(&self, cfg: &Config, name: &str) -> bool {
        self.state(cfg, name).as_deref() == Some("running")
    }

    /// Headless and NIC-less by contract: the micro backend is
    /// control-channel transport only. The Option-shaped half of the
    /// contract; the explicit error lives in [`require_running`].
    fn ip(&self, _cfg: &Config, _name: &str) -> Option<String> {
        None
    }

    fn require_running(&self, cfg: &Config, name: &str) -> Result<String> {
        if self.state_checked(cfg, name)?.as_deref() != Some("running") {
            bail!("VM '{name}' is not running. Try: vmcrate start {name}");
        }
        bail!(
            "micro backend uses control-channel transport only (no guest IP): \
             exec/files/secrets travel over the vmicro serial control channel, not SSH/IP"
        )
    }

    /// vmicro owns image management: a local path needs no download (it is
    /// already the input vmicro consumes); remote/OCI references fail closed
    /// — downloading them is vmicro's job, not this adapter's.
    fn pull(&self, _cfg: &Config, image: &str) -> Result<()> {
        let path = Path::new(image);
        if path.is_file() || path.is_dir() {
            return Ok(());
        }
        bail!(
            "image fetches are managed by vmicro: pass a local image path (an existing file \
             or directory); '{image}' is not one and the micro adapter downloads nothing"
        )
    }

    /// Record the image reference (no copy-on-write at adapter level —
    /// vmicro owns the disks and materializes the image at spawn). The
    /// registry marker carries the reference plus the persisted resources;
    /// a local-path reference must already exist, a bare name is recorded
    /// as vmicro-managed (spawn fails closed if vmicro cannot resolve it).
    fn clone(&self, cfg: &Config, image: &str, name: &str) -> Result<()> {
        validate_instance_name(name)?;
        if registry_exists(cfg, name)? {
            bail!("micro instance '{name}' already exists");
        }
        let path = Path::new(image);
        if !path.is_file() && !path.is_dir() && (image.contains('/') || image.contains('\\')) {
            bail!(
                "'{image}' looks like a path but does not exist — pass an existing local \
                 image path (image fetches are managed by vmicro)"
            );
        }
        if path.is_dir() {
            for required in ["vmlinux", "rootfs.ext4"] {
                if !path.join(required).is_file() {
                    bail!(
                        "micro image directory '{}' is missing required file '{required}'",
                        path.display()
                    );
                }
            }
        }
        // resources are validated here so a bad config fails at clone time,
        // not on the first start
        cpu_count(&cfg.default_cpu)?;
        memory_mib(&cfg.default_memory_mb)?;
        let dir = instance_dir(cfg, name);
        private_dir(&dir)?;
        let mut inst = BTreeMap::new();
        inst.insert("IMAGE".to_string(), image.to_string());
        inst.insert("BINARY".to_string(), cfg.micro_bin.clone());
        inst.insert("CPU".to_string(), cfg.default_cpu.trim().to_string());
        inst.insert(
            "MEMORY_MB".to_string(),
            cfg.default_memory_mb.trim().to_string(),
        );
        let marker = dir.join(INSTANCE_FILE);
        crate::fsx::write_atomic(&marker, &conf_text(&inst), 0o600)
            .with_context(|| format!("cannot write {}", marker.display()))?;
        Ok(())
    }

    /// Persist CPU/memory for the next spawn (the spec is rebuilt from the
    /// instance metadata on every start) — the vmicro surface has no live
    /// resource mutation.
    fn set_resources(&self, cfg: &Config, name: &str, cpu: &str, memory: &str) -> Result<()> {
        let cpu = cpu_count(cpu)?;
        let memory_mb = memory_mib(memory)?;
        let mut inst = read_instance(cfg, name)?;
        inst.insert("CPU".to_string(), cpu.to_string());
        inst.insert("MEMORY_MB".to_string(), memory_mb.to_string());
        let path = instance_dir(cfg, name).join(INSTANCE_FILE);
        crate::fsx::write_atomic(&path, &conf_text(&inst), 0o600)
            .with_context(|| format!("cannot update {}", path.display()))?;
        Ok(())
    }

    /// vmicro owns the disk layer: there is no adapter-level disk to resize.
    /// `create` surfaces this as a warning (the honest state: the recorded
    /// DISK_GB wish is vmicro's business at spawn time).
    fn set_disk_size(&self, _cfg: &Config, name: &str, _disk_gb: &str) -> Result<()> {
        bail!(
            "disk resizing is not available for micro instance '{name}': vmicro owns the \
             disk layer (create the instance and let vmicro materialize the disk)"
        )
    }

    /// Best-effort `vmicro stop` (quiet — errors are not command failures).
    fn stop(&self, cfg: &Config, name: &str) {
        let _ = super::run_bounded(
            vmicro_command(cfg).args(["stop", "--name", name]),
            QUERY_TIMEOUT,
            "vmicro stop",
        );
    }

    /// Checked `vmicro stop` inside the caller's lifecycle deadline.
    /// Idempotent per contract: stop on a stopped/unknown VM succeeds.
    fn stop_checked(&self, cfg: &Config, name: &str, timeout: Duration) -> Result<()> {
        let out = super::run_bounded(
            vmicro_command(cfg).args(["stop", "--name", name]),
            timeout,
            "vmicro stop",
        )?;
        if !out.status.success() && out.status.code() != Some(EXIT_UNKNOWN_INSTANCE) {
            bail!(
                "{}",
                micro_exit_error(&format!("vmicro stop for VM '{name}'"), &out)
            );
        }
        Ok(())
    }

    /// Best-effort delete: stop, then remove the whole instance dir (the
    /// registry marker dies with it — vmicro's own per-VM state release was
    /// `stop`'s job).
    fn delete(&self, cfg: &Config, name: &str) {
        if validate_instance_name(name).is_err() {
            return;
        }
        self.stop(cfg, name);
        let _ = fs::remove_dir_all(instance_dir(cfg, name));
    }

    fn delete_checked_timeout(&self, cfg: &Config, name: &str, timeout: Duration) -> Result<()> {
        validate_instance_name(name)?;
        self.stop_checked(cfg, name, timeout)?;
        let dir = instance_dir(cfg, name);
        fs::remove_dir_all(&dir)
            .with_context(|| format!("cannot remove the micro instance dir {}", dir.display()))?;
        if dir.exists() {
            bail!(
                "the micro instance dir {} still exists after delete",
                dir.display()
            );
        }
        Ok(())
    }

    /// Detached start: `vmicro spawn` with the JSON spec on
    /// stdin, own process group (terminal signals cannot reach it),
    /// stdout/stderr into the log file. The parent never waits on a healthy
    /// child — but it watches for an early exit ([`SPAWN_EXIT_PATIENCE`]) so
    /// a vmicro that dies immediately (rejected spec, unknown image) fails
    /// the start closed instead of returning a pid for a dead process.
    //
    // Detachment relies on Unix process groups; non-Unix hosts fail closed
    // instead of running unattached-to-any-group children (house pattern of
    // the vetu adapter) until a vmicro release pins a Windows detachment
    // story.
    #[cfg(unix)]
    fn run_detached(&self, cfg: &Config, args: &[String], log_file: &Path) -> Result<u32> {
        use std::os::unix::process::CommandExt;
        let name = args
            .last()
            .map(String::as_str)
            .ok_or_else(|| anyhow!("run args must end with the VM name"))?;
        validate_instance_name(name)?;
        if !registry_exists(cfg, name)? {
            bail!("VM '{name}' is not a micro instance (missing {INSTANCE_FILE}); clone it first");
        }
        if self.state_checked(cfg, name)?.as_deref() == Some("running") {
            bail!("VM '{name}' is already running");
        }
        let inst = read_instance(cfg, name)?;
        let dir = instance_dir(cfg, name);
        let socket = dir.join(SOCKET_NAME);
        let overlay = dir.join("overlay.img");
        let spec = spawn_spec_json(&inst, name, &socket, &overlay)?;
        let log = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(log_file)
            .with_context(|| format!("cannot open the log file {}", log_file.display()))?;
        let stderr = log.try_clone().context("failed to clone the log handle")?;
        let mut child = vmicro_command(cfg)
            .arg("spawn")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::from(log))
            .stderr(std::process::Stdio::from(stderr))
            .process_group(0)
            .spawn()
            .with_context(|| format!("failed to spawn {} spawn", cfg.micro_bin))?;
        // the spec travels on stdin (never argv) — write, then drop so the
        // child sees EOF; a small spec never blocks on the pipe buffer
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(spec.as_bytes())
                .context("failed to write the vmicro spawn spec")?;
        }
        let pid = child.id();
        // early-exit watch: a broken spawn dies within milliseconds
        let deadline = std::time::Instant::now() + SPAWN_EXIT_PATIENCE;
        while std::time::Instant::now() < deadline {
            match child.try_wait() {
                Ok(Some(status)) => {
                    if !status.success() {
                        let tail = fs::read_to_string(log_file).unwrap_or_default();
                        let tail: String = tail
                            .lines()
                            .rev()
                            .take(5)
                            .collect::<Vec<_>>()
                            .into_iter()
                            .rev()
                            .collect::<Vec<_>>()
                            .join("\n");
                        bail!(
                            "{} spawn for VM '{name}' exited early ({}): {}",
                            cfg.micro_bin,
                            status,
                            tail.trim()
                        );
                    }
                    // exited 0 within the window: spawn reported success and
                    // vmicro owns the VM now — liveness is `vmicro status`
                    break;
                }
                Ok(None) => std::thread::sleep(SPAWN_POLL),
                Err(error) => return Err(anyhow!("cannot wait for vmicro spawn: {error}")),
            }
        }
        // deliberately drop the still-running child handle: the CLI parent
        // exits right after the spawn and the child (own process group)
        // re-parents on exit — no zombie, same contract as the vetu path.
        // The recorded PID is bookkeeping only; liveness is `vmicro status`.
        let mut inst = inst;
        inst.insert("PID".to_string(), pid.to_string());
        inst.insert("BINARY".to_string(), cfg.micro_bin.clone());
        let marker = instance_dir(cfg, name).join(INSTANCE_FILE);
        crate::fsx::write_atomic(&marker, &conf_text(&inst), 0o600)
            .with_context(|| format!("cannot update {}", marker.display()))?;
        Ok(pid)
    }

    #[cfg(not(unix))]
    fn run_detached(&self, cfg: &Config, _args: &[String], _log_file: &Path) -> Result<u32> {
        bail!(
            "detached `{}` spawns require Unix process groups; \
             Windows hosts are not supported yet",
            cfg.micro_bin
        )
    }

    /// `vmicro spawn` cmdline probe. A microVM has no graphics windows —
    /// the only possible mode is headless.
    fn run_mode_from_ps(&self, ps: &[String], _name: &str) -> Option<RunMode> {
        ps.iter()
            .any(|line| line.contains("vmicro spawn"))
            .then_some(RunMode::Headless)
    }

    /// Pure assembly of the run arguments: the name only. The JSON spawn
    /// spec is assembled inside `run_detached` from the instance metadata
    /// (image, resources, socket endpoint). Graphics/mounts/Rosetta are
    /// refused by the api capability policy before this is called.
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

    /// The `vmicro spawn …` line exactly as it will be executed (`up`
    /// echoes it).
    fn describe_run(&self, cfg: &Config, args: &[String]) -> String {
        let name = args.last().map(String::as_str).unwrap_or_default();
        format!(
            "{} spawn (JSON spawn spec on stdin; VM name: {name})",
            cfg.micro_bin
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instance_name_validation_rejects_path_components() {
        for bad in ["", ".", "..", "a/b", "a\\b", "a\0b"] {
            assert!(
                validate_instance_name(bad).is_err(),
                "'{bad}' must be rejected"
            );
        }
        for good in ["sandbox-dev", "vm_1", "x.y"] {
            assert!(
                validate_instance_name(good).is_ok(),
                "'{good}' must be accepted"
            );
        }
    }

    /// vmicro's status JSON shape maps its three supported states directly;
    /// malformed records and unrecognized states fail closed with the
    /// original JSON included in the error.
    #[test]
    fn status_parser_maps_actual_json_records() {
        let record = |state: &str| {
            format!(
                r#"{{"image":"/Users/example/overlay.img","name":"sandbox-beta-micro3","pid":43308,"state":"{state}"}}"#
            )
        };
        assert_eq!(
            parse_status(&record("running"), "vm").unwrap().as_deref(),
            Some("running")
        );
        assert_eq!(
            parse_status(&record("stopped"), "vm").unwrap().as_deref(),
            Some("stopped")
        );
        assert_eq!(
            parse_status(&record("unknown"), "vm").unwrap().as_deref(),
            Some("unknown")
        );
        assert_eq!(
            parse_status(
                r#"{"image":null,"name":"vm","pid":null,"state":"stopped"}"#,
                "vm"
            )
            .unwrap()
            .as_deref(),
            Some("stopped")
        );
        assert_eq!(
            parse_status(
                r#"{"image":"/resolved/overlay.img","name":"vm","pid":null,"state":"running"}"#,
                "vm"
            )
            .unwrap()
            .as_deref(),
            Some("running")
        );
        let bad = r#"{"image":"/Users/example/overlay.img","name":"sandbox-beta-micro3","pid":43308,"state":"booting"}"#;
        let err = parse_status(bad, "sandbox-beta-micro3")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("unrecognized vmicro status for VM 'sandbox-beta-micro3'"),
            "{err}"
        );
        assert!(err.contains(bad), "{err}");
        for bad in [
            "",
            "[]",
            r#"{"name":"vm","state":"running"}"#,
            r#"{"name":"vm","pid":"43308","image":null,"state":"running"}"#,
        ] {
            let err = parse_status(bad, "vm").unwrap_err().to_string();
            assert!(
                err.contains(bad),
                "raw JSON/output missing from error: {err}"
            );
        }
    }

    /// The spawn spec carries the contract fields (JSON on stdin, never
    /// argv): name, image, resources, vsock endpoint, and overlay.
    #[cfg(unix)]
    #[test]
    fn spawn_spec_carries_the_contract_fields() {
        let mut inst = BTreeMap::new();
        inst.insert("IMAGE".to_string(), "/images/base.img".to_string());
        inst.insert("CPU".to_string(), "2".to_string());
        inst.insert("MEMORY_MB".to_string(), "1024".to_string());
        let spec = spawn_spec_json(
            &inst,
            "sandbox-dev",
            Path::new("/s/micro/sandbox-dev/rpc.sock"),
            Path::new("/s/micro/sandbox-dev/overlay.img"),
        )
        .unwrap();
        let value: serde_json::Value = serde_json::from_str(&spec).unwrap();
        assert_eq!(value["name"], "sandbox-dev");
        assert_eq!(value["image"], "/images/base.img");
        assert_eq!(value["cpu"], 2);
        assert_eq!(value["memory_mb"], 1024);
        assert_eq!(value["vsock_socket"], "/s/micro/sandbox-dev/rpc.sock");
        assert_eq!(value["vsock_port_id"], 1024);
        assert_eq!(value["overlay"], "/s/micro/sandbox-dev/overlay.img");
        assert!(value.get("socket").is_none());
        assert!(value.get("kernel").is_none());
        assert!(value.get("rootfs").is_none());
        // numeric resources must be JSON numbers, not strings
        assert!(value["cpu"].is_number() && value["memory_mb"].is_number());
    }

    #[cfg(unix)]
    #[test]
    fn spawn_spec_fails_closed_on_bad_metadata() {
        let mut inst = BTreeMap::new();
        inst.insert("IMAGE".to_string(), "img".to_string());
        inst.insert("CPU".to_string(), "0".to_string());
        inst.insert("MEMORY_MB".to_string(), "1024".to_string());
        let err = spawn_spec_json(&inst, "vm", Path::new("/sock"), Path::new("/overlay"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("cpu must be positive"), "{err}");
        inst.insert("CPU".to_string(), "2".to_string());
        inst.insert("MEMORY_MB".to_string(), "big".to_string());
        let err = spawn_spec_json(&inst, "vm", Path::new("/sock"), Path::new("/overlay"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("expected a positive integer (MiB)"), "{err}");
        // missing IMAGE key
        inst.remove("IMAGE");
        inst.insert("MEMORY_MB".to_string(), "1024".to_string());
        let err = spawn_spec_json(&inst, "vm", Path::new("/sock"), Path::new("/overlay"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("missing IMAGE"), "{err}");
    }

    /// The reserved vmicro exit codes map to their named contract meanings.
    // spawns the POSIX shim; windows runners have sh.exe but the shim's POSIX internals block
    #[cfg(unix)]
    #[test]
    fn exit_code_mapping_names_the_contract_errors() {
        let failure = |code: i32| {
            let mut cmd = Command::new("sh");
            cmd.arg("-c")
                .arg(format!("echo bad-thing-happened >&2; exit {code}"));
            let out =
                super::super::run_bounded(&mut cmd, Duration::from_secs(10), "probe").unwrap();
            assert_eq!(out.status.code(), Some(code));
            micro_exit_error("vmicro status for VM 'vm'", &out)
        };
        let err = failure(EXIT_PROTOCOL);
        assert!(err.contains("protocol violation"), "{err}");
        assert!(err.contains("docs/micro/contract.md"), "{err}");
        assert!(err.contains("bad-thing-happened"), "{err}");
        let err = failure(EXIT_DIAL);
        assert!(err.contains("dial/connect failure"), "{err}");
        let err = failure(EXIT_DEADLINE);
        assert!(err.contains("deadline timeout"), "{err}");
        let err = failure(EXIT_UNKNOWN_INSTANCE);
        assert!(err.contains("unknown instance"), "{err}");
        let err = failure(EXIT_CANCELLED);
        assert!(err.contains("cancelled"), "{err}");
        // unmapped codes carry the raw status and the stderr detail
        let err = failure(3);
        assert!(err.contains("exit status: 3"), "{err}");
        assert!(err.contains("bad-thing-happened"), "{err}");
    }

    #[test]
    fn resource_values_are_validated_before_any_spawn() {
        assert_eq!(cpu_count(" 4 ").unwrap(), 4);
        assert!(cpu_count("0").is_err());
        assert!(cpu_count("x").is_err());
        assert!(cpu_count("4.5").is_err());
        assert_eq!(memory_mib("1024").unwrap(), 1024);
        assert!(memory_mib("0").is_err());
        assert!(memory_mib("-5").is_err());
    }

    #[test]
    fn run_mode_is_always_headless() {
        let backend = MicroBackend;
        // The name is supplied inside stdin JSON, so process listings only show spawn.
        let ps = vec![
            "tmux client".to_string(),
            "/opt/bin/vmicro spawn".to_string(),
        ];
        assert_eq!(
            backend.run_mode_from_ps(&ps, "sandbox-dev"),
            Some(RunMode::Headless)
        );
        assert_eq!(
            backend.run_mode_from_ps(&ps, "other-vm"),
            Some(RunMode::Headless)
        );
    }

    #[test]
    fn run_args_carry_only_the_name() {
        // the spec is assembled inside run_detached; graphics/mounts/rosetta
        // are refused in the api capability policy — the run args are the
        // bare name
        let m = crate::state::Mount {
            host: "/h".into(),
            alias: "a".into(),
            flags: "ro".into(),
        };
        let args =
            MicroBackend.build_run_args(true, "linux", "yes", &[m], std::path::Path::new("/sync"));
        assert!(args.is_empty(), "{args:?}");
    }

    fn test_cfg() -> Config {
        Config {
            tart_bin: "tart".into(),
            vetu_bin: "vetu".into(),
            micro_bin: "vmicro".into(),
            hyperv_powershell: String::new(),
            hyperv_vmconnect: String::new(),
            backend: BackendKind::Micro,
            locale: crate::i18n::Locale::default(),
            vm_name_prefix: "sandbox-".into(),
            image_macos: String::new(),
            image_linux: String::new(),
            default_os: "linux".into(),
            default_ssh_user: String::new(),
            default_ssh_password: String::new(),
            default_cpu: "2".into(),
            default_memory_mb: "1024".into(),
            default_disk_gb: "8".into(),
            allowed_mount_roots_raw: String::new(),
            allowed_mount_roots: vec![],
            ip_wait_seconds: 180,
            secret_patterns: vec![],
            secret_policy: crate::config::SecretPolicy::Deny,
            secret_scan_depth: 4,
            ssh_config_sync: false,
            state_dir: PathBuf::new(),
            oauth_raw: std::collections::BTreeMap::new(),
        }
    }

    #[test]
    fn describe_run_names_the_real_spawn_line() {
        let cfg = test_cfg();
        assert_eq!(
            MicroBackend.describe_run(&cfg, &["sandbox-dev".to_string()]),
            "vmicro spawn (JSON spawn spec on stdin; VM name: sandbox-dev)"
        );
    }

    #[test]
    fn kind_is_micro() {
        assert_eq!(MicroBackend.kind(), BackendKind::Micro);
    }
}

/// The vmicro shim suite: a fake `vmicro` that logs every invocation (argv,
/// one line per call, plus the spawn spec it received on stdin) and models
/// the contract surface with per-VM state files and **file-based** failure
/// modes (`<fake>/mode-exit`, `mode-spawn-exit`, `mode-status-exit`,
/// `mode-stop-exit` holding an exit code). File modes instead of `FAKE_*`
/// env vars: these tests run in the shared lib test process, and file modes
/// need no process-global env serialization (the hyperv shim tests pay for
/// that with the `ENV_LOCK` machinery). Unix-only (the fake is a bash
/// script); on Windows CI only the pure parser tests above run.
#[cfg(all(test, unix))]
mod shim_tests {
    use super::*;
    use crate::testutil::TempDir;
    use std::os::unix::fs::PermissionsExt;

    fn tmpdir(tag: &str) -> TempDir {
        TempDir::new(&std::env::temp_dir(), tag)
    }

    /// A Config with a fresh state dir and the shim as the pinned binary.
    fn new_cfg(dir: &TempDir) -> Config {
        let mut cfg = Config {
            tart_bin: "tart".into(),
            vetu_bin: "vetu".into(),
            micro_bin: String::new(),
            hyperv_powershell: String::new(),
            hyperv_vmconnect: String::new(),
            backend: BackendKind::Micro,
            locale: crate::i18n::Locale::default(),
            vm_name_prefix: "sandbox-".into(),
            image_macos: String::new(),
            image_linux: String::new(),
            default_os: "linux".into(),
            default_ssh_user: String::new(),
            default_ssh_password: String::new(),
            default_cpu: "2".into(),
            default_memory_mb: "1024".into(),
            default_disk_gb: "8".into(),
            allowed_mount_roots_raw: String::new(),
            allowed_mount_roots: vec![],
            ip_wait_seconds: 180,
            secret_patterns: vec![],
            secret_policy: crate::config::SecretPolicy::Deny,
            secret_scan_depth: 4,
            ssh_config_sync: false,
            state_dir: dir.path().join("state"),
            oauth_raw: std::collections::BTreeMap::new(),
        };
        cfg.micro_bin = shim_path(dir).to_string_lossy().into_owned();
        cfg
    }

    fn shim_path(dir: &TempDir) -> PathBuf {
        dir.path().join("vmicro")
    }

    /// The fake vmicro: logs argv into `<fake>/vmicro-calls.log`, keeps the
    /// VM state in `<fake>/state.<name>` files, dumps the spawn stdin spec
    /// into `<fake>/spawn-spec.json`, and honors the file-based failure
    /// modes described in the module header. An unknown verb exits 2 (the
    /// placeholder exit code of the unimplemented contract verbs).
    fn write_shim(dir: &TempDir) -> PathBuf {
        let fake = dir.path().join("fake");
        fs::create_dir_all(&fake).unwrap();
        let fake_display = fake.to_string_lossy();
        let shim = format!(
            r#"#!/bin/bash
FAKE="{fake_display}"
LOG="$FAKE/vmicro-calls.log"
printf '%s\n' "$*" >> "$LOG"
printf '%s\n' "$VMICRO_STATE_DIR" >> "$FAKE/state-dirs.log"
cmd="$1"; shift
name=""; prev=""
for a in "$@"; do
  if [ "$prev" = "--name" ]; then name="$a"; fi
  prev="$a"
done
if [ -f "$FAKE/mode-exit" ]; then
  echo "fake vmicro failure" >&2
  exit "$(cat "$FAKE/mode-exit")"
fi
case "$cmd" in
  --version|-V) echo "vmicro 0.1.0-fake sha256-0123abcd"; exit 0 ;;
  spawn)
    spec=$(cat)
    printf '%s\n' "$spec" > "$FAKE/spawn-spec.json"
    name=$(printf '%s' "$spec" | sed -n 's/.*"name":"\([^"]*\)".*/\1/p')
    if [ -f "$FAKE/mode-spawn-exit" ]; then
      echo "fake vmicro spawn failure" >&2
      exit "$(cat "$FAKE/mode-spawn-exit")"
    fi
    echo running > "$FAKE/state.$name"
    exit 0 ;;
  status)
    if [ -f "$FAKE/mode-status-exit" ]; then
      echo "fake vmicro status failure" >&2
      exit "$(cat "$FAKE/mode-status-exit")"
    fi
    if [ -f "$FAKE/state.$name" ]; then
      state=$(cat "$FAKE/state.$name")
      printf '{{"image":"%s/overlay.img","name":"%s","pid":43308,"state":"%s"}}\n' "$FAKE" "$name" "$state"
      exit 0
    fi
    echo "fake vmicro: unknown instance: $name" >&2
    exit 129 ;;
  stop)
    if [ -f "$FAKE/mode-stop-exit" ]; then
      echo "fake vmicro stop failure" >&2
      exit "$(cat "$FAKE/mode-stop-exit")"
    fi
    rm -f "$FAKE/state.$name"
    exit 0 ;;
esac
echo "fake vmicro: unknown verb: $cmd" >&2
exit 2
"#
        );
        let bin = shim_path(dir);
        fs::write(&bin, shim).unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        bin
    }

    fn fake_dir(dir: &TempDir) -> PathBuf {
        dir.path().join("fake")
    }

    fn calls_log(dir: &TempDir) -> String {
        fs::read_to_string(fake_dir(dir).join("vmicro-calls.log")).unwrap_or_default()
    }

    fn set_mode(dir: &TempDir, mode: &str, code: &str) {
        fs::write(fake_dir(dir).join(mode), code).unwrap();
    }

    fn clear_mode(dir: &TempDir, mode: &str) {
        let _ = fs::remove_file(fake_dir(dir).join(mode));
    }

    fn spawn_spec(dir: &TempDir) -> serde_json::Value {
        let raw = fs::read_to_string(fake_dir(dir).join("spawn-spec.json")).unwrap();
        serde_json::from_str(&raw).unwrap()
    }

    fn local_image(dir: &TempDir) -> PathBuf {
        let image = dir.path().join("base.img");
        fs::create_dir_all(&image).unwrap();
        fs::write(image.join("vmlinux"), b"KERNEL").unwrap();
        fs::write(image.join("rootfs.ext4"), b"ROOTFS").unwrap();
        image
    }

    #[test]
    fn require_probes_the_pinned_binary_and_version_passes_through() {
        let dir = tmpdir("micro-require");
        write_shim(&dir);
        let mut cfg = new_cfg(&dir);
        let backend = &MICRO;

        // a missing binary fails closed with the config-key pointer
        cfg.micro_bin = dir
            .path()
            .join("no-such-vmicro")
            .to_string_lossy()
            .into_owned();
        let err = backend.require(&cfg).unwrap_err().to_string();
        assert!(err.contains("vmicro binary not found"), "{err}");
        assert!(err.contains("MICRO_BIN"), "{err}");
        assert!(err.contains("VMCRATE_MICRO_BIN"), "{err}");

        // the shim passes the probe; version is a passthrough
        cfg.micro_bin = shim_path(&dir).to_string_lossy().into_owned();
        backend.require(&cfg).unwrap();
        assert_eq!(backend.version(&cfg), "vmicro 0.1.0-fake sha256-0123abcd");
    }

    #[test]
    fn clone_records_the_image_reference_and_the_registry_sees_it() {
        let dir = tmpdir("micro-clone");
        write_shim(&dir);
        let cfg = new_cfg(&dir);
        let backend = &MICRO;
        let image = local_image(&dir);

        backend
            .clone(&cfg, image.to_str().unwrap(), "vm-a")
            .unwrap();

        // the registry marker records the layout (no CoW: no disk copies)
        let inst = read_instance(&cfg, "vm-a").unwrap();
        assert_eq!(inst["IMAGE"], image.to_string_lossy());
        assert_eq!(inst["CPU"], "2");
        assert_eq!(inst["MEMORY_MB"], "1024");
        assert_eq!(inst["BINARY"], cfg.micro_bin);
        assert!(!inst.contains_key("PID"));

        // the registry sees the VM; vmicro reports it stopped via the shim
        assert_eq!(backend.list(&cfg).unwrap(), ["vm-a"]);
        assert!(backend.exists(&cfg, "vm-a").unwrap());
        assert!(!backend.exists(&cfg, "vm-b").unwrap());
        assert_eq!(
            backend.state_checked(&cfg, "vm-a").unwrap().as_deref(),
            Some("stopped")
        );
        // registry-less VMs are absent without a vmicro invocation
        assert_eq!(backend.state_checked(&cfg, "vm-b").unwrap(), None);
        assert!(
            !calls_log(&dir).contains("status --name vm-b"),
            "the registry gate must not query vmicro for ghosts: {}",
            calls_log(&dir)
        );

        // cloning over an existing name fails closed
        let err = backend
            .clone(&cfg, image.to_str().unwrap(), "vm-a")
            .unwrap_err()
            .to_string();
        assert!(err.contains("already exists"), "{err}");

        // unsafe names never reach the registry
        for bad in ["../escape", "a/b", ""] {
            let err = backend
                .clone(&cfg, image.to_str().unwrap(), bad)
                .unwrap_err()
                .to_string();
            assert!(err.contains("not a safe micro instance name"), "{err}");
        }

        // a path-shaped reference that does not exist fails closed
        let err = backend
            .clone(&cfg, "/no/such/image.img", "vm-x")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("looks like a path but does not exist"),
            "{err}"
        );
        assert!(!backend.exists(&cfg, "vm-x").unwrap());

        let incomplete = dir.path().join("incomplete-image");
        fs::create_dir_all(&incomplete).unwrap();
        fs::write(incomplete.join("vmlinux"), b"KERNEL").unwrap();
        let err = backend
            .clone(&cfg, incomplete.to_str().unwrap(), "vm-incomplete")
            .unwrap_err()
            .to_string();
        assert!(err.contains("rootfs.ext4"), "{err}");
        assert!(!backend.exists(&cfg, "vm-incomplete").unwrap());
    }

    #[test]
    fn pull_takes_local_paths_and_refuses_remote_refs() {
        let dir = tmpdir("micro-pull");
        write_shim(&dir);
        let cfg = new_cfg(&dir);
        let backend = &MICRO;
        let image = local_image(&dir);

        // a local file needs no download
        backend.pull(&cfg, image.to_str().unwrap()).unwrap();
        // a local directory likewise
        backend.pull(&cfg, dir.path().to_str().unwrap()).unwrap();

        // remote/OCI references are vmicro's business — fail closed
        for remote in ["ghcr.io/x/img:latest", "https://example.com/img"] {
            let err = backend.pull(&cfg, remote).unwrap_err().to_string();
            assert!(err.contains("managed by vmicro"), "{remote}: {err}");
            assert!(err.contains("pass a local image path"), "{remote}: {err}");
        }
    }

    #[test]
    fn spawn_lifecycle_runs_the_pinned_argv_with_the_json_stdin_spec() {
        let dir = tmpdir("micro-spawn");
        write_shim(&dir);
        let cfg = new_cfg(&dir);
        let backend = &MICRO;
        let image = local_image(&dir);
        let name = "vm-live";

        backend.clone(&cfg, image.to_str().unwrap(), name).unwrap();
        backend.set_resources(&cfg, name, "3", "2048").unwrap();

        // run args carry only the name; the spec is assembled inside
        let args = vec![name.to_string()];
        let pid = backend
            .run_detached(&cfg, &args, &dir.path().join("vm-live.log"))
            .unwrap();
        assert!(pid > 0);

        // the shim received the pinned argv and the JSON spec on stdin
        let log = calls_log(&dir);
        assert!(log.lines().any(|line| line == "spawn"), "{log}");
        assert!(
            !log.lines()
                .find(|line| line.starts_with("spawn"))
                .unwrap()
                .contains("--name"),
            "spawn argv must contain no flags: {log}"
        );
        let expected_state_dir = instance_root(&cfg).to_string_lossy().into_owned();
        let state_dirs = fs::read_to_string(fake_dir(&dir).join("state-dirs.log")).unwrap();
        assert!(state_dirs.lines().all(|line| line == expected_state_dir));
        let spec = spawn_spec(&dir);
        assert_eq!(spec["name"], name);
        assert_eq!(spec["image"], image.to_string_lossy().into_owned());
        assert_eq!(spec["cpu"], 3);
        assert_eq!(spec["memory_mb"], 2048);
        assert_eq!(
            spec["vsock_socket"],
            instance_dir(&cfg, name)
                .join(SOCKET_NAME)
                .to_string_lossy()
                .into_owned()
        );
        assert_eq!(spec["vsock_port_id"], 1024);
        assert_eq!(
            spec["overlay"],
            instance_dir(&cfg, name)
                .join("overlay.img")
                .to_string_lossy()
                .into_owned()
        );
        assert!(spec.get("socket").is_none());
        assert!(spec.get("kernel").is_none());
        assert!(spec.get("rootfs").is_none());

        // the registry recorded the pid and the binary actually used
        let inst = read_instance(&cfg, name).unwrap();
        assert_eq!(inst["PID"], pid.to_string());
        assert_eq!(inst["BINARY"], cfg.micro_bin);

        // the shim flipped the state: running, then stop returns to stopped
        assert_eq!(
            backend.state_checked(&cfg, name).unwrap().as_deref(),
            Some("running")
        );
        assert!(backend.running(&cfg, name));
        backend
            .stop_checked(&cfg, name, Duration::from_secs(5))
            .unwrap();
        assert_eq!(
            backend.state_checked(&cfg, name).unwrap().as_deref(),
            Some("stopped")
        );
        assert!(calls_log(&dir).contains(&format!("stop --name {name}")));
    }

    #[test]
    fn spawn_fails_closed_on_ghosts_duplicates_and_early_exits() {
        let dir = tmpdir("micro-spawn-fail");
        write_shim(&dir);
        let cfg = new_cfg(&dir);
        let backend = &MICRO;
        let image = local_image(&dir);
        let name = "vm-guard";

        // a ghost name (no registry marker) never spawns
        let err = backend
            .run_detached(&cfg, &[name.to_string()], &dir.path().join("g.log"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("not a micro instance"), "{err}");
        assert!(!calls_log(&dir).contains("spawn"));

        backend.clone(&cfg, image.to_str().unwrap(), name).unwrap();

        // a spawn that exits nonzero within the patience window fails the
        // start closed (the shim writes the state only on success)
        set_mode(&dir, "mode-spawn-exit", "3");
        let err = backend
            .run_detached(&cfg, &[name.to_string()], &dir.path().join("f.log"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("exited early"), "{err}");
        clear_mode(&dir, "mode-spawn-exit");
        // the failed spawn never reached vmicro's state: status answers 129
        // (unknown instance), which our registry marker maps to "stopped" —
        // definitively not running, so the user can start over or `rm`
        assert_eq!(
            backend.state_checked(&cfg, name).unwrap().as_deref(),
            Some("stopped")
        );

        // a healthy spawn, then a duplicate start fails closed
        backend
            .run_detached(&cfg, &[name.to_string()], &dir.path().join("ok.log"))
            .unwrap();
        let err = backend
            .run_detached(&cfg, &[name.to_string()], &dir.path().join("dup.log"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("already running"), "{err}");
    }

    /// The reserved exit codes surface as their named contract errors in the
    /// checked paths (126 protocol, 128 deadline, 129 unknown instance).
    #[test]
    fn checked_paths_map_the_reserved_exit_codes() {
        let dir = tmpdir("micro-codes");
        write_shim(&dir);
        let cfg = new_cfg(&dir);
        let backend = &MICRO;
        let image = local_image(&dir);
        backend
            .clone(&cfg, image.to_str().unwrap(), "vm-c")
            .unwrap();

        // 126: protocol violation, surfaced through the checked status query
        set_mode(&dir, "mode-status-exit", "126");
        let err = backend.state_checked(&cfg, "vm-c").unwrap_err().to_string();
        assert!(err.contains("protocol violation"), "{err}");
        // 128: deadline timeout
        set_mode(&dir, "mode-status-exit", "128");
        let err = backend.state_checked(&cfg, "vm-c").unwrap_err().to_string();
        assert!(err.contains("deadline timeout"), "{err}");
        // best-effort paths collapse the failure into None, never a guess
        assert_eq!(backend.state(&cfg, "vm-c"), None);
        assert!(!backend.running(&cfg, "vm-c"));
        clear_mode(&dir, "mode-status-exit");

        // 129 on status: our registry knows the VM but vmicro holds no
        // state for it — that reads as "never spawned / released",
        // i.e. stopped (the contract-grounded not-running answer)
        assert_eq!(
            backend.state_checked(&cfg, "vm-c").unwrap().as_deref(),
            Some("stopped")
        );

        // stop is idempotent per contract: 129 (already released) succeeds
        set_mode(&dir, "mode-stop-exit", "129");
        backend
            .stop_checked(&cfg, "vm-c", Duration::from_secs(5))
            .unwrap();
        // any other stop failure fails closed with the mapped meaning
        set_mode(&dir, "mode-stop-exit", "126");
        let err = backend
            .stop_checked(&cfg, "vm-c", Duration::from_secs(5))
            .unwrap_err()
            .to_string();
        assert!(err.contains("protocol violation"), "{err}");
        clear_mode(&dir, "mode-stop-exit");
    }

    #[test]
    fn resources_persist_for_the_next_spawn_and_disk_refuses() {
        let dir = tmpdir("micro-set");
        write_shim(&dir);
        let cfg = new_cfg(&dir);
        let backend = &MICRO;
        let image = local_image(&dir);
        backend
            .clone(&cfg, image.to_str().unwrap(), "vm-r")
            .unwrap();

        backend.set_resources(&cfg, "vm-r", "6", "8192").unwrap();
        let inst = read_instance(&cfg, "vm-r").unwrap();
        assert_eq!(inst["CPU"], "6");
        assert_eq!(inst["MEMORY_MB"], "8192");

        // bad values fail closed without touching the marker
        for (cpu, mem) in [("0", "1024"), ("x", "1024"), ("2", "0"), ("2", "-5")] {
            let err = backend
                .set_resources(&cfg, "vm-r", cpu, mem)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("positive"),
                "{cpu}/{mem} must be refused: {err}"
            );
        }
        let inst = read_instance(&cfg, "vm-r").unwrap();
        assert_eq!(inst["CPU"], "6");

        // set_resources on a ghost fails closed
        let err = backend
            .set_resources(&cfg, "ghost", "2", "1024")
            .unwrap_err()
            .to_string();
        assert!(err.contains("not a micro instance"), "{err}");

        // vmicro owns the disk layer: resizing refuses
        let err = backend
            .set_disk_size(&cfg, "vm-r", "60")
            .unwrap_err()
            .to_string();
        assert!(err.contains("vmicro owns the disk layer"), "{err}");
    }

    /// The control-channel contract: no guest IP ever; exec/files/secrets
    /// travel over the vmicro serial channel, not SSH.
    #[test]
    fn ip_and_require_running_expose_the_control_channel_contract() {
        let dir = tmpdir("micro-ip");
        write_shim(&dir);
        let cfg = new_cfg(&dir);
        let backend = &MICRO;
        let image = local_image(&dir);
        backend
            .clone(&cfg, image.to_str().unwrap(), "vm-n")
            .unwrap();

        // stopped → the ordinary not-running error
        let err = backend
            .require_running(&cfg, "vm-n")
            .unwrap_err()
            .to_string();
        assert!(err.contains("is not running"), "{err}");
        assert_eq!(backend.ip(&cfg, "vm-n"), None);

        // running → the explicit control-channel error (no guest IP, ever)
        fs::write(fake_dir(&dir).join("state.vm-n"), "running\n").unwrap();
        assert_eq!(backend.ip(&cfg, "vm-n"), None);
        let err = backend
            .require_running(&cfg, "vm-n")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("control-channel transport only (no guest IP)"),
            "{err}"
        );
        assert!(err.contains("vmicro serial control channel"), "{err}");
    }

    #[test]
    fn delete_stops_and_removes_the_instance_dir() {
        let dir = tmpdir("micro-delete");
        write_shim(&dir);
        let cfg = new_cfg(&dir);
        let backend = &MICRO;
        let image = local_image(&dir);
        backend
            .clone(&cfg, image.to_str().unwrap(), "vm-d")
            .unwrap();
        fs::write(fake_dir(&dir).join("state.vm-d"), "running").unwrap();
        // a stray file in the instance dir dies with the delete too
        fs::write(instance_dir(&cfg, "vm-d").join("note.txt"), "x").unwrap();

        backend
            .delete_checked_timeout(&cfg, "vm-d", Duration::from_secs(5))
            .unwrap();
        assert!(!instance_dir(&cfg, "vm-d").exists());
        assert_eq!(backend.list(&cfg).unwrap(), Vec::<String>::new());
        assert!(calls_log(&dir).contains("stop --name vm-d"));

        // best-effort delete on a ghost is a quiet no-op
        backend.delete(&cfg, "ghost");
        backend
            .delete_checked_timeout(&cfg, "../escape", Duration::from_secs(5))
            .unwrap_err();
    }

    /// The state_checked deadline is honored (a stalled vmicro cannot
    /// outlive the caller's budget).
    #[test]
    fn state_checked_timeout_bounds_a_stalled_status() {
        let dir = tmpdir("micro-timeout");
        let fake = dir.path().join("fake");
        fs::create_dir_all(&fake).unwrap();
        let fake_display = fake.to_string_lossy();
        // a shim that stalls on status longer than any budget we pass
        let shim = format!(
            r#"#!/bin/bash
FAKE="{fake_display}"
cmd="$1"
case "$cmd" in
  status) sleep 30 ;;
  --version) echo "vmicro 0.1.0-fake"; exit 0 ;;
esac
exit 0
"#
        );
        let bin = shim_path(&dir);
        fs::write(&bin, shim).unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        let cfg = new_cfg(&dir);
        let backend = &MICRO;
        let image = local_image(&dir);
        backend
            .clone(&cfg, image.to_str().unwrap(), "vm-t")
            .unwrap();

        let err = backend
            .state_checked_timeout(&cfg, "vm-t", Duration::from_secs(1))
            .unwrap_err()
            .to_string();
        assert!(err.contains("timed out"), "{err}");
    }
}
