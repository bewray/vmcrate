//! Persistent owner process for one isolated Tart agent VM.
//!
//! The worker owns the Tart child and the FD-backed discard network for its
//! entire lifetime. It never adopts a VM by name and never stores provider
//! credentials in its runtime configuration.

use crate::commands::run::AgentLaunchSpec;
#[cfg(unix)]
use crate::commands::run::{AgentKind, AgentReadyProbe};
#[cfg(unix)]
use crate::guest_transport::CancellationToken;
use crate::guest_transport::{ExecLimits, TartGuestTransport};
#[cfg(unix)]
use crate::isolated_network::{IsolatedNetworkConfig, IsolatedVm};
use crate::network_policy::NetworkGrant;
#[cfg(unix)]
use crate::network_policy::PolicyState;
use crate::run_profile::RunProfile;
#[cfg(unix)]
use crate::sandbox_broker::{BridgeHandle, BrokerBridge, BrokerConfig, ProviderStore};
use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::collections::BTreeMap;
use std::fs;
#[cfg(unix)]
use std::fs::OpenOptions;
#[cfg(unix)]
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(unix)]
use std::net::{Shutdown, SocketAddrV4, TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Child;
#[cfg(unix)]
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(unix)]
use std::sync::mpsc;
use std::time::Duration;
#[cfg(unix)]
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const MAX_CONFIG_BYTES: u64 = 64 * 1024;
#[cfg(unix)]
const MAX_CONTROL_BYTES: usize = 4096;
#[cfg(unix)]
const STARTUP_TIMEOUT: Duration = Duration::from_secs(300);
#[cfg(unix)]
const CONTROL_POLL: Duration = Duration::from_millis(250);
#[cfg(unix)]
static GRANT_COUNTER: AtomicU64 = AtomicU64::new(0);
#[cfg(unix)]
static PORT_COUNTER: AtomicU64 = AtomicU64::new(1);
#[cfg(unix)]
const MAX_PUBLISHED_PORTS: usize = 16;
#[cfg(unix)]
const MAX_PORT_CLIENTS: usize = 8;
#[cfg(unix)]
const ACTIVATION_DEADLINE: Duration = Duration::from_secs(180);
#[cfg(unix)]
const CONTROL_ROOT: &str = "/tmp";
#[cfg(unix)]
const CONTROL_DIR_PREFIX: &str = "vmcrate-";

/// C3 run budget: the default wall-clock seconds a run may live. The value is
/// stored in the runtime config (optional in schema 1) and validated
/// positive; the runtime control loop enforces it against the whole
/// control-loop lifetime (see `serve_control` for the honest scope).
pub const DEFAULT_WALL_CLOCK_TIMEOUT_SECS: u64 = 3600;

fn default_wall_clock_timeout_secs() -> u64 {
    DEFAULT_WALL_CLOCK_TIMEOUT_SECS
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeConfig {
    pub schema: u32,
    pub run_id: String,
    pub vm_name: String,
    pub profile_fingerprint: String,
    pub state_dir: PathBuf,
    pub run_record_path: PathBuf,
    pub profile_manifest_path: PathBuf,
    pub tart_bin: PathBuf,
    pub home: Option<PathBuf>,
    pub runtime_dir: PathBuf,
    pub control_socket: PathBuf,
    pub network_policy_file: PathBuf,
    pub provider_id: Option<String>,
    pub guest_bridge_path: PathBuf,
    pub guest_port: u16,
    /// Wall-clock budget for this run in seconds (C3). Optional for older
    /// configs; must be positive. Enforced by the runtime control loop
    /// against the whole control-loop lifetime; individual operations carry
    /// their own (shorter) deadlines.
    #[serde(default = "default_wall_clock_timeout_secs")]
    pub wall_clock_timeout_secs: u64,
}

/// Derive the compact, per-user worker socket path. Run IDs are fixed-size
/// random lowercase hex tokens; callers cannot choose a filesystem path.
/// The worker speaks a Unix-domain-socket control protocol, so non-Unix
/// hosts fail closed (house pattern of `fsx::windows`).
#[cfg(unix)]
pub fn control_socket_path(run_id: &str) -> Result<PathBuf> {
    validate_socket_run_id(run_id)?;
    let uid = unsafe { libc::getuid() };
    Ok(Path::new(CONTROL_ROOT)
        .join(format!("{CONTROL_DIR_PREFIX}{uid}"))
        .join(format!("{run_id}.sock")))
}

#[cfg(not(unix))]
pub fn control_socket_path(run_id: &str) -> Result<PathBuf> {
    validate_socket_run_id(run_id)?;
    bail!(
        "sandbox runtime control sockets are Unix domain sockets; \
         Windows hosts are not supported yet"
    )
}

/// Create and verify the private socket directory and ensure this run's socket
/// pathname is unused. Call before cloning a VM or writing run metadata.
pub fn prepare_control_socket(run_id: &str) -> Result<PathBuf> {
    let socket = control_socket_path(run_id)?;
    ensure_control_directory(&socket)?;
    match fs::symlink_metadata(&socket) {
        Ok(_) => bail!("sandbox runtime control socket path already exists"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("cannot inspect sandbox runtime socket path"),
    }
    Ok(socket)
}

fn validate_socket_run_id(run_id: &str) -> Result<()> {
    if run_id.len() != 32 || !run_id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("sandbox runtime socket requires a 32-character hexadecimal run ID");
    }
    Ok(())
}

#[cfg(unix)]
fn ensure_control_directory(socket: &Path) -> Result<()> {
    let directory = socket
        .parent()
        .ok_or_else(|| anyhow!("sandbox control socket has no parent directory"))?;
    match fs::symlink_metadata(directory) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            match builder.create(directory) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => {
                    return Err(error).context("cannot create private runtime socket directory");
                }
            }
        }
        Err(error) => return Err(error).context("cannot inspect runtime socket directory"),
    }
    let metadata =
        fs::symlink_metadata(directory).context("cannot verify runtime socket directory")?;
    let current_uid = unsafe { libc::getuid() };
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != current_uid
        || metadata.permissions().mode() & 0o777 != 0o700
    {
        bail!("runtime socket directory must be a non-symlink owned by this user with mode 0700");
    }
    Ok(())
}

#[cfg(not(unix))]
fn ensure_control_directory(_socket: &Path) -> Result<()> {
    bail!(
        "sandbox runtime control sockets are Unix domain sockets; \
         Windows hosts are not supported yet"
    )
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
enum ControlRequest {
    Status,
    Stop,
    ActivateAgent {
        spec: AgentLaunchSpec,
    },
    GrantEgress {
        hostname: String,
        port: u16,
        ttl_seconds: u64,
    },
    RevokeEgress {
        grant_id: String,
    },
    PublishPort {
        host_port: u16,
        guest_port: u16,
    },
    UnpublishPort {
        mapping_id: String,
    },
    ListPorts,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PublishedPortInfo {
    pub id: String,
    pub bind_address: String,
    pub host_port: u16,
    pub guest_port: u16,
}

#[cfg(unix)]
struct PublishedPort {
    info: PublishedPortInfo,
    cancel: CancellationToken,
    listener_thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(unix)]
#[derive(Default)]
struct PublishedPorts {
    entries: BTreeMap<String, PublishedPort>,
}

#[cfg(unix)]
impl PublishedPorts {
    fn list(&self) -> Vec<PublishedPortInfo> {
        self.entries
            .values()
            .map(|port| port.info.clone())
            .collect()
    }

    fn publish(
        &mut self,
        bridge: Arc<BridgeHandle>,
        requested_host_port: u16,
        guest_port: u16,
    ) -> Result<PublishedPortInfo> {
        if self.entries.len() >= MAX_PUBLISHED_PORTS {
            bail!("published port limit reached");
        }
        if guest_port == 0 {
            bail!("guest target port must be nonzero");
        }
        let listener = TcpListener::bind(SocketAddrV4::new(
            std::net::Ipv4Addr::LOCALHOST,
            requested_host_port,
        ))
        .context("cannot bind requested host loopback port")?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let host_port = addr.port();
        let serial = PORT_COUNTER.fetch_add(1, Ordering::Relaxed);
        let id = format!("port-{:x}", serial);
        let info = PublishedPortInfo {
            id: id.clone(),
            bind_address: "127.0.0.1".into(),
            host_port,
            guest_port,
        };
        let cancel = CancellationToken::default();
        let thread_cancel = cancel.clone();
        let thread_info = info.clone();
        let thread = std::thread::Builder::new()
            .name(format!("vmcrate-port-{host_port}"))
            .spawn(move || {
                accept_port_clients(listener, bridge, thread_info.guest_port, thread_cancel)
            })
            .context("cannot start host loopback port listener")?;
        self.entries.insert(
            id,
            PublishedPort {
                info: info.clone(),
                cancel,
                listener_thread: Some(thread),
            },
        );
        Ok(info)
    }

    fn unpublish(&mut self, id: &str) -> Option<PublishedPortInfo> {
        let mut port = self.entries.remove(id)?;
        port.cancel.cancel();
        if let Some(thread) = port.listener_thread.take() {
            let _ = thread.join();
        }
        Some(port.info)
    }

    fn stop_all(&mut self) {
        let ids: Vec<_> = self.entries.keys().cloned().collect();
        for id in ids {
            let _ = self.unpublish(&id);
        }
    }
}

#[cfg(unix)]
fn accept_port_clients(
    listener: TcpListener,
    bridge: Arc<BridgeHandle>,
    guest_port: u16,
    cancel: CancellationToken,
) {
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut clients = Vec::new();
    while !cancel.is_cancelled() {
        match listener.accept() {
            Ok((socket, _peer)) => {
                let previous = active.fetch_add(1, Ordering::AcqRel);
                if previous >= MAX_PORT_CLIENTS {
                    active.fetch_sub(1, Ordering::AcqRel);
                    drop(socket);
                    continue;
                }
                let bridge = bridge.clone();
                let cancel = cancel.clone();
                let active_for_client = active.clone();
                match std::thread::Builder::new()
                    .name(format!("vmcrate-port-client-{guest_port}"))
                    .spawn(move || {
                        pump_port_client(socket, bridge, guest_port, cancel);
                        active_for_client.fetch_sub(1, Ordering::AcqRel);
                    }) {
                    Ok(thread) => clients.push(thread),
                    Err(_) => {
                        active.fetch_sub(1, Ordering::AcqRel);
                    }
                }
                clients.retain(|thread: &std::thread::JoinHandle<()>| {
                    if thread.is_finished() {
                        let _ = thread.thread().id();
                        false
                    } else {
                        true
                    }
                });
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(25))
            }
            Err(_) => break,
        }
    }
    for thread in clients {
        let _ = thread.join();
    }
}

#[cfg(unix)]
fn pump_port_client(
    mut host: TcpStream,
    bridge: Arc<BridgeHandle>,
    guest_port: u16,
    cancel: CancellationToken,
) {
    if host
        .set_read_timeout(Some(Duration::from_millis(100)))
        .is_err()
        || host
            .set_write_timeout(Some(Duration::from_secs(2)))
            .is_err()
        || host.set_nodelay(true).is_err()
    {
        return;
    }
    let Ok(mut guest) = bridge.open_guest_port(guest_port) else {
        return;
    };
    let mut host_eof = false;
    let mut guest_eof = false;
    let mut buffer = [0u8; 16 * 1024];
    while !cancel.is_cancelled() && !(host_eof && guest_eof) {
        if !host_eof {
            match host.read(&mut buffer) {
                Ok(0) => {
                    host_eof = true;
                    let _ = guest.half_close_write();
                }
                Ok(n) => {
                    if guest
                        .write_data(&buffer[..n], Instant::now() + Duration::from_secs(2))
                        .is_err()
                    {
                        break;
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => break,
            }
        }
        if !guest_eof {
            match guest.read_data_poll(&mut buffer, Instant::now() + Duration::from_millis(100)) {
                Ok(None) => {}
                Ok(Some(0)) => {
                    guest_eof = true;
                    let _ = host.shutdown(Shutdown::Write);
                }
                Ok(Some(n)) => {
                    if host.write_all(&buffer[..n]).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    }
    guest.close();
    let _ = host.shutdown(Shutdown::Both);
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeStatus {
    pub transport_ready: bool,
    pub broker_ready: bool,
    pub agent_running: bool,
    pub run_id: String,
    pub generation: String,
    pub frames_dropped: u64,
    pub bytes_dropped: u64,
    pub grant: Option<NetworkGrant>,
    pub revoked_grant_id: Option<String>,
    pub published_port: Option<PublishedPortInfo>,
    pub published_ports: Vec<PublishedPortInfo>,
    /// Present only when a single control request failed; the worker remains alive.
    pub error: Option<String>,
    pub stopping: bool,
}

impl RuntimeStatus {
    pub fn ready(&self) -> bool {
        self.transport_ready && self.broker_ready && self.agent_running
    }
}

/// Start a private worker process and return after the guest agent answers.
/// The worker's `tart run` child remains owned by that worker if the parent
/// process later drops this handle (detach semantics). Unix-only: the worker
/// control protocol is a Unix domain socket.
#[cfg(unix)]
pub fn spawn_runtime(config_path: &Path) -> Result<RuntimeClient> {
    let config = load_config(config_path)?;
    let exe = std::env::current_exe().context("cannot locate vmcrate executable")?;
    let worker_log = config
        .runtime_dir
        .join(format!("worker-{}.log", config.run_id));
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&worker_log)
        .with_context(|| format!("cannot create worker log {}", worker_log.display()))?;
    let stderr = file.try_clone().context("cannot duplicate runtime log")?;
    let mut command = Command::new(exe);
    command
        .args(["__sandbox-runtime", "--config"])
        .arg(config_path);
    command.env_clear();
    command.env("PATH", "/usr/bin:/bin:/opt/homebrew/bin");
    command.env("VMCRATE_STATE_DIR", &config.state_dir);
    if let Some(home) = &config.home {
        command.env("HOME", home);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::from(file))
        .stderr(Stdio::from(stderr));
    command.process_group(0);
    let child = command
        .spawn()
        .context("cannot start sandbox runtime worker")?;
    let mut client = RuntimeClient {
        config,
        child: Some(child),
    };
    let deadline = Instant::now() + STARTUP_TIMEOUT + Duration::from_secs(30);
    loop {
        if Instant::now() >= deadline {
            bail!("sandbox runtime did not become ready before deadline");
        }
        match client.status() {
            Ok(status) if status.transport_ready => return Ok(client),
            Ok(_) => std::thread::sleep(CONTROL_POLL),
            Err(_) => {
                if let Some(child) = client.child.as_mut()
                    && let Some(status) =
                        child.try_wait().context("cannot inspect runtime worker")?
                {
                    bail!(
                        "sandbox runtime worker exited during startup ({status}); see {}",
                        worker_log.display()
                    );
                }
                std::thread::sleep(CONTROL_POLL);
            }
        }
    }
}

#[cfg(not(unix))]
pub fn spawn_runtime(_config_path: &Path) -> Result<RuntimeClient> {
    bail!(
        "sandbox runtime workers require Unix processes and Unix domain sockets; \
         Windows hosts are not supported yet"
    )
}

pub struct RuntimeClient {
    config: RuntimeConfig,
    child: Option<Child>,
}

impl RuntimeClient {
    pub fn status(&self) -> Result<RuntimeStatus> {
        let status = self.request(ControlRequest::Status)?;
        if status.run_id != self.config.run_id {
            bail!("runtime control socket belongs to a different run ID");
        }
        if let Some(error) = status.error {
            bail!("runtime control request failed: {error}");
        }
        Ok(status)
    }

    pub fn activate(&self, spec: AgentLaunchSpec) -> Result<RuntimeStatus> {
        let status = self.request(ControlRequest::ActivateAgent { spec })?;
        if status.run_id != self.config.run_id || !status.ready() {
            bail!("runtime did not verify the agent session as ready");
        }
        Ok(status)
    }

    pub fn exec_guest(
        &self,
        argv: &[std::ffi::OsString],
        input: Option<&[u8]>,
        limits: ExecLimits,
    ) -> Result<crate::guest_transport::ExecOutput> {
        let status = self.status()?;
        if !status.transport_ready {
            bail!("sandbox guest transport is not ready");
        }
        TartGuestTransport::new(self.config.tart_bin.clone(), self.config.vm_name.clone())?
            .exec(argv, input, limits)
    }

    pub fn exec_interactive_tty(
        &self,
        argv: &[std::ffi::OsString],
    ) -> Result<std::process::ExitStatus> {
        let status = self.status()?;
        if !status.transport_ready {
            bail!("sandbox guest transport is not ready");
        }
        TartGuestTransport::new(self.config.tart_bin.clone(), self.config.vm_name.clone())?
            .exec_interactive_tty(argv)
    }

    /// Connect to the worker named by this private run config. This never
    /// starts Tart or adopts a VM; the run-ID-bound socket handshake is proof
    /// of the existing worker process.
    pub fn connect(config_path: &Path) -> Result<Self> {
        let config = load_config(config_path)?;
        let client = Self {
            config,
            child: None,
        };
        let status = client.status()?;
        if status.generation.is_empty() {
            bail!("runtime worker returned an empty generation");
        }
        Ok(client)
    }

    pub fn shutdown(&mut self) -> Result<()> {
        let _ = self.request(ControlRequest::Stop)?;
        if let Some(mut child) = self.child.take() {
            child
                .wait()
                .context("cannot wait for sandbox runtime worker")?;
        }
        Ok(())
    }

    pub fn grant_egress(&self, hostname: &str, port: u16, ttl: Duration) -> Result<NetworkGrant> {
        if ttl.is_zero() {
            bail!("network grant TTL must be positive");
        }
        let status = self.request(ControlRequest::GrantEgress {
            hostname: hostname.to_owned(),
            port,
            ttl_seconds: ttl.as_secs(),
        })?;
        status
            .grant
            .ok_or_else(|| anyhow!("runtime did not return the created network grant"))
    }

    pub fn revoke_egress(&self, grant_id: &str) -> Result<bool> {
        let status = self.request(ControlRequest::RevokeEgress {
            grant_id: grant_id.to_owned(),
        })?;
        Ok(status.revoked_grant_id.is_some())
    }

    #[allow(dead_code)] // used by the published-loopback-port stage
    pub fn publish_port(&self, host_port: u16, guest_port: u16) -> Result<PublishedPortInfo> {
        let status = self.request(ControlRequest::PublishPort {
            host_port,
            guest_port,
        })?;
        status
            .published_port
            .ok_or_else(|| anyhow!("runtime did not return the published loopback port"))
    }

    #[allow(dead_code)] // used by the published-loopback-port stage
    pub fn unpublish_port(&self, mapping_id: &str) -> Result<bool> {
        let status = self.request(ControlRequest::UnpublishPort {
            mapping_id: mapping_id.to_owned(),
        })?;
        Ok(status.published_port.is_some())
    }

    #[allow(dead_code)] // used by the published-loopback-port stage
    pub fn published_ports(&self) -> Result<Vec<PublishedPortInfo>> {
        Ok(self.request(ControlRequest::ListPorts)?.published_ports)
    }

    #[cfg(unix)]
    fn request(&self, request: ControlRequest) -> Result<RuntimeStatus> {
        let mut stream = UnixStream::connect(&self.config.control_socket)
            .context("cannot connect to private sandbox runtime control socket")?;
        let timeout = if matches!(&request, ControlRequest::ActivateAgent { .. }) {
            Duration::from_secs(120)
        } else {
            Duration::from_secs(10)
        };
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        write_json_line(&mut stream, &request)?;
        let status: RuntimeStatus = read_json_line(&mut stream)?;
        if status.run_id != self.config.run_id {
            bail!("runtime control socket belongs to a different run ID");
        }
        Ok(status)
    }

    /// Fail closed: the control protocol rides a Unix domain socket.
    #[cfg(not(unix))]
    fn request(&self, _request: ControlRequest) -> Result<RuntimeStatus> {
        bail!(
            "sandbox runtime control requests use a Unix domain socket; \
             Windows hosts are not supported yet"
        )
    }
}

/// Entry point for the hidden `__sandbox-runtime --config PATH` worker.
#[cfg(unix)]
pub fn serve(config_path: &Path) -> Result<()> {
    crate::commands::runtime_breadcrumb("runtime.serve.first_line");
    let config = load_config(config_path).context("runtime worker stage: load private config")?;
    // The worker skips CLI logging, but its guest/egress events still belong
    // in the shared state-dir log.
    crate::logging::init_paths(&config.state_dir);
    let (listener, socket_identity) = bind_control_socket(&config.control_socket)
        .context("runtime worker stage: bind private control socket")?;
    let worker_started = Instant::now();
    let result = (|| {
        validate_start_phase(&config).context("runtime worker stage: validate run ownership")?;
        let vm_log = config
            .runtime_dir
            .join(format!("tart-{}-{}.log", config.run_id, nonce()));
        let mut vm = IsolatedVm::launch(IsolatedNetworkConfig {
            tart_bin: config.tart_bin.clone(),
            vm_name: config.vm_name.clone(),
            log_path: vm_log,
            run_args: Vec::new(),
            home: config.home.clone(),
        })
        .context("runtime worker stage: launch isolated Tart child")?;
        let generation = vm.generation().to_owned();
        wait_guest_ready(&config, &mut vm)
            .context("runtime worker stage: wait for guest transport readiness")?;
        // C4 measurement scaffolding (no live claim): the guest answered its
        // first readiness probe. The elapsed seconds cover worker start to
        // first successful probe — VM launch plus guest boot — so they are an
        // upper bound, never a boot-time claim; live numbers belong to the
        // live gates.
        log_agent_ready(
            &config.state_dir,
            &config.vm_name,
            &config.run_id,
            worker_started.elapsed(),
        );
        let policy = PolicyState::open(config.network_policy_file.clone())
            .context("runtime worker stage: load persisted network policy")?;
        // The run token lives only in this worker process: it is handed to the
        // guest with the agent launch env and registered for log redaction at
        // mint time. Its TTL is the run's wall-clock budget, which the control
        // loop enforces (C3). The audit line records the binding and expiry,
        // never the token value.
        let run_token =
            crate::secret_provider::RunToken::mint(&config.run_id, config.wall_clock_timeout_secs)
                .context("runtime worker stage: mint the ephemeral run token")?;
        crate::logging::event(
            "run_token",
            &config.vm_name,
            &[
                ("run_id", run_token.run_id()),
                ("expires_unix", &run_token.expires_unix().to_string()),
            ],
        );
        let response = RuntimeStatus {
            transport_ready: true,
            broker_ready: false,
            agent_running: false,
            run_id: config.run_id.clone(),
            generation,
            frames_dropped: 0,
            bytes_dropped: 0,
            grant: None,
            revoked_grant_id: None,
            published_port: None,
            published_ports: Vec::new(),
            error: None,
            stopping: false,
        };
        serve_control(
            &listener, &config, &mut vm, None, policy, response, run_token,
        )
    })();
    // The worker only unlinks the exact socket inode it bound.
    remove_owned_socket(&config.control_socket, socket_identity);
    result
}

/// Fail closed: the worker loop is built on Unix domain sockets.
#[cfg(not(unix))]
pub fn serve(_config_path: &Path) -> Result<()> {
    bail!(
        "sandbox runtime workers require Unix domain sockets; \
         Windows hosts are not supported yet"
    )
}

#[cfg(unix)]
fn wait_guest_ready(config: &RuntimeConfig, vm: &mut IsolatedVm) -> Result<()> {
    let transport = TartGuestTransport::new(config.tart_bin.clone(), config.vm_name.clone())?;
    let deadline = Instant::now() + STARTUP_TIMEOUT;
    let probe = ["/usr/bin/true".into()];
    loop {
        if Instant::now() >= deadline {
            bail!("Tart Guest Agent readiness deadline exceeded");
        }
        if let Some(status) = vm.try_wait()? {
            bail!("Tart VM process exited before guest readiness ({status})");
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        let timeout = remaining.min(Duration::from_secs(10));
        match transport.exec(
            &probe,
            None,
            ExecLimits {
                timeout,
                max_stdin_bytes: 0,
                max_stdout_bytes: 4096,
                max_stderr_bytes: 4096,
            },
        ) {
            Ok(output) if output.status.success() => return Ok(()),
            _ => std::thread::sleep(CONTROL_POLL),
        }
    }
}

/// Pure C3 decision for the control loop: `Some(elapsed)` once the configured
/// budget has been consumed, `None` while it has not. The budget caps the
/// whole control-loop lifetime, not single operations — each individual
/// operation stays far under the budget while the cumulative total still
/// expires here.
#[cfg(unix)]
fn wall_clock_expired_since(started: Instant, budget_secs: u64, now: Instant) -> Option<Duration> {
    let elapsed = now.saturating_duration_since(started);
    (elapsed >= Duration::from_secs(budget_secs)).then_some(elapsed)
}

/// Emit the wall-clock expiry audit trail: one structured event plus one
/// security-audit line. Both go through the logging pure workers with the
/// explicit paths `logging::init_paths` set up for this state dir, so the
/// emission is shim-testable; only the run ID and the elapsed seconds are
/// recorded — never token or grant material.
#[cfg(unix)]
fn log_wall_clock_expired(state_dir: &Path, vm_name: &str, run_id: &str, elapsed: Duration) {
    let logs = state_dir.join("logs");
    let _ = fs::create_dir_all(&logs);
    let elapsed_secs = elapsed.as_secs().to_string();
    let _ = crate::logging::append_event_line(
        &logs.join("events.jsonl"),
        "wall_clock_expired",
        vm_name,
        &[("run_id", run_id), ("elapsed_secs", elapsed_secs.as_str())],
    );
    let _ = crate::logging::append_audit_line(
        &logs.join("audit.log"),
        "wall_clock_expired",
        vm_name,
        &format!("run_id={run_id} elapsed_secs={elapsed_secs}"),
    );
}

/// C4 measurement scaffolding (no live claim): record that the guest first
/// answered the readiness probe. `elapsed` covers worker start to that first
/// successful probe (VM launch plus guest boot).
#[cfg(unix)]
fn log_agent_ready(state_dir: &Path, vm_name: &str, run_id: &str, elapsed: Duration) {
    let logs = state_dir.join("logs");
    let _ = fs::create_dir_all(&logs);
    let _ = crate::logging::append_event_line(
        &logs.join("events.jsonl"),
        "agent_ready",
        vm_name,
        &[
            ("run_id", run_id),
            ("elapsed_secs", &elapsed.as_secs().to_string()),
        ],
    );
}

/// C4 measurement scaffolding (no live claim): record how long the deliberate
/// teardown of one run's workload path took (published ports + broker bridge
/// + owned VM).
#[cfg(unix)]
fn log_session_teardown(state_dir: &Path, vm_name: &str, run_id: &str, elapsed: Duration) {
    let logs = state_dir.join("logs");
    let _ = fs::create_dir_all(&logs);
    let _ = crate::logging::append_event_line(
        &logs.join("events.jsonl"),
        "session_teardown",
        vm_name,
        &[
            ("run_id", run_id),
            ("elapsed_secs", &elapsed.as_secs().to_string()),
        ],
    );
}

/// Drive one run's control loop until a Stop (client or wall-clock), the
/// death of the owned Tart process, or an unrecoverable worker error ends it.
///
/// C3 honest scope: the wall-clock budget is enforced against this loop's
/// lifetime. The check runs once per loop iteration (the same pattern as the
/// bootstrap-grace check), so expiry is observed within one bounded operation
/// of the true deadline — it does not interrupt a single operation
/// mid-flight. Individual operations stay bounded by their own deadlines
/// (`ExecLimits`/`StreamLimits` on execs and streams, `ACTIVATION_DEADLINE`
/// on activation, 5 s control reads), which is what bounds each op itself.
/// On expiry the loop emits the `wall_clock_expired` audit trail, revokes
/// every egress grant, then follows the same teardown path as a client Stop
/// (published ports, broker bridge, owned VM, phase → Failed). The deadline
/// is cancellable on normal exit by construction: it is loop state, not a
/// thread, so nothing survives the loop.
#[cfg(unix)]
fn serve_control(
    listener: &UnixListener,
    config: &RuntimeConfig,
    vm: &mut IsolatedVm,
    mut bridge: Option<Arc<BridgeHandle>>,
    policy: PolicyState,
    mut response: RuntimeStatus,
    run_token: crate::secret_provider::RunToken,
) -> Result<()> {
    listener.set_nonblocking(true)?;
    let bootstrapped_at = Instant::now();
    // C3 wall-clock clock: anchored to the control-loop entry (the run token
    // TTL minted in `serve` uses the same budget), checked once per iteration.
    let wall_clock_started = Instant::now();
    let wall_clock_budget_secs = config.wall_clock_timeout_secs;
    let mut active_spec: Option<AgentLaunchSpec> = None;
    let mut next_session_check = Instant::now();
    let mut published_ports = PublishedPorts::default();
    let (activation_tx, activation_rx) = mpsc::channel();
    let mut activation: Option<(u64, std::thread::JoinHandle<()>, UnixStream)> = None;
    let mut activation_generation = 0u64;
    let mut stop_requested = false;
    let mut wall_clock_expired = false;
    loop {
        if let Ok((generation, result)) = activation_rx.try_recv()
            && let Some((_expected, worker, mut reply)) = activation.take()
        {
            let _ = worker.join();
            if activation_may_publish(generation, activation_generation, stop_requested) {
                match result {
                    Ok(started) => {
                        bridge = Some(Arc::new(started));
                        response.broker_ready = true;
                        response.agent_running = true;
                        response.error = None;
                        let spec = match &active_spec {
                            Some(spec) => spec.clone(),
                            None => unreachable!("activation spec recorded before spawn"),
                        };
                        crate::commands::run::transition_run_phase(
                            &config.state_dir,
                            &config.vm_name,
                            &config.run_id,
                            crate::commands::run::RunPhase::AgentRunning,
                        )?;
                        active_spec = Some(spec);
                        write_json_line(&mut reply, &response)?;
                    }
                    Err(error) => {
                        active_spec = None;
                        let mut failure = response.clone();
                        failure.error = Some(format!("{error:#}"));
                        let _ = write_json_line(&mut reply, &failure);
                    }
                }
            } else if let Ok(mut started) = result {
                let _ = started.shutdown();
            }
            if stop_requested {
                let teardown_started = Instant::now();
                published_ports.stop_all();
                let bridge_result = shutdown_bridge(&mut bridge);
                let stop_result = vm.stop();
                bridge_result?;
                let status = stop_result?;
                if !status.success() {
                    bail!("owned Tart process stopped with status {status}");
                }
                log_session_teardown(
                    &config.state_dir,
                    &config.vm_name,
                    &config.run_id,
                    teardown_started.elapsed(),
                );
                if wall_clock_expired {
                    let _ = crate::commands::run::transition_run_phase(
                        &config.state_dir,
                        &config.vm_name,
                        &config.run_id,
                        crate::commands::run::RunPhase::Failed,
                    );
                    bail!(
                        "wall-clock budget of {wall_clock_budget_secs}s expired; owned VM was stopped"
                    );
                }
                crate::commands::run::transition_run_phase(
                    &config.state_dir,
                    &config.vm_name,
                    &config.run_id,
                    crate::commands::run::RunPhase::Stopped,
                )?;
                return Ok(());
            }
        }
        if !stop_requested {
            if let Some(status) = vm.try_wait()? {
                stop_requested = true;
                activation_generation = activation_generation.wrapping_add(1);
                response.transport_ready = false;
                response.broker_ready = false;
                response.agent_running = false;
                response.stopping = activation.is_some();
                response.error = Some(format!("owned Tart process exited ({status})"));
                if activation.is_none() {
                    let _ = shutdown_bridge(&mut bridge);
                    published_ports.stop_all();
                    let _ = crate::commands::run::transition_run_phase(
                        &config.state_dir,
                        &config.vm_name,
                        &config.run_id,
                        crate::commands::run::RunPhase::Failed,
                    );
                    bail!("owned Tart process exited ({status})");
                }
            }
            response.frames_dropped = vm.stats().frames_dropped;
            response.bytes_dropped = vm.stats().bytes_dropped;
        }
        if !stop_requested && !vm.drainer_alive() {
            published_ports.stop_all();
            let bridge_result = shutdown_bridge(&mut bridge);
            let _ = vm.stop();
            bridge_result?;
            bail!("isolated network frame drainer stopped; owned VM was stopped fail-closed");
        }
        // C3 wall-clock expiry: the budget caps this run's total lifetime even
        // when every individual operation stayed under its own deadline.
        // Egress goes first — every grant is revoked and the emptied policy is
        // pushed to a live bridge — then the same teardown path as a client
        // Stop. A still-in-flight activation is bounded by its own deadlines
        // and its completion path performs the teardown below.
        if !stop_requested
            && wall_clock_expired_since(wall_clock_started, wall_clock_budget_secs, Instant::now())
                .is_some()
        {
            let elapsed = wall_clock_started.elapsed();
            log_wall_clock_expired(&config.state_dir, &config.vm_name, &config.run_id, elapsed);
            let _ = policy.revoke_all();
            if let Some(bridge) = &bridge {
                let _ = bridge.update_policy(policy.clone());
            }
            stop_requested = true;
            wall_clock_expired = true;
            activation_generation = activation_generation.wrapping_add(1);
            response.transport_ready = false;
            response.broker_ready = false;
            response.agent_running = false;
            response.stopping = activation.is_some();
            response.error = Some(format!(
                "wall-clock budget expired after {}s",
                elapsed.as_secs()
            ));
            if activation.is_none() {
                let teardown_started = Instant::now();
                published_ports.stop_all();
                let bridge_result = shutdown_bridge(&mut bridge);
                let stop_result = vm.stop();
                bridge_result?;
                log_session_teardown(
                    &config.state_dir,
                    &config.vm_name,
                    &config.run_id,
                    teardown_started.elapsed(),
                );
                let _ = crate::commands::run::transition_run_phase(
                    &config.state_dir,
                    &config.vm_name,
                    &config.run_id,
                    crate::commands::run::RunPhase::Failed,
                );
                let status = stop_result?;
                if !status.success() {
                    bail!(
                        "wall-clock budget expired; owned Tart process stopped with status {status}"
                    );
                }
                bail!(
                    "wall-clock budget of {wall_clock_budget_secs}s expired; owned VM was stopped"
                );
            }
        }
        if !stop_requested
            && bridge.is_none()
            && activation.is_none()
            && bootstrapped_at.elapsed() >= STARTUP_TIMEOUT
        {
            let _ = vm.stop();
            let _ = crate::commands::run::transition_run_phase(
                &config.state_dir,
                &config.vm_name,
                &config.run_id,
                crate::commands::run::RunPhase::Failed,
            );
            bail!("sandbox bootstrap grace expired before broker activation; stopped the owned VM");
        }
        if !stop_requested && response.agent_running && Instant::now() >= next_session_check {
            next_session_check = Instant::now() + Duration::from_secs(1);
            if let Some(spec) = &active_spec {
                let transport =
                    TartGuestTransport::new(config.tart_bin.clone(), config.vm_name.clone())?;
                if !crate::sandbox_session::is_running_direct(&transport, spec)? {
                    response.agent_running = false;
                    crate::commands::run::transition_run_phase(
                        &config.state_dir,
                        &config.vm_name,
                        &config.run_id,
                        crate::commands::run::RunPhase::Ready,
                    )?;
                }
            }
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                stream.set_read_timeout(Some(Duration::from_secs(5)))?;
                stream.set_write_timeout(Some(Duration::from_secs(5)))?;
                let handled = (|| -> Result<bool> {
                    let request: ControlRequest = match read_json_line(&mut stream) {
                        Ok(request) => request,
                        Err(error) => {
                            let mut failure = response.clone();
                            failure.error =
                                Some(format!("invalid runtime control request: {error:#}"));
                            write_json_line(&mut stream, &failure)?;
                            return Ok(true);
                        }
                    };
                    match request {
                        ControlRequest::Status => write_json_line(&mut stream, &response)?,
                        ControlRequest::Stop => {
                            if !stop_requested {
                                stop_requested = true;
                                activation_generation = activation_generation.wrapping_add(1);
                                published_ports.stop_all();
                                if activation.is_none() {
                                    let teardown_started = Instant::now();
                                    let bridge_result = shutdown_bridge(&mut bridge);
                                    let status = vm.stop()?;
                                    bridge_result?;
                                    if !status.success() {
                                        bail!("owned Tart process stopped with status {status}");
                                    }
                                    log_session_teardown(
                                        &config.state_dir,
                                        &config.vm_name,
                                        &config.run_id,
                                        teardown_started.elapsed(),
                                    );
                                }
                            }
                            response.transport_ready = false;
                            response.broker_ready = false;
                            response.agent_running = false;
                            response.stopping = activation.is_some();
                            write_json_line(&mut stream, &response)?;
                            if activation.is_none() {
                                crate::commands::run::transition_run_phase(
                                    &config.state_dir,
                                    &config.vm_name,
                                    &config.run_id,
                                    crate::commands::run::RunPhase::Stopped,
                                )?;
                                return Ok(false);
                            }
                            return Ok(true);
                        }
                        ControlRequest::ActivateAgent { spec } => {
                            if stop_requested {
                                let mut failure = response.clone();
                                failure.error = Some("runtime is stopping".into());
                                write_json_line(&mut stream, &failure)?;
                                return Ok(true);
                            }
                            validate_agent_spec(config, &spec)?;
                            if let Some(active) = &active_spec {
                                if active != &spec {
                                    bail!("a different agent session is already bound to this run");
                                }
                                if response.agent_running {
                                    write_json_line(&mut stream, &response)?;
                                    return Ok(true);
                                }
                                bail!(
                                    "the bound agent session has exited and cannot be restarted in this run"
                                );
                            }
                            if activation.is_some() {
                                let mut failure = response.clone();
                                failure.error =
                                    Some("agent activation is already in progress".into());
                                write_json_line(&mut stream, &failure)?;
                                return Ok(true);
                            }
                            active_spec = Some(spec.clone());
                            activation_generation = activation_generation.wrapping_add(1);
                            let generation = activation_generation;
                            let config = config.clone();
                            let policy = policy.clone();
                            let activation_token = run_token.as_str().to_owned();
                            let tx = activation_tx.clone();
                            let worker = std::thread::Builder::new()
                                .name(format!("vmcrate-activate-{generation}"))
                                .spawn(move || {
                                    let result =
                                        activate_agent(&config, &policy, &spec, &activation_token);
                                    let _ = tx.send((generation, result));
                                })?;
                            stream.set_read_timeout(Some(ACTIVATION_DEADLINE))?;
                            activation = Some((generation, worker, stream.try_clone()?));
                            response.stopping = false;
                        }
                        ControlRequest::GrantEgress {
                            hostname,
                            port,
                            ttl_seconds,
                        } => {
                            if bridge.is_none() || !response.broker_ready {
                                bail!("network broker is not ready");
                            }
                            let grant_id = format!(
                                "g{}_{}",
                                response.run_id,
                                GRANT_COUNTER.fetch_add(1, Ordering::Relaxed)
                            );
                            let grant = policy.grant(
                                grant_id,
                                &hostname,
                                port,
                                Duration::from_secs(ttl_seconds),
                            )?;
                            bridge
                                .as_ref()
                                .expect("checked broker handle")
                                .update_policy(policy.clone())?;
                            let mut result = response.clone();
                            result.grant = Some(grant);
                            result.revoked_grant_id = None;
                            write_json_line(&mut stream, &result)?;
                        }
                        ControlRequest::RevokeEgress { grant_id } => {
                            let removed = policy.revoke(&grant_id)?;
                            if let Some(bridge) = &bridge {
                                bridge.update_policy(policy.clone())?;
                            }
                            let mut result = response.clone();
                            result.grant = None;
                            result.revoked_grant_id = removed.map(|g| g.id);
                            write_json_line(&mut stream, &result)?;
                        }
                        ControlRequest::PublishPort {
                            host_port,
                            guest_port,
                        } => {
                            let Some(bridge) = bridge.as_ref().filter(|_| response.broker_ready)
                            else {
                                bail!("loopback port publishing requires a ready broker");
                            };
                            let mapping =
                                published_ports.publish(bridge.clone(), host_port, guest_port)?;
                            let mut result = response.clone();
                            result.published_port = Some(mapping);
                            result.published_ports = published_ports.list();
                            write_json_line(&mut stream, &result)?;
                        }
                        ControlRequest::UnpublishPort { mapping_id } => {
                            if mapping_id.is_empty() || mapping_id.len() > 64 {
                                bail!("invalid published port mapping ID");
                            }
                            let removed = published_ports.unpublish(&mapping_id);
                            let mut result = response.clone();
                            result.published_port = removed;
                            result.published_ports = published_ports.list();
                            write_json_line(&mut stream, &result)?;
                        }
                        ControlRequest::ListPorts => {
                            let mut result = response.clone();
                            result.published_port = None;
                            result.published_ports = published_ports.list();
                            write_json_line(&mut stream, &result)?;
                        }
                    }
                    Ok(true)
                })();
                match handled {
                    Ok(true) => {}
                    Ok(false) => return Ok(()),
                    Err(error) => {
                        let mut failure = response.clone();
                        failure.error = Some(format!("{error:#}"));
                        write_json_line(&mut stream, &failure)?;
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(CONTROL_POLL)
            }
            Err(error) => return Err(error).context("cannot accept runtime control connection"),
        }
        let _ = config;
    }
}

#[cfg(unix)]
fn shutdown_bridge(bridge: &mut Option<Arc<BridgeHandle>>) -> Result<()> {
    let Some(bridge_arc) = bridge.take() else {
        return Ok(());
    };
    match Arc::try_unwrap(bridge_arc) {
        Ok(mut bridge) => bridge.shutdown(),
        Err(_) => bail!("broker bridge still has active loopback client references"),
    }
}

#[cfg(unix)]
fn activation_may_publish(
    completed_generation: u64,
    current_generation: u64,
    stopping: bool,
) -> bool {
    completed_generation == current_generation && !stopping
}

#[cfg(all(test, unix))]
#[allow(clippy::items_after_test_module)] // test module precedes staged helpers; moving them would churn the file
mod tests {
    use super::{
        activation_may_publish, bind_control_socket, control_socket_path, ensure_control_directory,
        log_agent_ready, log_session_teardown, log_wall_clock_expired, prepare_control_socket,
        remove_owned_socket, wall_clock_expired_since,
    };
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    #[test]
    fn stop_invalidates_in_flight_activation_result() {
        assert!(activation_may_publish(7, 7, false));
        assert!(!activation_may_publish(7, 8, true));
        assert!(!activation_may_publish(7, 7, true));
    }

    #[test]
    fn compact_socket_path_is_independent_of_long_state_paths() {
        let run_id = "0123456789abcdef0123456789abcdef";
        let socket = control_socket_path(run_id).unwrap();
        assert!(socket.as_os_str().as_encoded_bytes().len() < 104);
        assert_eq!(
            socket.file_name().unwrap().to_string_lossy(),
            format!("{run_id}.sock")
        );
        assert!(socket.starts_with("/tmp"));
    }

    #[test]
    fn unsafe_runtime_socket_directory_is_rejected_without_chmod() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("vmcrate-unsafe-{nonce}"));
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).unwrap();
        let socket = directory.join("0123456789abcdef0123456789abcdef.sock");
        assert!(ensure_control_directory(&socket).is_err());
        assert_eq!(
            fs::symlink_metadata(&directory)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn preflight_preserves_an_existing_path() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let run_id = format!("{nonce:032x}");
        let socket = prepare_control_socket(&run_id).unwrap();
        fs::write(&socket, b"owned by another process").unwrap();
        assert!(prepare_control_socket(&run_id).is_err());
        assert_eq!(fs::read(&socket).unwrap(), b"owned by another process");
        fs::remove_file(socket).unwrap();
    }

    #[test]
    fn private_control_socket_binds_and_removes_only_its_inode() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let run_id = format!("{nonce:032x}");
        let socket = prepare_control_socket(&run_id).unwrap();
        let (_listener, identity) = bind_control_socket(&socket).unwrap();
        remove_owned_socket(&socket, identity);
        assert!(fs::symlink_metadata(&socket).is_err());
    }

    /// The C3 budget caps the run's TOTAL lifetime: every individual
    /// operation here stays far under the 3600 s budget (six 10-minute
    /// operations), yet the cumulative total still expires exactly at the
    /// budget.
    #[test]
    fn wall_clock_budget_caps_total_lifetime_not_individual_ops() {
        let started = Instant::now();
        let mut now = started;
        for _ in 0..5 {
            now += Duration::from_secs(600);
            assert_eq!(
                wall_clock_expired_since(started, 3600, now),
                None,
                "each individual operation is far under the budget"
            );
        }
        now += Duration::from_secs(600);
        let elapsed = wall_clock_expired_since(started, 3600, now)
            .expect("the cumulative total must expire at the budget");
        assert_eq!(elapsed, Duration::from_secs(3600));
    }

    /// The wall-clock audit trail lands in the run's state log (the same
    /// paths `logging::init_paths` sets up for the worker): one structured
    /// event with run_id and elapsed, plus the plain-text audit line. Shim
    /// test only — no live expiry claim.
    #[test]
    fn wall_clock_agent_ready_and_teardown_events_reach_the_state_log() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        let state_dir = std::path::Path::new(&base)
            .join("Dev")
            .join(format!("vmcrate-metrics-{nonce}"));
        fs::create_dir_all(state_dir.join("logs")).unwrap();
        let run_id = format!("{nonce:032x}");

        log_wall_clock_expired(
            &state_dir,
            "sandbox-metrics",
            &run_id,
            Duration::from_secs(3601),
        );
        log_agent_ready(
            &state_dir,
            "sandbox-metrics",
            &run_id,
            Duration::from_secs(42),
        );
        log_session_teardown(
            &state_dir,
            "sandbox-metrics",
            &run_id,
            Duration::from_secs(3),
        );

        let events = fs::read_to_string(state_dir.join("logs/events.jsonl")).unwrap();
        let kinds: Vec<(String, String, String)> = events
            .lines()
            .map(|line| {
                let value: serde_json::Value = serde_json::from_str(line).unwrap();
                (
                    value["kind"].as_str().unwrap().to_owned(),
                    value["run_id"].as_str().unwrap().to_owned(),
                    value["elapsed_secs"].as_str().unwrap().to_owned(),
                )
            })
            .collect();
        assert_eq!(
            kinds,
            vec![
                ("wall_clock_expired".into(), run_id.clone(), "3601".into()),
                ("agent_ready".into(), run_id.clone(), "42".into()),
                ("session_teardown".into(), run_id.clone(), "3".into()),
            ]
        );
        let audit = fs::read_to_string(state_dir.join("logs/audit.log")).unwrap();
        assert!(
            audit.contains(&format!(
                "wall_clock_expired sandbox-metrics run_id={run_id} elapsed_secs=3601"
            )),
            "{audit}"
        );
        assert_eq!(audit.lines().count(), 1, "one audit line per expiry");

        fs::remove_dir_all(state_dir).unwrap();
    }
}

#[cfg(unix)]
fn activate_agent(
    config: &RuntimeConfig,
    policy: &PolicyState,
    spec: &AgentLaunchSpec,
    run_token: &str,
) -> Result<BridgeHandle> {
    let provider_id = config
        .provider_id
        .as_deref()
        .ok_or_else(|| anyhow!("run has no configured provider"))?;
    let provider = ProviderStore::new(&config.state_dir)?.inspect(provider_id)?;
    let transport = TartGuestTransport::new(config.tart_bin.clone(), config.vm_name.clone())?;
    let bridge = BrokerBridge::start(
        Arc::new(transport.clone()),
        BrokerConfig {
            state_dir: config.state_dir.clone(),
            provider_id: provider_id.to_owned(),
            guest_bridge_path: config.guest_bridge_path.clone(),
            guest_port: config.guest_port,
            model: provider.model.clone(),
        },
        policy.clone(),
    )?;
    if let Err(error) = crate::sandbox_session::start_direct(
        &transport,
        spec,
        &provider.model,
        config.guest_port,
        run_token,
    ) {
        let mut bridge = bridge;
        let _ = bridge.shutdown();
        return Err(error).context("cannot start pinned guest agent session");
    }
    Ok(bridge)
}

#[cfg(unix)]
fn validate_start_phase(config: &RuntimeConfig) -> Result<()> {
    let record = crate::commands::run::load_run_record(&config.state_dir, &config.vm_name)?
        .ok_or_else(|| anyhow!("sandbox run record disappeared before runtime startup"))?;
    if record.identity.run_id != config.run_id {
        bail!("sandbox run identity changed before runtime startup");
    }
    if !matches!(
        record.phase,
        crate::commands::run::RunPhase::Created | crate::commands::run::RunPhase::Bootstrapping
    ) {
        bail!(
            "sandbox runtime refuses startup from phase {:?}",
            record.phase
        );
    }
    Ok(())
}

#[cfg(unix)]
fn validate_agent_spec(config: &RuntimeConfig, spec: &AgentLaunchSpec) -> Result<()> {
    if spec.run_id != config.run_id {
        bail!("agent launch request has a mismatched run ID");
    }
    let record = crate::commands::run::load_run_record(&config.state_dir, &config.vm_name)?
        .ok_or_else(|| anyhow!("sandbox run record disappeared before agent activation"))?;
    if record.identity.run_id != config.run_id {
        bail!("agent launch run identity changed");
    }
    let profile = RunProfile::load(&config.profile_manifest_path)?;
    if profile.fingerprint != config.profile_fingerprint || profile.id != record.identity.profile_id
    {
        bail!("agent launch profile does not match persisted run identity");
    }
    let expected = AgentLaunchSpec::pinned(&record.identity, &profile, &spec.cwd)?;
    if &expected != spec {
        bail!("agent launch spec differs from pinned profile and run identity");
    }
    if spec.agent == AgentKind::Codex && spec.ready_probe != AgentReadyProbe::CodexVersion {
        bail!("Codex readiness probe does not match profile");
    }
    Ok(())
}

/// Unix mode-bit privacy check (`mode & 077 == 0`). Windows has no POSIX bits
/// to check here; every worker entry point (`spawn_runtime`, `serve`, the
/// control socket path) already fails closed before configs are loaded.
#[cfg(unix)]
fn private_mode_ok(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o077 == 0
}

#[cfg(not(unix))]
fn private_mode_ok(_metadata: &fs::Metadata) -> bool {
    true
}

fn load_config(path: &Path) -> Result<RuntimeConfig> {
    let meta = fs::symlink_metadata(path).context("cannot inspect sandbox runtime config")?;
    if !meta.is_file()
        || meta.file_type().is_symlink()
        || !private_mode_ok(&meta)
        || meta.len() > MAX_CONFIG_BYTES
    {
        bail!("sandbox runtime config must be a private regular file no larger than 64 KiB");
    }
    let config: RuntimeConfig =
        serde_json::from_slice(&fs::read(path)?).context("invalid sandbox runtime config")?;
    if config.schema != 1 {
        bail!("unsupported sandbox runtime config schema");
    }
    let expected_config =
        crate::commands::run::run_record_path(&config.state_dir, &config.vm_name)?
            .with_file_name("runtime.json");
    if path != expected_config {
        bail!("sandbox runtime config path does not match the run identity path");
    }
    validate_socket_run_id(&config.run_id)?;
    if config.vm_name.is_empty()
        || config.vm_name.contains('/')
        || config.vm_name.bytes().any(|b| b.is_ascii_control())
    {
        bail!("invalid sandbox runtime VM name");
    }
    if config.provider_id.as_ref().is_some_and(|id| {
        id.is_empty()
            || id.len() > 48
            || !id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    }) {
        bail!("invalid sandbox runtime provider ID");
    }
    if config.runtime_dir.as_os_str().is_empty()
        || !config.runtime_dir.is_absolute()
        || !config.control_socket.is_absolute()
        || !config.state_dir.is_absolute()
    {
        bail!("sandbox runtime paths must be absolute");
    }
    let expected_socket = control_socket_path(&config.run_id)?;
    if config.control_socket != expected_socket {
        bail!("sandbox runtime control socket path does not match the trusted run-ID path");
    }
    ensure_control_directory(&expected_socket)?;
    let expected_record =
        crate::commands::run::run_record_path(&config.state_dir, &config.vm_name)?;
    if config.run_record_path != expected_record {
        bail!("sandbox runtime run record path does not match VM identity path");
    }
    if !config.profile_manifest_path.is_absolute() {
        bail!("sandbox profile manifest path must be absolute");
    }
    let profile = RunProfile::load(&config.profile_manifest_path)?;
    if profile.fingerprint != config.profile_fingerprint {
        bail!("sandbox runtime profile fingerprint does not match the manifest");
    }
    if !config.profile_fingerprint.starts_with("sha256:")
        || config.profile_fingerprint.len() != 71
        || !config.profile_fingerprint[7..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
    {
        bail!("invalid sandbox runtime profile fingerprint");
    }
    let dir = fs::symlink_metadata(&config.runtime_dir)
        .context("sandbox runtime directory does not exist")?;
    if !dir.is_dir() || dir.file_type().is_symlink() || !private_mode_ok(&dir) {
        bail!("sandbox runtime directory must be a real private directory");
    }
    if !config.guest_bridge_path.is_absolute() || config.guest_port == 0 {
        bail!("guest bridge path must be absolute and port must be nonzero");
    }
    if config.guest_bridge_path != Path::new("/usr/local/lib/vmcrate/bridge.py") {
        bail!("sandbox guest bridge path does not match the pinned profile location");
    }
    if config.wall_clock_timeout_secs == 0 {
        bail!("sandbox runtime wall_clock_timeout_secs must be positive");
    }
    validate_run_ownership(&config)?;
    Ok(config)
}

fn validate_run_ownership(config: &RuntimeConfig) -> Result<()> {
    let record = crate::commands::run::load_run_record(&config.state_dir, &config.vm_name)?
        .ok_or_else(|| anyhow!("sandbox run record is missing; refusing VM launch or adoption"))?;
    let identity = &record.identity;
    if identity.name != config.vm_name
        || identity.run_id != config.run_id
        || identity.profile_fingerprint != config.profile_fingerprint
        || identity.policy_profile_id != "host-mediated-v1"
        || identity.provider_id != config.provider_id.clone().unwrap_or_default()
    {
        bail!("sandbox runtime configuration does not match the persisted run identity");
    }
    let state = crate::state::State::new(&config.state_dir);
    let conf_path = state.conf_file(&config.vm_name);
    let metadata = fs::symlink_metadata(&conf_path).context("sandbox VM metadata is missing")?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || !private_mode_ok(&metadata) {
        bail!("sandbox VM metadata must be a private regular file");
    }
    let values = state.read_conf(&config.vm_name)?;
    if values.get("RUN_ID").map(String::as_str) != Some(config.run_id.as_str())
        || values.get("RUN_NETWORK_POLICY").map(String::as_str) != Some("host-mediated-v1")
    {
        bail!(
            "sandbox VM metadata run ID or network policy does not match; refusing launch or adoption"
        );
    }
    Ok(())
}

#[cfg(unix)]
fn bind_control_socket(path: &Path) -> Result<(UnixListener, (u64, u64, u32))> {
    ensure_control_directory(path)?;
    match fs::symlink_metadata(path) {
        Ok(_) => bail!("sandbox runtime control socket path already exists"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("cannot inspect sandbox runtime socket path"),
    }
    let listener =
        UnixListener::bind(path).context("cannot bind sandbox runtime control socket")?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    let meta = fs::symlink_metadata(path)?;
    Ok((listener, (meta.dev(), meta.ino(), meta.uid())))
}

#[cfg(unix)]
fn remove_owned_socket(path: &Path, identity: (u64, u64, u32)) {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_socket()
        && (meta.dev(), meta.ino(), meta.uid()) == identity
    {
        let _ = fs::remove_file(path);
    }
}

#[cfg(unix)]
fn write_json_line(stream: &mut UnixStream, value: &impl Serialize) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > MAX_CONTROL_BYTES {
        bail!("runtime control message exceeds limit");
    }
    stream.write_all(&bytes)?;
    stream.write_all(b"\n")?;
    Ok(())
}

#[cfg(unix)]
fn read_json_line<T: for<'de> Deserialize<'de>>(stream: &mut UnixStream) -> Result<T> {
    let reader = BufReader::new(stream);
    let mut bytes = Vec::new();
    reader
        .take((MAX_CONTROL_BYTES + 1) as u64)
        .read_until(b'\n', &mut bytes)?;
    if bytes.is_empty() || bytes.len() > MAX_CONTROL_BYTES || bytes.last() != Some(&b'\n') {
        bail!("invalid runtime control message length");
    }
    serde_json::from_slice(&bytes[..bytes.len() - 1]).context("invalid runtime control JSON")
}

#[cfg(unix)]
fn nonce() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
}
