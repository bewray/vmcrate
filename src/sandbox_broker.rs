//! Host-side provider credential storage and strict broker wire envelopes.
//!
//! Provider keys are kept outside the generic per-VM secret tree. This module
//! never imports environment variables, Codex auth files, or guest-supplied
//! provider URLs. Network execution is layered on the runtime's Tart stdio
//! transport; the transport itself owns VM process lifecycle.

#![allow(dead_code)] // staged broker surface; exercised by the live beta network gate.

use anyhow::{Context, Result, bail};
use serde::Deserializer;
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::ErrorKind;
use std::io::{Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use std::time::Instant;

use crate::guest_transport::{
    CancellationToken, GuestExecStream, GuestStreamError, GuestStreamFactory, StreamLimits,
};
use crate::network_policy::PolicyState;

pub const WIRE_VERSION: u32 = 1;
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;
pub const MAX_CHUNK_BYTES: usize = 48 * 1024;
pub const MAX_REQUEST_BODY: usize = 4 * 1024 * 1024;
pub const MAX_RESPONSE_BODY: usize = 64 * 1024 * 1024;
const MAX_ACTIVE_REQUESTS: usize = 8;
const HELLO_TIMEOUT: Duration = Duration::from_secs(30);
const FRAME_ASSEMBLY_TIMEOUT: Duration = Duration::from_secs(5);
const BRIDGE_IO_TIMEOUT: Duration = Duration::from_millis(100);
const MAX_BRIDGE_SESSION_BYTES: usize = 8 * 1024 * 1024 * 1024;
/// A network-worker hand-off may retry for at most this long; after that the
/// pump fails only that stream instead of stalling every stream.
const NETWORK_QUEUE_TIMEOUT: Duration = Duration::from_secs(2);
/// Bound on remembered backpressure-aborted stream ids. Late guest frames for
/// them are ignored, so one slow destination cannot abort the bridge.
const MAX_ABORTED_NETWORK_STREAMS: usize = 64;

#[derive(Debug, Clone)]
pub struct BrokerConfig {
    pub state_dir: PathBuf,
    pub provider_id: String,
    pub guest_bridge_path: PathBuf,
    pub guest_port: u16,
    pub model: String,
}

pub struct BrokerBridge;

pub struct BridgeHandle {
    ready: bool,
    cancel: CancellationToken,
    policy: Arc<RwLock<PolicyState>>,
    port_control: mpsc::SyncSender<PortControl>,
    next_port_id: Arc<AtomicU64>,
    worker: Option<JoinHandle<Result<()>>>,
}

enum PortControl {
    Open {
        id: String,
        guest_port: u16,
        events: mpsc::SyncSender<PortEvent>,
        ack: mpsc::SyncSender<Result<()>>,
    },
    HostData {
        id: String,
        seq: u32,
        data: Vec<u8>,
    },
    HostHalfClose {
        id: String,
    },
    Close {
        id: String,
    },
}
enum PortEvent {
    Data(u32, Vec<u8>),
    HalfClosed,
    Closed,
    Error(String),
}

pub struct GuestPortStream {
    id: String,
    control: mpsc::SyncSender<PortControl>,
    events: mpsc::Receiver<PortEvent>,
    cancel: CancellationToken,
    next_seq: u32,
    next_read_seq: u32,
    pending: std::collections::VecDeque<u8>,
}

impl BrokerBridge {
    /// Start one persistent Tart stdio bridge. Readiness requires its v1 hello
    /// frame within [`HELLO_TIMEOUT`]; VM/network ownership remains with the supplied transport owner.
    pub fn start(
        transport: Arc<dyn GuestStreamFactory>,
        config: BrokerConfig,
        policy: PolicyState,
    ) -> Result<BridgeHandle> {
        validate_provider_id(&config.provider_id)?;
        validate_config(&ProviderConfig {
            kind: ProviderKind::LocalResponses { port: 1 },
            model: config.model.clone(),
            max_output_tokens: 8192,
        })?;
        if !config.guest_bridge_path.is_absolute() || config.guest_port == 0 {
            bail!("broker bridge path must be absolute and listener port nonzero");
        }
        let argv = [
            OsString::from("python3"),
            config.guest_bridge_path.as_os_str().to_owned(),
            OsString::from("--port"),
            config.guest_port.to_string().into(),
            OsString::from("--model"),
            config.model.clone().into(),
        ];
        let mut stream = transport.spawn_stream(
            &argv,
            StreamLimits {
                total_timeout: None,
                max_total_bytes: MAX_BRIDGE_SESSION_BYTES,
            },
        )?;
        let hello = read_wire_frame(
            &mut stream,
            // Fresh CI VMs may verify the interpreter signature on first exec.
            // Keep frame assembly tight because it guards an already-flowing stream.
            Instant::now() + HELLO_TIMEOUT,
            &CancellationToken::default(),
        )
        .map_err(|error| {
            anyhow::anyhow!(
                "guest broker bridge did not send its hello frame: {error}; {}",
                transport
                    .startup_diagnostics()
                    .unwrap_or_else(|| "startup diagnostics unavailable".into())
            )
        })?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "guest broker bridge did not send its hello frame; {}",
                transport
                    .startup_diagnostics()
                    .unwrap_or_else(|| "startup diagnostics unavailable".into())
            )
        })?;
        match hello {
            WireMessage::Hello {
                v: WIRE_VERSION,
                bridge_version: WIRE_VERSION,
            } => {}
            _ => bail!("guest broker bridge protocol handshake failed"),
        }
        let cancel = stream.cancellation_token();
        let shared_policy = Arc::new(RwLock::new(policy));
        let worker_policy = shared_policy.clone();
        let worker_cancel = cancel.clone();
        let worker_config = config.clone();
        let (port_control, port_rx) = mpsc::sync_channel(32);
        let next_port_id = Arc::new(AtomicU64::new(1));
        let worker = thread::Builder::new()
            .name("vmcrate-broker-bridge".into())
            .spawn(move || {
                bridge_loop(stream, worker_config, worker_policy, worker_cancel, port_rx)
            })
            .context("cannot start broker frame pump")?;
        Ok(BridgeHandle {
            ready: true,
            cancel,
            policy: shared_policy,
            port_control,
            next_port_id,
            worker: Some(worker),
        })
    }
}

impl BridgeHandle {
    pub fn ready(&self) -> bool {
        self.ready
    }
    pub fn update_policy(&self, policy: PolicyState) -> Result<()> {
        *self
            .policy
            .write()
            .map_err(|_| anyhow::anyhow!("broker policy lock poisoned"))? = policy;
        Ok(())
    }
    /// Open one fixed guest-loopback port after the runtime accepts a
    /// connection on its host-owned 127.0.0.1 listener.
    pub fn open_guest_port(&self, guest_port: u16) -> Result<GuestPortStream> {
        if guest_port == 0 {
            bail!("guest port must be nonzero");
        }
        let serial = self.next_port_id.fetch_add(1, Ordering::Relaxed);
        let id = format!("p{serial:x}");
        let (events_tx, events_rx) = mpsc::sync_channel(8);
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        self.port_control
            .send(PortControl::Open {
                id: id.clone(),
                guest_port,
                events: events_tx,
                ack: ack_tx,
            })
            .map_err(|_| anyhow::anyhow!("broker frame pump is closed"))?;
        ack_rx
            .recv_timeout(Duration::from_secs(10))
            .map_err(|_| anyhow::anyhow!("guest loopback port did not become ready"))??;
        Ok(GuestPortStream {
            id,
            control: self.port_control.clone(),
            events: events_rx,
            cancel: self.cancel.clone(),
            next_seq: 0,
            next_read_seq: 0,
            pending: std::collections::VecDeque::new(),
        })
    }
    pub fn shutdown(&mut self) -> Result<()> {
        self.cancel.cancel();
        if let Some(worker) = self.worker.take() {
            match worker.join() {
                Ok(result) => result?,
                Err(_) => bail!("broker frame pump panicked"),
            }
        }
        Ok(())
    }
}

impl GuestPortStream {
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn write_data(&mut self, bytes: &[u8], deadline: Instant) -> Result<()> {
        for chunk in bytes.chunks(MAX_CHUNK_BYTES) {
            if self.cancel.is_cancelled() {
                bail!("guest port stream was cancelled");
            }
            if Instant::now() >= deadline {
                bail!("guest port stream write timed out");
            }
            send_port_control(
                &self.control,
                PortControl::HostData {
                    id: self.id.clone(),
                    seq: self.next_seq,
                    data: chunk.to_vec(),
                },
                deadline,
                &self.cancel,
            )?;
            self.next_seq = self
                .next_seq
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("guest port sequence overflow"))?;
        }
        Ok(())
    }
    pub fn read_data(&mut self, buffer: &mut [u8], deadline: Instant) -> Result<usize> {
        self.read_data_poll(buffer, deadline)?
            .ok_or_else(|| anyhow::anyhow!("guest port stream read timed out"))
    }
    /// `None` means no bytes before deadline; `Some(0)` means guest half-close.
    pub fn read_data_poll(
        &mut self,
        buffer: &mut [u8],
        deadline: Instant,
    ) -> Result<Option<usize>> {
        if buffer.is_empty() {
            return Ok(Some(0));
        }
        if self.pending.is_empty() {
            match self
                .events
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            {
                Ok(PortEvent::Data(seq, data)) => {
                    if seq != self.next_read_seq {
                        bail!("guest port receive sequence mismatch");
                    }
                    self.next_read_seq = self
                        .next_read_seq
                        .checked_add(1)
                        .ok_or_else(|| anyhow::anyhow!("guest port receive sequence overflow"))?;
                    self.pending.extend(data);
                }
                Ok(PortEvent::HalfClosed | PortEvent::Closed) => return Ok(Some(0)),
                Ok(PortEvent::Error(code)) => bail!("guest port stream failed: {code}"),
                Err(mpsc::RecvTimeoutError::Timeout) => return Ok(None),
                Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(Some(0)),
            }
        }
        let amount = buffer.len().min(self.pending.len());
        for byte in &mut buffer[..amount] {
            *byte = self.pending.pop_front().expect("bounded pending data");
        }
        Ok(Some(amount))
    }
    pub fn half_close_write(&self) -> Result<()> {
        send_port_control(
            &self.control,
            PortControl::HostHalfClose {
                id: self.id.clone(),
            },
            Instant::now() + Duration::from_secs(2),
            &self.cancel,
        )
    }
    pub fn close(&self) {
        let _ = send_port_control(
            &self.control,
            PortControl::Close {
                id: self.id.clone(),
            },
            Instant::now() + Duration::from_secs(1),
            &self.cancel,
        );
    }
}

impl Drop for GuestPortStream {
    fn drop(&mut self) {
        self.close();
    }
}

fn send_port_control(
    tx: &mpsc::SyncSender<PortControl>,
    mut message: PortControl,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<()> {
    loop {
        if cancel.is_cancelled() {
            bail!("guest port stream was cancelled");
        }
        match tx.try_send(message) {
            Ok(()) => return Ok(()),
            Err(mpsc::TrySendError::Disconnected(_)) => bail!("broker frame pump is closed"),
            Err(mpsc::TrySendError::Full(returned)) => message = returned,
        }
        if Instant::now() >= deadline {
            bail!("guest port control queue is full");
        }
        thread::sleep(Duration::from_millis(2));
    }
}

impl Drop for BridgeHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

/// Outcome of a non-blocking hand-off to one network worker.
enum NetworkQueueError {
    /// The bounded queue stayed full through the deadline.
    Backpressure,
    /// The worker exited or the bridge is shutting down.
    Closed,
}

/// Hand a guest frame to its per-stream network worker without letting a slow
/// destination freeze the single-threaded bridge pump.
///
/// `SyncSender::send` on the worker's small queue (`sync_channel(8)`) blocks
/// until the worker drains a chunk, which can take up to ~2s on a slow socket.
/// The pump also serves provider responses and every published host port, and
/// a guest can reach this path with a single granted destination. Retrying
/// `try_send` until a short deadline preserves per-stream ordering across
/// ordinary bursts; callers that see `Backpressure` fail only that stream,
/// keeping the pump and all other streams alive.
fn try_send_network_input(
    tx: &mpsc::SyncSender<NetworkInput>,
    mut message: NetworkInput,
    deadline: Instant,
    cancel: &CancellationToken,
) -> std::result::Result<(), NetworkQueueError> {
    loop {
        if cancel.is_cancelled() {
            return Err(NetworkQueueError::Closed);
        }
        match tx.try_send(message) {
            Ok(()) => return Ok(()),
            Err(mpsc::TrySendError::Disconnected(_)) => {
                return Err(NetworkQueueError::Closed);
            }
            Err(mpsc::TrySendError::Full(returned)) => message = returned,
        }
        if Instant::now() >= deadline {
            return Err(NetworkQueueError::Backpressure);
        }
        thread::sleep(Duration::from_millis(2));
    }
}

/// Forget one network stream and remember it briefly so late in-flight guest
/// frames are ignored instead of aborting the bridge.
fn abort_network_stream(
    active: &mut std::collections::HashMap<String, mpsc::SyncSender<NetworkInput>>,
    aborted: &mut std::collections::VecDeque<String>,
    stream_id: &str,
) {
    active.remove(stream_id);
    aborted.push_back(stream_id.to_owned());
    if aborted.len() > MAX_ABORTED_NETWORK_STREAMS {
        aborted.pop_front();
    }
}

fn bridge_loop(
    mut stream: GuestExecStream,
    config: BrokerConfig,
    policy: Arc<RwLock<PolicyState>>,
    cancel: CancellationToken,
    port_rx: mpsc::Receiver<PortControl>,
) -> Result<()> {
    let store = ProviderStore::new(&config.state_dir)?;
    // Host-side secret registry for policy-bound provider credentials (C2).
    // Resolutions happen per request inside the provider workers below.
    let secrets = crate::secret_provider::SecretProviders::default();
    let (event_tx, event_rx) = mpsc::sync_channel::<PumpEvent>(32);
    let mut active_requests = std::collections::HashSet::new();
    let mut active_network =
        std::collections::HashMap::<String, mpsc::SyncSender<NetworkInput>>::new();
    // Streams failed under backpressure; late in-flight frames for them are
    // ignored instead of being treated as unknown-stream protocol errors.
    let mut aborted_network = std::collections::VecDeque::<String>::new();
    let mut ports = std::collections::HashMap::<String, PortRoute>::new();
    loop {
        if cancel.is_cancelled() {
            break;
        }
        loop {
            match event_rx.try_recv() {
                Ok(PumpEvent::Frame(frame)) => write_wire_frame(
                    &mut stream,
                    &frame,
                    Instant::now() + Duration::from_secs(2),
                    &cancel,
                )?,
                Ok(PumpEvent::ProviderDone(id)) => {
                    active_requests.remove(&id);
                }
                Ok(PumpEvent::NetworkDone(id)) => {
                    active_network.remove(&id);
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    bail!("broker worker event channel closed")
                }
            }
        }
        loop {
            match port_rx.try_recv() {
                Ok(PortControl::Open {
                    id,
                    guest_port,
                    events,
                    ack,
                }) => {
                    if ports.len() >= 8 || ports.contains_key(&id) {
                        let _ = ack.send(Err(anyhow::anyhow!("guest port stream limit reached")));
                        continue;
                    }
                    ports.insert(
                        id.clone(),
                        PortRoute {
                            events,
                            ack: Some(ack),
                            next_guest_seq: 0,
                            next_host_seq: 0,
                        },
                    );
                    write_wire_frame(
                        &mut stream,
                        &WireMessage::PortOpen {
                            v: WIRE_VERSION,
                            stream_id: id,
                            guest_port,
                        },
                        Instant::now() + Duration::from_secs(2),
                        &cancel,
                    )?;
                }
                Ok(PortControl::HostData { id, seq, data }) => {
                    use base64::Engine;
                    if let Some(route) = ports.get_mut(&id) {
                        if seq != route.next_host_seq
                            || data.is_empty()
                            || data.len() > MAX_CHUNK_BYTES
                        {
                            bail!("host port stream sequence or size mismatch");
                        }
                        route.next_host_seq = route
                            .next_host_seq
                            .checked_add(1)
                            .ok_or_else(|| anyhow::anyhow!("host port sequence overflow"))?;
                        write_wire_frame(
                            &mut stream,
                            &WireMessage::PortData {
                                v: WIRE_VERSION,
                                stream_id: id,
                                seq,
                                data_b64: base64::engine::general_purpose::STANDARD.encode(data),
                            },
                            Instant::now() + Duration::from_secs(2),
                            &cancel,
                        )?;
                    }
                }
                Ok(PortControl::HostHalfClose { id }) => {
                    if ports.contains_key(&id) {
                        write_wire_frame(
                            &mut stream,
                            &WireMessage::PortHalfClose {
                                v: WIRE_VERSION,
                                stream_id: id,
                                direction: "host".into(),
                            },
                            Instant::now() + Duration::from_secs(2),
                            &cancel,
                        )?;
                    }
                }
                Ok(PortControl::Close { id }) => {
                    if let Some(route) = ports.remove(&id) {
                        let _ = route.events.try_send(PortEvent::Closed);
                    }
                    let _ = write_wire_frame(
                        &mut stream,
                        &WireMessage::PortClose {
                            v: WIRE_VERSION,
                            stream_id: id,
                        },
                        Instant::now() + Duration::from_secs(2),
                        &cancel,
                    );
                }
                Err(mpsc::TryRecvError::Empty) | Err(mpsc::TryRecvError::Disconnected) => break,
            }
        }
        let Some(message) =
            read_wire_frame(&mut stream, Instant::now() + BRIDGE_IO_TIMEOUT, &cancel)?
        else {
            continue;
        };
        message.validate()?;
        match message {
            WireMessage::ProviderRequest {
                request_id,
                route,
                body_len,
                stream: true,
                ..
            } if route == "/v1/responses" => {
                if active_requests.len() >= MAX_ACTIVE_REQUESTS
                    || !active_requests.insert(request_id.clone())
                {
                    write_wire_frame(
                        &mut stream,
                        &WireMessage::Error {
                            v: WIRE_VERSION,
                            request_id: Some(request_id),
                            stream_id: None,
                            code: "concurrency_limit".into(),
                        },
                        Instant::now() + Duration::from_secs(2),
                        &cancel,
                    )?;
                    continue;
                }
                let body = read_provider_body(&mut stream, &request_id, body_len, &cancel)?;
                let tx = event_tx.clone();
                let store_worker = store.clone();
                let state_dir = config.state_dir.clone();
                let provider_id = config.provider_id.clone();
                let policy_snapshot = policy
                    .read()
                    .map_err(|_| anyhow::anyhow!("broker policy lock poisoned"))?
                    .clone();
                let secrets_worker = secrets.clone();
                let request_key = request_id.clone();
                let cancel_worker = cancel.clone();
                thread::Builder::new()
                    .name("vmcrate-provider-request".into())
                    .spawn(move || {
                        let result = broker_responses_request_cancellable(
                            &store_worker,
                            &state_dir,
                            &provider_id,
                            &request_key,
                            &body,
                            &policy_snapshot,
                            &secrets_worker,
                            &cancel_worker,
                            |frame| {
                                tx.send(PumpEvent::Frame(frame))
                                    .map_err(|_| anyhow::anyhow!("broker pump stopped"))
                            },
                        );
                        if result.is_err() {
                            let _ = tx.send(PumpEvent::Frame(WireMessage::Error {
                                v: WIRE_VERSION,
                                request_id: Some(request_key.clone()),
                                stream_id: None,
                                code: "upstream_error".into(),
                            }));
                        }
                        let _ = tx.send(PumpEvent::ProviderDone(request_key));
                    })
                    .context("cannot start bounded provider worker")?;
            }
            WireMessage::ConnectOpen {
                stream_id,
                hostname,
                port,
                ..
            } => {
                if active_network.len() >= MAX_ACTIVE_REQUESTS
                    || active_network.contains_key(&stream_id)
                {
                    write_wire_frame(
                        &mut stream,
                        &WireMessage::Error {
                            v: WIRE_VERSION,
                            request_id: None,
                            stream_id: Some(stream_id),
                            code: "concurrency_limit".into(),
                        },
                        Instant::now() + Duration::from_secs(2),
                        &cancel,
                    )?;
                    continue;
                }
                let (to_worker, from_pump) = mpsc::sync_channel(8);
                active_network.insert(stream_id.clone(), to_worker);
                let tx = event_tx.clone();
                let policy_worker = policy.clone();
                let cancel_worker = cancel.clone();
                thread::Builder::new()
                    .name("vmcrate-egress-stream".into())
                    .spawn(move || {
                        network_worker(
                            policy_worker,
                            cancel_worker,
                            tx.clone(),
                            from_pump,
                            stream_id.clone(),
                            hostname,
                            port,
                        );
                        let _ = tx.send(PumpEvent::NetworkDone(stream_id));
                    })
                    .context("cannot start bounded network worker")?;
            }
            WireMessage::Data {
                stream_id,
                seq,
                data_b64,
                ..
            } => {
                let Some(tx) = active_network.get(&stream_id).cloned() else {
                    if aborted_network.iter().any(|aborted| aborted == &stream_id) {
                        // The pump already closed this stream; ignore frames
                        // the guest had in flight instead of killing the bridge.
                        continue;
                    }
                    bail!("guest sent data for an unknown network stream");
                };
                match try_send_network_input(
                    &tx,
                    NetworkInput::Data { seq, data_b64 },
                    Instant::now() + NETWORK_QUEUE_TIMEOUT,
                    &cancel,
                ) {
                    Ok(()) => {}
                    Err(NetworkQueueError::Backpressure) => {
                        // The worker is saturated by a slow destination. Drop
                        // this stream (its worker drains and closes it) but keep
                        // the pump, provider responses, and other streams alive.
                        // No extra wire Error: the worker's Close is the single
                        // terminal frame the guest expects for this stream.
                        abort_network_stream(&mut active_network, &mut aborted_network, &stream_id);
                        tracing::warn!(
                            stream_id = %stream_id,
                            "closing broker network stream after sustained worker backpressure"
                        );
                    }
                    Err(NetworkQueueError::Closed) => {
                        abort_network_stream(&mut active_network, &mut aborted_network, &stream_id);
                    }
                }
            }
            WireMessage::Close { stream_id, .. } => {
                if let Some(tx) = active_network.get(&stream_id).cloned() {
                    match try_send_network_input(
                        &tx,
                        NetworkInput::Close,
                        Instant::now() + NETWORK_QUEUE_TIMEOUT,
                        &cancel,
                    ) {
                        Ok(()) | Err(NetworkQueueError::Closed) => {}
                        Err(NetworkQueueError::Backpressure) => {
                            // Same policy as data: drop the stream rather than
                            // stall the pump; the worker emits the Close.
                            abort_network_stream(
                                &mut active_network,
                                &mut aborted_network,
                                &stream_id,
                            );
                            tracing::warn!(
                                stream_id = %stream_id,
                                "closing broker network stream after sustained worker backpressure"
                            );
                        }
                    }
                }
            }
            WireMessage::PortReady { stream_id, ok, .. } => {
                let Some(route) = ports.get_mut(&stream_id) else {
                    bail!("guest acknowledged an unknown port stream");
                };
                if let Some(ack) = route.ack.take() {
                    let result = if ok {
                        Ok(())
                    } else {
                        Err(anyhow::anyhow!("guest loopback connection failed"))
                    };
                    let _ = ack.send(result);
                }
                if !ok {
                    ports.remove(&stream_id);
                }
            }
            WireMessage::PortData {
                stream_id,
                seq,
                data_b64,
                ..
            } => {
                use base64::Engine;
                let Some(route) = ports.get_mut(&stream_id) else {
                    bail!("guest sent data for an unknown port stream");
                };
                if seq != route.next_guest_seq {
                    bail!("guest port stream sequence mismatch");
                }
                let data = base64::engine::general_purpose::STANDARD
                    .decode(data_b64)
                    .context("invalid guest port data")?;
                if data.is_empty() || data.len() > MAX_CHUNK_BYTES {
                    bail!("guest port chunk exceeds limit");
                }
                route.next_guest_seq = route
                    .next_guest_seq
                    .checked_add(1)
                    .ok_or_else(|| anyhow::anyhow!("guest port sequence overflow"))?;
                if route.events.try_send(PortEvent::Data(seq, data)).is_err() {
                    ports.remove(&stream_id);
                    write_wire_frame(
                        &mut stream,
                        &WireMessage::PortClose {
                            v: WIRE_VERSION,
                            stream_id,
                        },
                        Instant::now() + Duration::from_secs(2),
                        &cancel,
                    )?;
                }
            }
            WireMessage::PortHalfClose {
                stream_id,
                direction,
                ..
            } if direction == "guest" => {
                if let Some(route) = ports.get(&stream_id)
                    && route.events.try_send(PortEvent::HalfClosed).is_err()
                {
                    ports.remove(&stream_id);
                    write_wire_frame(
                        &mut stream,
                        &WireMessage::PortClose {
                            v: WIRE_VERSION,
                            stream_id,
                        },
                        Instant::now() + Duration::from_secs(2),
                        &cancel,
                    )?;
                }
            }
            WireMessage::PortClose { stream_id, .. } => {
                if let Some(route) = ports.remove(&stream_id) {
                    let _ = route.events.try_send(PortEvent::Closed);
                }
            }
            _ => bail!("guest sent a broker frame that is invalid in the current state"),
        }
    }
    stream.close_stdin();
    let _ = stream.wait(Instant::now() + Duration::from_secs(3));
    Ok(())
}

fn read_wire_frame(
    stream: &mut GuestExecStream,
    idle_deadline: Instant,
    cancel: &CancellationToken,
) -> Result<Option<WireMessage>> {
    let mut bytes = [0u8; 4];
    let mut first = [0u8; 1];
    match stream.read_some(&mut first, idle_deadline) {
        Ok(0) => return Ok(None),
        Ok(_) => bytes[0] = first[0],
        Err(GuestStreamError::Timeout) => return Ok(None),
        Err(GuestStreamError::Cancelled) if cancel.is_cancelled() => return Ok(None),
        Err(error) => return Err(anyhow::anyhow!("broker stream read failed: {error}")),
    }
    let frame_deadline = Instant::now() + FRAME_ASSEMBLY_TIMEOUT;
    read_exact_guest(stream, &mut bytes[1..], frame_deadline, cancel)?;
    let size = u32::from_be_bytes(bytes) as usize;
    if size == 0 || size > MAX_FRAME_BYTES {
        bail!("invalid broker frame length");
    }
    let mut frame = Vec::with_capacity(size + 4);
    frame.extend_from_slice(&bytes);
    frame.resize(size + 4, 0);
    read_exact_guest(stream, &mut frame[4..], frame_deadline, cancel)?;
    Ok(Some(decode_frame(&frame)?))
}

fn read_exact_guest(
    stream: &mut GuestExecStream,
    mut dst: &mut [u8],
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<()> {
    while !dst.is_empty() {
        match stream.read_some(dst, deadline) {
            Ok(0) => bail!("guest broker stream closed mid-frame"),
            Ok(n) => {
                let (_, rest) = dst.split_at_mut(n);
                dst = rest;
            }
            Err(GuestStreamError::Timeout) => bail!("broker frame assembly deadline exceeded"),
            Err(GuestStreamError::Cancelled) if cancel.is_cancelled() => {
                bail!("broker stream cancelled mid-frame")
            }
            Err(error) => bail!("broker stream read failed: {error}"),
        }
    }
    Ok(())
}

fn write_wire_frame(
    stream: &mut GuestExecStream,
    message: &WireMessage,
    deadline: Instant,
    _cancel: &CancellationToken,
) -> Result<()> {
    let bytes = encode_frame(message)?;
    stream
        .write_all(&bytes, deadline)
        .map_err(|e| anyhow::anyhow!("broker stream write failed: {e}"))
}

fn read_provider_body(
    stream: &mut GuestExecStream,
    request_id: &str,
    body_len: usize,
    cancel: &CancellationToken,
) -> Result<Vec<u8>> {
    use base64::Engine;
    if body_len > MAX_REQUEST_BODY {
        bail!("provider request body exceeds limit");
    }
    let mut body = Vec::with_capacity(body_len);
    let mut seq = 0u32;
    while body.len() < body_len {
        let frame = read_wire_frame(stream, Instant::now() + FRAME_ASSEMBLY_TIMEOUT, cancel)?
            .ok_or_else(|| anyhow::anyhow!("guest provider body timed out"))?;
        match frame {
            WireMessage::ProviderBody {
                request_id: id,
                seq: got,
                data_b64,
                ..
            } if id == request_id && got == seq => {
                let piece = base64::engine::general_purpose::STANDARD
                    .decode(data_b64)
                    .context("invalid provider body chunk")?;
                if piece.is_empty()
                    || piece.len() > MAX_CHUNK_BYTES
                    || body.len().saturating_add(piece.len()) > body_len
                {
                    bail!("provider body chunk violates declared length");
                }
                body.extend_from_slice(&piece);
                seq = seq
                    .checked_add(1)
                    .ok_or_else(|| anyhow::anyhow!("provider body sequence overflow"))?;
            }
            _ => bail!("unexpected provider body frame"),
        }
    }
    if body.len() != body_len {
        bail!("provider body length mismatch");
    }
    Ok(body)
}

enum PumpEvent {
    Frame(WireMessage),
    ProviderDone(String),
    NetworkDone(String),
}
enum NetworkInput {
    Data { seq: u32, data_b64: String },
    Close,
}
struct PortRoute {
    events: mpsc::SyncSender<PortEvent>,
    ack: Option<mpsc::SyncSender<Result<()>>>,
    next_guest_seq: u32,
    next_host_seq: u32,
}

fn network_worker(
    policy: Arc<RwLock<PolicyState>>,
    cancel: CancellationToken,
    events: mpsc::SyncSender<PumpEvent>,
    input: mpsc::Receiver<NetworkInput>,
    stream_id: String,
    host: String,
    port: u16,
) {
    network_worker_with(
        policy,
        cancel,
        events,
        input,
        stream_id,
        host,
        port,
        |name, p| {
            let values = (name.as_str(), p)
                .to_socket_addrs()
                .context("DNS lookup failed")?
                .collect::<Vec<_>>();
            Ok(values)
        },
        connect_resolved,
    );
}

#[allow(clippy::too_many_arguments)]
fn network_worker_with<R, C>(
    policy: Arc<RwLock<PolicyState>>,
    cancel: CancellationToken,
    events: mpsc::SyncSender<PumpEvent>,
    input: mpsc::Receiver<NetworkInput>,
    stream_id: String,
    host: String,
    port: u16,
    resolver: R,
    connector: C,
) where
    R: FnOnce(String, u16) -> Result<Vec<SocketAddr>> + Send + 'static,
    C: FnOnce(&[SocketAddr]) -> Result<TcpStream>,
{
    let fail = |code: &str| {
        let _ = events.send(PumpEvent::Frame(WireMessage::Error {
            v: WIRE_VERSION,
            request_id: None,
            stream_id: Some(stream_id.clone()),
            code: code.into(),
        }));
    };
    let result = (|| -> Result<()> {
        let initial = policy
            .read()
            .map_err(|_| anyhow::anyhow!("broker policy lock poisoned"))?
            .authorize_destination(&host, port)?;
        let dns_policy = policy
            .read()
            .map_err(|_| anyhow::anyhow!("broker policy lock poisoned"))?
            .clone();
        let (grant, resolved) =
            dns_policy.resolve_granted_with(&host, port, Duration::from_secs(5), resolver)?;
        if grant.id != initial.id || grant.expires_unix != initial.expires_unix {
            bail!("network grant changed during DNS resolution");
        }
        let active = policy
            .read()
            .map_err(|_| anyhow::anyhow!("broker policy lock poisoned"))?
            .authorize(&grant.id, &host, port)?;
        if active.expires_unix != grant.expires_unix {
            bail!("network grant changed before connect");
        }
        let mut socket = connector(&resolved)?;
        socket.set_nonblocking(true)?;
        events
            .send(PumpEvent::Frame(WireMessage::ConnectReady {
                v: WIRE_VERSION,
                stream_id: stream_id.clone(),
            }))
            .map_err(|_| anyhow::anyhow!("broker pump stopped"))?;
        let mut guest_seq = 0u32;
        let mut host_seq = 0u32;
        let mut buf = [0u8; MAX_CHUNK_BYTES];
        loop {
            if cancel.is_cancelled() {
                break;
            }
            if policy
                .read()
                .map_err(|_| anyhow::anyhow!("broker policy lock poisoned"))?
                .authorize_quiet(&grant.id, &host, port)
                .is_err()
            {
                break;
            }
            match input.recv_timeout(Duration::from_millis(10)) {
                Ok(NetworkInput::Close) => break,
                Ok(NetworkInput::Data { seq, data_b64 }) => {
                    if seq != guest_seq {
                        bail!("network stream sequence mismatch");
                    }
                    use base64::Engine;
                    let bytes = base64::engine::general_purpose::STANDARD
                        .decode(data_b64)
                        .context("invalid network chunk")?;
                    if bytes.is_empty() || bytes.len() > MAX_CHUNK_BYTES {
                        bail!("network chunk violates limit");
                    }
                    guest_seq = guest_seq
                        .checked_add(1)
                        .ok_or_else(|| anyhow::anyhow!("network sequence overflow"))?;
                    write_socket(&mut socket, &bytes, Instant::now() + Duration::from_secs(2))?;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
            match socket.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    use base64::Engine;
                    events
                        .send(PumpEvent::Frame(WireMessage::Data {
                            v: WIRE_VERSION,
                            stream_id: stream_id.clone(),
                            seq: host_seq,
                            data_b64: base64::engine::general_purpose::STANDARD.encode(&buf[..n]),
                        }))
                        .map_err(|_| anyhow::anyhow!("broker pump stopped"))?;
                    host_seq = host_seq
                        .checked_add(1)
                        .ok_or_else(|| anyhow::anyhow!("network sequence overflow"))?;
                }
                Err(e)
                    if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(e).context("network grant stream read failed"),
            }
        }
        let _ = socket.shutdown(Shutdown::Both);
        Ok(())
    })();
    if result.is_err() {
        fail("connect_denied");
    } else {
        let _ = events.send(PumpEvent::Frame(WireMessage::Close {
            v: WIRE_VERSION,
            stream_id: stream_id.clone(),
        }));
    }
}

fn connect_resolved(addrs: &[SocketAddr]) -> Result<TcpStream> {
    let deadline = Instant::now() + Duration::from_secs(5);
    for addr in addrs {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        if let Ok(stream) = TcpStream::connect_timeout(addr, left) {
            return Ok(stream);
        }
    }
    bail!("cannot connect to the approved network destination")
}

fn write_socket(stream: &mut TcpStream, mut bytes: &[u8], deadline: Instant) -> Result<()> {
    while !bytes.is_empty() {
        if Instant::now() >= deadline {
            bail!("network stream write deadline exceeded");
        }
        match stream.write(bytes) {
            Ok(0) => bail!("network stream closed"),
            Ok(n) => bytes = &bytes[n..],
            Err(e) if e.kind() == ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(5)),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e).context("network grant stream write failed"),
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    OpenAi,
    LocalResponses { port: u16 },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProviderConfig {
    pub kind: ProviderKind,
    pub model: String,
    #[serde(default = "default_max_output_tokens")]
    pub max_output_tokens: u32,
}

fn default_max_output_tokens() -> u32 {
    8192
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct StoredProvider {
    schema: u32,
    kind: ProviderKind,
    model: String,
    max_output_tokens: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProviderSummary {
    pub id: String,
    pub kind: ProviderKind,
    pub model: String,
    pub max_output_tokens: u32,
    pub credential_present: bool,
}

#[derive(Debug, Clone)]
pub struct ProviderStore {
    root: PathBuf,
}

impl ProviderStore {
    pub fn new(state_dir: impl AsRef<Path>) -> Result<Self> {
        let broker_root = state_dir.as_ref().join("broker");
        secure_dir(&broker_root)?;
        let root = broker_root.join("providers");
        secure_dir(&root)?;
        Ok(Self { root })
    }

    /// Store explicit user-provided API-key bytes. Callers must read them from
    /// stdin; this method rejects control characters and never prints values.
    pub fn configure(&self, id: &str, config: ProviderConfig, credential: &[u8]) -> Result<()> {
        validate_provider_id(id)?;
        validate_config(&config)?;
        match config.kind {
            ProviderKind::OpenAi => validate_credential(credential)?,
            ProviderKind::LocalResponses { .. } if credential.is_empty() => {}
            ProviderKind::LocalResponses { .. } => {
                bail!("local Responses provider must not store a credential")
            }
        }
        let _lock = ProviderLock::acquire(&self.root, id)?;
        let stored = StoredProvider {
            schema: 1,
            kind: config.kind,
            model: config.model,
            max_output_tokens: config.max_output_tokens,
        };
        write_private_atomic(&self.config_path(id), &serde_json::to_vec_pretty(&stored)?)?;
        if credential.is_empty() {
            match fs::remove_file(self.credential_path(id)) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(e).context("cannot remove stale provider credential"),
            }
        } else {
            write_private_atomic(&self.credential_path(id), credential)?;
        }
        Ok(())
    }

    pub fn inspect(&self, id: &str) -> Result<ProviderSummary> {
        validate_provider_id(id)?;
        let _lock = ProviderLock::acquire(&self.root, id)?;
        self.read_summary(id)
    }

    pub fn list(&self) -> Result<Vec<ProviderSummary>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.root).context("cannot list host provider store")? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str().and_then(|n| n.strip_suffix(".json")) else {
                continue;
            };
            if validate_provider_id(name).is_ok() {
                out.push(self.inspect(name)?);
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    pub fn remove(&self, id: &str) -> Result<()> {
        validate_provider_id(id)?;
        let _lock = ProviderLock::acquire(&self.root, id)?;
        for path in [self.config_path(id), self.credential_path(id)] {
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(e).context("cannot remove host provider entry"),
            }
        }
        Ok(())
    }

    /// Internal request-time lookup. The returned credential bytes stay on
    /// the host and must only be used by the fixed provider adapter.
    pub(crate) fn load_for_request(&self, id: &str) -> Result<(ProviderConfig, Vec<u8>)> {
        validate_provider_id(id)?;
        let _lock = ProviderLock::acquire(&self.root, id)?;
        let summary = self.read_summary(id)?;
        let stored: StoredProvider = serde_json::from_slice(&fs::read(self.config_path(id))?)
            .context("invalid provider configuration")?;
        let credential = match stored.kind {
            ProviderKind::OpenAi => {
                if !summary.credential_present {
                    bail!(
                        "provider '{id}' has no API credential; configure it with `vmcrate provider set {id}`"
                    );
                }
                let bytes = fs::read(self.credential_path(id))
                    .context("cannot read host provider credential")?;
                validate_credential(&bytes)?;
                bytes
            }
            ProviderKind::LocalResponses { .. } => Vec::new(),
        };
        Ok((
            ProviderConfig {
                kind: stored.kind,
                model: stored.model,
                max_output_tokens: stored.max_output_tokens,
            },
            credential,
        ))
    }

    fn read_summary(&self, id: &str) -> Result<ProviderSummary> {
        let config_path = self.config_path(id);
        let meta = fs::symlink_metadata(&config_path).context("provider is not configured")?;
        if !meta.is_file() || meta.file_type().is_symlink() || !private_mode_ok(&meta) {
            bail!("provider configuration file permissions or type are unsafe");
        }
        let stored: StoredProvider = serde_json::from_slice(&fs::read(&config_path)?)
            .context("invalid provider configuration")?;
        if stored.schema != 1 {
            bail!("unsupported provider configuration schema");
        }
        let cfg = ProviderConfig {
            kind: stored.kind,
            model: stored.model.clone(),
            max_output_tokens: stored.max_output_tokens,
        };
        validate_config(&cfg)?;
        let cp = self.credential_path(id);
        let credential_present = match fs::symlink_metadata(&cp) {
            Ok(m) if m.is_file() && !m.file_type().is_symlink() && private_mode_ok(&m) => true,
            Ok(_) => bail!("provider credential file permissions or type are unsafe"),
            Err(e) if e.kind() == ErrorKind::NotFound => false,
            Err(e) => return Err(e).context("cannot inspect provider credential"),
        };
        Ok(ProviderSummary {
            id: id.to_owned(),
            kind: stored.kind,
            model: stored.model,
            max_output_tokens: stored.max_output_tokens,
            credential_present,
        })
    }

    fn config_path(&self, id: &str) -> PathBuf {
        self.root.join(format!("{id}.json"))
    }
    fn credential_path(&self, id: &str) -> PathBuf {
        self.root.join(format!("{id}.credential"))
    }
}

/// The fixed host-side destination of a provider kind. Only remote HTTPS
/// providers have one; local Responses services are loopback-bound and can
/// never carry a secret binding (bindings require canonical DNS names).
fn provider_destination(kind: &ProviderKind) -> Option<(&'static str, u16)> {
    match kind {
        ProviderKind::OpenAi => Some(("api.openai.com", 443)),
        ProviderKind::LocalResponses { .. } => None,
    }
}

/// Host-authoritative provider credential selection (C2). When the policy
/// carries a secret binding for the request destination, the ProviderStore
/// credential is replaced by the [`crate::secret_provider`] value, resolved
/// per request so rotation applies without a restart (the same re-read
/// pattern as `ProviderStore::load_for_request`).
///
/// The guest can never nominate a binding and can never supply a competing
/// credential: the broker wire envelope (`ProviderRequest`) carries only the
/// JSON body and rejects unknown fields, and the guest bridge drops the
/// guest's Authorization header by design. A guest-supplied Authorization
/// therefore cannot reach this layer at all — the fail-closed choice is that
/// the policy-resolved value is the only credential the provider route can
/// ever attach.
fn resolve_provider_credential(
    store_credential: Vec<u8>,
    policy: &PolicyState,
    secrets: &crate::secret_provider::SecretProviders,
    kind: &ProviderKind,
) -> Result<Vec<u8>> {
    let Some((host, port)) = provider_destination(kind) else {
        return Ok(store_credential);
    };
    let Some(binding) = policy.secret_binding_for(host, port, "POST", "/v1/responses") else {
        return Ok(store_credential);
    };
    let secret_ref = crate::secret_provider::SecretRef::parse(&binding.secret_ref)
        .context("policy secret binding reference is invalid")?;
    let value = secrets
        .resolve(&secret_ref)
        .context("cannot resolve the policy secret binding for the provider route")?;
    tracing::info!(
        host,
        "provider credential substituted from the host-selected secret binding"
    );
    Ok(value.expose().to_vec())
}

/// Process one complete, already framed guest request. The selected provider
/// is host-bound; credentials are re-read (or policy-substituted) for every
/// request so removal or rotation affects subsequent operations.
#[allow(clippy::too_many_arguments)] // one framed-request aggregate; splitting would scatter the request plane
pub fn broker_responses_request<F>(
    store: &ProviderStore,
    state_dir: &Path,
    provider_id: &str,
    request_id: &str,
    raw_body: &[u8],
    policy: &PolicyState,
    secrets: &crate::secret_provider::SecretProviders,
    send: F,
) -> Result<()>
where
    F: FnMut(WireMessage) -> Result<()>,
{
    broker_responses_request_cancellable(
        store,
        state_dir,
        provider_id,
        request_id,
        raw_body,
        policy,
        secrets,
        &CancellationToken::default(),
        send,
    )
}

#[allow(clippy::too_many_arguments)] // one framed-request aggregate; splitting would scatter the request plane
pub fn broker_responses_request_cancellable<F>(
    store: &ProviderStore,
    state_dir: &Path,
    provider_id: &str,
    request_id: &str,
    raw_body: &[u8],
    policy: &PolicyState,
    secrets: &crate::secret_provider::SecretProviders,
    cancel: &CancellationToken,
    mut send: F,
) -> Result<()>
where
    F: FnMut(WireMessage) -> Result<()>,
{
    valid_id(request_id)?;
    let (config, credential) = store.load_for_request(provider_id)?;
    let credential = resolve_provider_credential(credential, policy, secrets, &config.kind)?;
    let mut started = false;
    let mut sequence = 0u32;
    let result =
        forward_responses_cancellable(state_dir, &config, &credential, raw_body, cancel, |event| {
            if !started {
                send(WireMessage::ProviderResponse {
                    v: WIRE_VERSION,
                    request_id: request_id.to_owned(),
                    status: 200,
                    body_len: 0,
                    stream: true,
                })?;
                started = true;
            }
            for chunk in event.chunks(MAX_CHUNK_BYTES) {
                use base64::Engine;
                send(WireMessage::ProviderData {
                    v: WIRE_VERSION,
                    request_id: request_id.to_owned(),
                    seq: sequence,
                    data_b64: base64::engine::general_purpose::STANDARD.encode(chunk),
                })?;
                sequence = sequence
                    .checked_add(1)
                    .ok_or_else(|| anyhow::anyhow!("provider stream sequence overflow"))?;
            }
            Ok(())
        });
    match result {
        Ok(()) if started => send(WireMessage::ProviderEnd {
            v: WIRE_VERSION,
            request_id: request_id.to_owned(),
        }),
        Ok(()) => send(WireMessage::Error {
            v: WIRE_VERSION,
            request_id: Some(request_id.to_owned()),
            stream_id: None,
            code: "empty_response".into(),
        }),
        Err(_) => send(WireMessage::Error {
            v: WIRE_VERSION,
            request_id: Some(request_id.to_owned()),
            stream_id: None,
            code: "upstream_error".into(),
        }),
    }
}

/// Rebuild the request JSON after host-binding the model, streaming mode and
/// output budget. Duplicate object keys are rejected before mutation.
pub fn normalize_responses_body(raw: &[u8], config: &ProviderConfig) -> Result<Vec<u8>> {
    validate_config(config)?;
    if raw.is_empty() || raw.len() > MAX_REQUEST_BODY {
        bail!("provider request body exceeds limit");
    }
    let mut de = serde_json::Deserializer::from_slice(raw);
    let strict = StrictValue::deserialize(&mut de).context("invalid Responses request JSON")?;
    de.end()
        .context("trailing bytes in Responses request JSON")?;
    let mut value = strict.to_json()?;
    let object = value
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("Responses request must be a JSON object"))?;
    object.insert(
        "model".to_owned(),
        serde_json::Value::String(config.model.clone()),
    );
    object.insert("stream".to_owned(), serde_json::Value::Bool(true));
    let output = match object.get("max_output_tokens") {
        None => config.max_output_tokens,
        Some(value) => {
            let n = value
                .as_u64()
                .ok_or_else(|| anyhow::anyhow!("max_output_tokens must be a positive integer"))?;
            if n == 0 {
                bail!("max_output_tokens must be positive");
            }
            n.min(config.max_output_tokens as u64) as u32
        }
    };
    object.insert(
        "max_output_tokens".to_owned(),
        serde_json::Value::Number(output.into()),
    );
    Ok(serde_json::to_vec(&value)?)
}

#[derive(Debug)]
enum StrictValue {
    Null,
    Bool(bool),
    Number(serde_json::Number),
    String(String),
    Array(Vec<StrictValue>),
    Object(std::collections::BTreeMap<String, StrictValue>),
}

impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct StrictVisitor;
        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = StrictValue;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON value without duplicate object keys")
            }
            fn visit_unit<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(StrictValue::Null)
            }
            fn visit_none<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(StrictValue::Null)
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Self::Value, E> {
                Ok(StrictValue::Bool(v))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
                Ok(StrictValue::Number(v.into()))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
                Ok(StrictValue::Number(v.into()))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> std::result::Result<Self::Value, E> {
                serde_json::Number::from_f64(v)
                    .map(StrictValue::Number)
                    .ok_or_else(|| E::custom("invalid number"))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
                Ok(StrictValue::String(v.to_owned()))
            }
            fn visit_string<E: de::Error>(self, v: String) -> std::result::Result<Self::Value, E> {
                Ok(StrictValue::String(v))
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut values = Vec::new();
                while let Some(value) = seq.next_element()? {
                    values.push(value);
                    if values.len() > MAX_REQUEST_BODY {
                        return Err(de::Error::custom("array item limit exceeded"));
                    }
                }
                Ok(StrictValue::Array(values))
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut values = std::collections::BTreeMap::new();
                while let Some((key, value)) = map.next_entry::<String, StrictValue>()? {
                    if values.insert(key, value).is_some() {
                        return Err(de::Error::custom("duplicate object key"));
                    }
                    if values.len() > 65536 {
                        return Err(de::Error::custom("object member limit exceeded"));
                    }
                }
                Ok(StrictValue::Object(values))
            }
        }
        deserializer.deserialize_any(StrictVisitor)
    }
}

impl StrictValue {
    #[allow(clippy::wrong_self_convention)]
    fn to_json(self) -> Result<serde_json::Value> {
        Ok(match self {
            Self::Null => serde_json::Value::Null,
            Self::Bool(v) => serde_json::Value::Bool(v),
            Self::Number(v) => serde_json::Value::Number(v),
            Self::String(v) => serde_json::Value::String(v),
            Self::Array(values) => serde_json::Value::Array(
                values
                    .into_iter()
                    .map(StrictValue::to_json)
                    .collect::<Result<Vec<_>>>()?,
            ),
            Self::Object(values) => serde_json::Value::Object(
                values
                    .into_iter()
                    .map(|(k, v)| Ok((k, v.to_json()?)))
                    .collect::<Result<serde_json::Map<_, _>>>()?,
            ),
        })
    }
}

pub fn provider_origin(kind: ProviderKind) -> String {
    match kind {
        ProviderKind::OpenAi => "https://api.openai.com".to_owned(),
        ProviderKind::LocalResponses { port } => format!("http://127.0.0.1:{port}"),
    }
}

static REQUEST_FILE_ID: AtomicU64 = AtomicU64::new(1);

/// Send one normalized Responses request through its fixed host endpoint and
/// emit bounded SSE events. Upstream errors are replaced with a generic event.
pub fn forward_responses<F>(
    state_dir: &Path,
    config: &ProviderConfig,
    credential: &[u8],
    raw_body: &[u8],
    emit: F,
) -> Result<()>
where
    F: FnMut(&[u8]) -> Result<()>,
{
    forward_responses_cancellable(
        state_dir,
        config,
        credential,
        raw_body,
        &CancellationToken::default(),
        emit,
    )
}

pub fn forward_responses_cancellable<F>(
    state_dir: &Path,
    config: &ProviderConfig,
    credential: &[u8],
    raw_body: &[u8],
    cancel: &CancellationToken,
    mut emit: F,
) -> Result<()>
where
    F: FnMut(&[u8]) -> Result<()>,
{
    let body = normalize_responses_body(raw_body, config)?;
    let (origin, host, port, protocol) = match config.kind {
        ProviderKind::OpenAi => (
            "https://api.openai.com".to_owned(),
            Some("api.openai.com"),
            443,
            "=https",
        ),
        ProviderKind::LocalResponses { port } => {
            (format!("http://127.0.0.1:{port}"), None, port, "=http")
        }
    };
    if host.is_some() {
        validate_credential(credential)?;
    } else if !credential.is_empty() {
        bail!("local Responses service cannot use a provider credential");
    }
    let tmp_dir = state_dir.join("broker").join("request-bodies");
    match fs::symlink_metadata(&tmp_dir) {
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {}
        Ok(_) => bail!("provider request-body path is not a real directory"),
        Err(error) if error.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(&tmp_dir)?;
        }
        Err(error) => return Err(error.into()),
    }
    harden_dir_mode(&tmp_dir)?;
    let serial = REQUEST_FILE_ID.fetch_add(1, Ordering::Relaxed);
    let body_path = tmp_dir.join(format!("request-{}-{serial}.json", std::process::id()));
    write_private_new(&body_path, &body)?;
    let result = run_provider_curl(
        &origin, host, port, protocol, credential, &body_path, cancel, &mut emit,
    );
    let cleanup =
        fs::remove_file(&body_path).context("cannot remove temporary provider request body");
    result?;
    cleanup?;
    Ok(())
}

fn write_private_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode_if_unix(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

/// Send one curl request to the fixed provider origin with the host-chosen
/// credential. Header-credential coverage (C2): this is the only HTTP layer
/// the host speaks on the provider route. `max-redirs = 0` refuses every
/// redirect, so `Authorization` (and any Cookie) can never be re-emitted to a
/// redirect or changed host; a non-200 response fails in
/// `validate_sse_headers` before any body is forwarded. The generic CONNECT
/// relay is opaque TCP: after `ConnectReady` the host forwards bytes it never
/// parses, so an HTTP-layer header strip does not exist there — that path is
/// covered by policy instead (exact host:port destination authorization,
/// guest grant nomination refused, public-DNS re-verification, and the 10 ms
/// grant liveness re-check that tears the stream down on revocation).
/// The fixed part of the curl config for one provider request. `max-redirs = 0`
/// is the C2 redirect refusal: curl follows nothing, so `Authorization` (and
/// any Cookie) can never be re-emitted to a redirect or a changed host. The C4
/// isolation tests pin this flag here and pin the second line of defense
/// behaviorally: any non-200 answer (a 302 curl did not follow) fails in
/// `validate_sse_headers` before any body is forwarded.
fn provider_curl_config_prefix(origin: &str, protocol: &str, body_path: &Path) -> String {
    let url = curl_quote(&format!("{origin}/v1/responses"));
    let body_arg = curl_quote(&format!("@{}", body_path.display()));
    format!(
        "url = {url}\nrequest = \"POST\"\nproto = \"{protocol}\"\nconnect-timeout = 10\nmax-time = 120\nmax-redirs = 0\ninclude\nno-buffer\nhttp1.1\nheader = \"Content-Type: application/json\"\ndata-binary = {body_arg}\n"
    )
}

#[allow(clippy::too_many_arguments)]
fn run_provider_curl<F>(
    origin: &str,
    host: Option<&str>,
    port: u16,
    protocol: &str,
    credential: &[u8],
    body_path: &Path,
    cancel: &CancellationToken,
    emit: &mut F,
) -> Result<()>
where
    F: FnMut(&[u8]) -> Result<()>,
{
    let mut config = provider_curl_config_prefix(origin, protocol, body_path);
    if origin.starts_with("http://") {
        config.push_str("noproxy = \"*\"\n");
    }
    if let Some(host) = host {
        let addr =
            crate::network_policy::resolve_public_bounded(host, port, Duration::from_secs(5))?
                .into_iter()
                .find_map(|a| {
                    if let IpAddr::V4(ip) = a.ip() {
                        Some(ip)
                    } else {
                        None
                    }
                })
                .ok_or_else(|| anyhow::anyhow!("provider host has no public IPv4 address"))?;
        config.push_str(&format!(
            "resolve = {}\n",
            curl_quote(&format!("{host}:{port}:{addr}"))
        ));
        let key = std::str::from_utf8(credential).context("provider credential is not UTF-8")?;
        config.push_str(&format!(
            "header = {}\n",
            curl_quote(&format!("Authorization: Bearer {key}"))
        ));
    }
    let mut command = Command::new("curl");
    command
        .args(["-q", "--config", "-"])
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command
        .spawn()
        .context("cannot start fixed Responses provider transport")?;
    child
        .stdin
        .take()
        .context("provider config pipe is unavailable")?
        .write_all(config.as_bytes())
        .context("cannot configure provider transport")?;
    let stdout = child
        .stdout
        .take()
        .context("provider response pipe is unavailable")?;
    let mut stdout = stdout;
    if set_pipe_nonblocking(&stdout).is_err() {
        let _ = child.kill();
        let _ = child.wait();
        bail!("cannot configure bounded provider response pipe");
    }
    let result = consume_sse(&mut stdout, credential, cancel, emit);
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait().context("cannot reap provider transport")?;
    if !status.success() && result.is_ok() {
        bail!("provider transport failed");
    }
    result
}

/// Keep the SSE reader bounded: the pipe is nonblocking and every read is
/// deadline-polled. Unix-only by nature (descriptor flags + poll); on Windows
/// the curl transport fails closed at this seam.
#[cfg(unix)]
fn set_pipe_nonblocking(pipe: &std::process::ChildStdout) -> Result<()> {
    use std::os::fd::AsRawFd;
    let flags = unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_GETFL) };
    if flags < 0
        || unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
    {
        bail!("cannot set the provider response pipe nonblocking");
    }
    Ok(())
}

#[cfg(not(unix))]
fn set_pipe_nonblocking(_pipe: &std::process::ChildStdout) -> Result<()> {
    bail!(
        "bounded provider response pipes require Unix descriptor control; \
         Windows hosts are not supported yet"
    )
}

fn consume_sse<F: FnMut(&[u8]) -> Result<()>>(
    reader: &mut std::process::ChildStdout,
    credential: &[u8],
    cancel: &CancellationToken,
    emit: &mut F,
) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut received = Vec::new();
    let mut body = Vec::new();
    let mut headers_done = false;
    let mut response_total = 0usize;
    let mut buffer = [0u8; 16 * 1024];
    loop {
        let count = read_curl_with_deadline(reader, &mut buffer, deadline, cancel)?;
        if count == 0 {
            if !headers_done {
                bail!("provider returned no HTTP response");
            }
            break;
        }
        let mut incoming = buffer[..count].to_vec();
        if !headers_done {
            received.append(&mut incoming);
            if received.len() > 32 * 1024 {
                bail!("provider response headers exceed limit");
            }
            let Some(header_end) = find_header_end(&received) else {
                continue;
            };
            let header = &received[..header_end];
            validate_sse_headers(header)?;
            let mut payload = received.split_off(header_end);
            response_total = response_total.saturating_add(payload.len());
            body.append(&mut payload);
            received.clear();
            headers_done = true;
        } else {
            response_total = response_total.saturating_add(incoming.len());
            body.append(&mut incoming);
        }
        response_body_allowed(response_total)?;
        if body.len() > 1024 * 1024 && find_event_end(&body).is_none() {
            bail!("provider SSE event exceeds limit");
        }
        while let Some((start, end)) = find_event_end(&body) {
            let event = body.drain(..end).collect::<Vec<_>>();
            debug_assert_eq!(start, 0);
            emit_sanitized_sse(&event, credential, emit)?;
        }
    }
    if !body.is_empty() {
        emit_sanitized_sse(&body, credential, emit)?;
    }
    Ok(())
}

/// Deadline-bounded read from the provider pipe. Unix implementation polls
/// the descriptor; Windows has no poll seam here and fails closed.
#[cfg(unix)]
fn read_curl_with_deadline(
    reader: &mut std::process::ChildStdout,
    buffer: &mut [u8],
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<usize> {
    use std::os::fd::AsRawFd;
    loop {
        if cancel.is_cancelled() {
            bail!("provider request cancelled");
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            bail!("provider request deadline exceeded");
        }
        let mut descriptor = libc::pollfd {
            fd: reader.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let timeout_ms = left.as_millis().clamp(1, 100) as i32;
        let ready = unsafe { libc::poll(&mut descriptor, 1, timeout_ms) };
        if ready < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(error).context("cannot poll provider response");
        }
        if ready == 0 {
            continue;
        }
        match reader.read(buffer) {
            Ok(size) => return Ok(size),
            Err(error)
                if error.kind() == ErrorKind::WouldBlock
                    || error.kind() == ErrorKind::Interrupted =>
            {
                continue;
            }
            Err(error) => return Err(error).context("cannot read provider response"),
        }
    }
}

#[cfg(not(unix))]
fn read_curl_with_deadline(
    _reader: &mut std::process::ChildStdout,
    _buffer: &mut [u8],
    _deadline: Instant,
    _cancel: &CancellationToken,
) -> Result<usize> {
    bail!(
        "bounded provider response reads require Unix descriptor polling; \
         Windows hosts are not supported yet"
    )
}

fn find_header_end(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .or_else(|| bytes.windows(2).position(|w| w == b"\n\n").map(|p| p + 2))
}

fn validate_sse_headers(bytes: &[u8]) -> Result<()> {
    let text = std::str::from_utf8(bytes).context("provider headers are not ASCII-compatible")?;
    let mut status = None;
    let mut content_type = String::new();
    for line in text.lines() {
        if line.starts_with("HTTP/") {
            status = line
                .split_ascii_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u16>().ok());
        } else if line.to_ascii_lowercase().starts_with("content-type:") {
            content_type = line[13..].trim().to_ascii_lowercase();
        }
    }
    if status != Some(200) {
        bail!("provider returned a non-success response");
    }
    if !content_type.starts_with("text/event-stream") {
        bail!("provider did not return an SSE response");
    }
    Ok(())
}

fn find_event_end(bytes: &[u8]) -> Option<(usize, usize)> {
    if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some((0, pos + 4));
    }
    bytes
        .windows(2)
        .position(|w| w == b"\n\n")
        .map(|pos| (0, pos + 2))
}

fn emit_sanitized_sse<F: FnMut(&[u8]) -> Result<()>>(
    event: &[u8],
    credential: &[u8],
    emit: &mut F,
) -> Result<()> {
    if is_provider_error_event(event) {
        emit(
            b"event: error\ndata: {\"type\":\"error\",\"message\":\"provider request failed\"}\n\n",
        )
    } else if !credential.is_empty() && event.windows(credential.len()).any(|w| w == credential) {
        let mut redacted = event.to_vec();
        replace_all(&mut redacted, credential, b"[REDACTED]");
        emit(&redacted)
    } else {
        emit(event)
    }
}

fn curl_quote(input: &str) -> String {
    format!(
        "\"{}\"",
        input
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
            .replace('\r', "\\r")
    )
}

fn replace_all(haystack: &mut Vec<u8>, needle: &[u8], replacement: &[u8]) {
    if needle.is_empty() {
        return;
    }
    let mut output = Vec::with_capacity(haystack.len());
    let mut offset = 0;
    while let Some(found) = haystack[offset..]
        .windows(needle.len())
        .position(|w| w == needle)
    {
        let index = offset + found;
        output.extend_from_slice(&haystack[offset..index]);
        output.extend_from_slice(replacement);
        offset = index + needle.len();
    }
    output.extend_from_slice(&haystack[offset..]);
    *haystack = output;
}

fn is_provider_error_event(event: &[u8]) -> bool {
    if event
        .windows(11)
        .any(|w| w.eq_ignore_ascii_case(b"event: error"))
    {
        return true;
    }
    event
        .split(|b| *b == b'\n')
        .filter_map(|line| line.strip_prefix(b"data:"))
        .any(|data| {
            serde_json::from_slice::<serde_json::Value>(data.trim_ascii())
                .ok()
                .is_some_and(|v| {
                    v.get("type").and_then(serde_json::Value::as_str) == Some("error")
                        || v.get("error").is_some()
                })
        })
}

fn validate_provider_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 48
        || !id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        bail!(
            "provider name must contain 1–48 lowercase ASCII letters, digits, '-' or '_' characters"
        );
    }
    Ok(())
}

fn validate_config(config: &ProviderConfig) -> Result<()> {
    let model = config.model.as_str();
    if model.is_empty()
        || model.len() > 128
        || !model.is_ascii()
        || !model
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        bail!("provider model must be a simple 1–128 character model ID");
    }
    if !(1..=32768).contains(&config.max_output_tokens) {
        bail!("max_output_tokens must be from 1 to 32768");
    }
    if matches!(config.kind, ProviderKind::LocalResponses { port: 0 }) {
        bail!("local Responses provider port must be nonzero");
    }
    Ok(())
}

fn validate_credential(bytes: &[u8]) -> Result<()> {
    if bytes.len() < 16 || bytes.len() > 4096 || bytes.iter().any(|b| !b.is_ascii_graphic()) {
        bail!(
            "provider credential must be 16–4096 printable ASCII bytes without whitespace or control characters"
        );
    }
    Ok(())
}

fn secure_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path)
        .with_context(|| format!("cannot create host provider store {}", path.display()))?;
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        bail!("host provider store must be a real directory");
    }
    harden_dir_mode(path)
}

fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode_if_unix(0o600)
        .open(&tmp)
        .or_else(|e| {
            if e.kind() == ErrorKind::AlreadyExists {
                fs::remove_file(&tmp)?;
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode_if_unix(0o600)
                    .open(&tmp)
            } else {
                Err(e)
            }
        })?;
    use std::io::Write;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(tmp, path)?;
    harden_file_mode(path)
}

/// Fail closed on non-Unix hosts: the provider store's 0700 privacy is a
/// security guarantee the tool refuses to fake (house pattern of
/// `fsx::windows`). `ProviderStore::new` hardens both store directories, so
/// every store operation is unreachable on such hosts anyway.
#[cfg(unix)]
fn harden_dir_mode(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(not(unix))]
fn harden_dir_mode(_path: &Path) -> Result<()> {
    bail!(
        "the host provider store requires Unix permission bits (mode 0700); \
         Windows hosts are not supported yet"
    )
}

#[cfg(unix)]
fn harden_file_mode(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
fn harden_file_mode(_path: &Path) -> Result<()> {
    bail!(
        "provider store files require Unix permission bits (mode 0600); \
         Windows hosts are not supported yet"
    )
}

/// Unix mode-bit privacy check (`mode & 077 == 0`) for provider store files.
/// On Windows there are no POSIX bits to check; `ProviderStore::new` fails
/// closed through `harden_dir_mode` before any file is read.
#[cfg(unix)]
fn private_mode_ok(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o077 == 0
}

#[cfg(not(unix))]
fn private_mode_ok(_metadata: &fs::Metadata) -> bool {
    true
}

/// Open-file mode seam: Unix honors the requested POSIX mode; other targets
/// compile the same call sites and rely on `ProviderStore::new`'s fail-closed
/// store hardening (mirrors `operation_journal`'s `OpenModeExt`).
trait OpenOptionsModeExt {
    fn mode_if_unix(&mut self, mode: u32) -> &mut Self;
}

#[cfg(unix)]
impl OpenOptionsModeExt for OpenOptions {
    fn mode_if_unix(&mut self, mode: u32) -> &mut Self {
        use std::os::unix::fs::OpenOptionsExt;
        self.mode(mode)
    }
}

#[cfg(not(unix))]
impl OpenOptionsModeExt for OpenOptions {
    fn mode_if_unix(&mut self, _mode: u32) -> &mut Self {
        self
    }
}

struct ProviderLock(fs::File);
#[cfg(unix)]
impl ProviderLock {
    fn acquire(root: &Path, id: &str) -> Result<Self> {
        let path = root.join(format!(".{id}.lock"));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode_if_unix(0o600)
            .open(&path)?;
        // POSIX advisory lock is intentionally short-lived: provider HTTP is
        // never performed while this lock is held.
        let rc = unsafe { libc::flock(std::os::fd::AsRawFd::as_raw_fd(&file), libc::LOCK_EX) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error())
                .context("cannot lock provider store entry");
        }
        Ok(Self(file))
    }
}
#[cfg(unix)]
impl Drop for ProviderLock {
    fn drop(&mut self) {
        unsafe {
            libc::flock(std::os::fd::AsRawFd::as_raw_fd(&self.0), libc::LOCK_UN);
        }
    }
}

/// Fail closed: flock has no std-only Windows equivalent here, and the store
/// itself is unreachable because `ProviderStore::new` refuses non-Unix hosts.
#[cfg(not(unix))]
impl ProviderLock {
    fn acquire(_root: &Path, _id: &str) -> Result<Self> {
        bail!(
            "provider store locking requires Unix flock(2); \
             Windows hosts are not supported yet"
        )
    }
}

#[cfg(not(unix))]
impl Drop for ProviderLock {
    fn drop(&mut self) {}
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum WireMessage {
    Hello {
        v: u32,
        bridge_version: u32,
    },
    ProviderRequest {
        v: u32,
        request_id: String,
        route: String,
        body_len: usize,
        stream: bool,
    },
    ProviderBody {
        v: u32,
        request_id: String,
        seq: u32,
        data_b64: String,
    },
    ProviderResponse {
        v: u32,
        request_id: String,
        status: u16,
        body_len: usize,
        stream: bool,
    },
    ProviderData {
        v: u32,
        request_id: String,
        seq: u32,
        data_b64: String,
    },
    ProviderEnd {
        v: u32,
        request_id: String,
    },
    ConnectOpen {
        v: u32,
        stream_id: String,
        grant_id: String,
        hostname: String,
        port: u16,
    },
    ConnectReady {
        v: u32,
        stream_id: String,
    },
    Data {
        v: u32,
        stream_id: String,
        seq: u32,
        data_b64: String,
    },
    Close {
        v: u32,
        stream_id: String,
    },
    PortOpen {
        v: u32,
        stream_id: String,
        guest_port: u16,
    },
    PortReady {
        v: u32,
        stream_id: String,
        ok: bool,
    },
    PortData {
        v: u32,
        stream_id: String,
        seq: u32,
        data_b64: String,
    },
    PortHalfClose {
        v: u32,
        stream_id: String,
        direction: String,
    },
    PortClose {
        v: u32,
        stream_id: String,
    },
    Error {
        v: u32,
        request_id: Option<String>,
        stream_id: Option<String>,
        code: String,
    },
}

impl WireMessage {
    pub fn validate(&self) -> Result<()> {
        let v = match self {
            Self::Hello { v, .. }
            | Self::ProviderRequest { v, .. }
            | Self::ProviderBody { v, .. }
            | Self::ProviderResponse { v, .. }
            | Self::ProviderData { v, .. }
            | Self::ProviderEnd { v, .. }
            | Self::ConnectOpen { v, .. }
            | Self::ConnectReady { v, .. }
            | Self::Data { v, .. }
            | Self::Close { v, .. }
            | Self::PortOpen { v, .. }
            | Self::PortReady { v, .. }
            | Self::PortData { v, .. }
            | Self::PortHalfClose { v, .. }
            | Self::PortClose { v, .. }
            | Self::Error { v, .. } => *v,
        };
        if v != WIRE_VERSION {
            bail!("unsupported broker wire version");
        }
        match self {
            Self::Hello { bridge_version, .. } if *bridge_version != WIRE_VERSION => {
                bail!("unsupported guest broker version")
            }
            Self::ProviderRequest {
                request_id,
                route,
                body_len,
                stream,
                ..
            } => {
                valid_id(request_id)?;
                if route != "/v1/responses" || *body_len > MAX_REQUEST_BODY || !stream {
                    bail!("unsupported provider request");
                }
            }
            Self::ProviderBody {
                request_id,
                seq: _,
                data_b64,
                ..
            }
            | Self::ProviderData {
                request_id,
                seq: _,
                data_b64,
                ..
            } => {
                valid_id(request_id)?;
                validate_chunk(data_b64)?;
            }
            Self::ProviderResponse {
                request_id,
                status,
                body_len,
                stream,
                ..
            } => {
                valid_id(request_id)?;
                if !(200..300).contains(status) || *body_len > MAX_RESPONSE_BODY || !stream {
                    bail!("invalid provider response envelope");
                }
            }
            Self::ProviderEnd { request_id, .. } => valid_id(request_id)?,
            Self::ConnectOpen {
                stream_id,
                grant_id,
                hostname,
                port,
                ..
            } => {
                valid_id(stream_id)?;
                if !grant_id.is_empty() {
                    bail!("guest may not nominate a network grant");
                }
                crate::network_policy::canonical_hostname(hostname)?;
                if *port == 0 {
                    bail!("invalid port");
                }
            }
            Self::ConnectReady { stream_id, .. } | Self::Close { stream_id, .. } => {
                valid_id(stream_id)?
            }
            Self::PortOpen {
                stream_id,
                guest_port,
                ..
            } => {
                valid_id(stream_id)?;
                if *guest_port == 0 {
                    bail!("invalid guest port");
                }
            }
            Self::PortReady { stream_id, .. } | Self::PortClose { stream_id, .. } => {
                valid_id(stream_id)?
            }
            Self::PortData {
                stream_id,
                data_b64,
                ..
            } => {
                valid_id(stream_id)?;
                validate_chunk(data_b64)?;
            }
            Self::PortHalfClose {
                stream_id,
                direction,
                ..
            } => {
                valid_id(stream_id)?;
                if direction != "host" && direction != "guest" {
                    bail!("invalid port half-close direction");
                }
            }
            Self::Data {
                stream_id,
                data_b64,
                ..
            } => {
                valid_id(stream_id)?;
                validate_chunk(data_b64)?;
            }
            Self::Error {
                request_id,
                stream_id,
                code,
                ..
            } => {
                if request_id.is_some() == stream_id.is_some() {
                    bail!("error frame must reference exactly one request or stream");
                }
                if let Some(id) = request_id {
                    valid_id(id)?;
                }
                if let Some(id) = stream_id {
                    valid_id(id)?;
                }
                if code.is_empty()
                    || code.len() > 64
                    || !code
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b == b'_' || b.is_ascii_digit())
                {
                    bail!("invalid broker error code");
                }
            }
            _ => {}
        }
        Ok(())
    }
}

fn valid_id(s: &str) -> Result<()> {
    if s.is_empty()
        || s.len() > 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        bail!("invalid broker request ID");
    }
    Ok(())
}
fn validate_chunk(s: &str) -> Result<()> {
    use base64::Engine;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(s)
        .context("invalid base64 chunk")?;
    if decoded.len() > MAX_CHUNK_BYTES {
        bail!("broker data chunk exceeds limit");
    }
    Ok(())
}

pub fn encode_frame(message: &WireMessage) -> Result<Vec<u8>> {
    message.validate()?;
    let json = serde_json::to_vec(message)?;
    if json.is_empty() || json.len() > MAX_FRAME_BYTES {
        bail!("broker frame exceeds limit");
    }
    let mut out = Vec::with_capacity(4 + json.len());
    out.extend_from_slice(&(json.len() as u32).to_be_bytes());
    out.extend_from_slice(&json);
    Ok(out)
}

pub fn decode_frame(bytes: &[u8]) -> Result<WireMessage> {
    if bytes.len() < 4 {
        bail!("truncated broker frame header");
    }
    let size = u32::from_be_bytes(bytes[..4].try_into().expect("four byte slice")) as usize;
    if size == 0 || size > MAX_FRAME_BYTES || bytes.len() != size + 4 {
        bail!("invalid broker frame length");
    }
    let msg: WireMessage =
        serde_json::from_slice(&bytes[4..]).context("invalid broker frame JSON")?;
    msg.validate()?;
    Ok(msg)
}

pub fn response_body_allowed(len: usize) -> Result<()> {
    if len > MAX_RESPONSE_BODY {
        bail!("provider response exceeds configured response limit");
    }
    Ok(())
}
pub fn active_request_allowed(active: usize) -> Result<()> {
    if active >= MAX_ACTIVE_REQUESTS {
        bail!("provider request concurrency limit reached");
    }
    Ok(())
}
pub const PROVIDER_REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

#[cfg(test)]
mod network_worker_tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn connect_denial_never_resolves_and_revoke_closes_active_stream() {
        let denied_policy = Arc::new(RwLock::new(PolicyState::memory()));
        let (event_tx, event_rx) = mpsc::sync_channel(8);
        let (input_tx, input_rx) = mpsc::sync_channel(8);
        let resolver_called = Arc::new(AtomicBool::new(false));
        let resolver_flag = resolver_called.clone();
        network_worker_with(
            denied_policy,
            CancellationToken::default(),
            event_tx,
            input_rx,
            "denied".into(),
            "example.test".into(),
            443,
            move |_, _| {
                resolver_flag.store(true, Ordering::SeqCst);
                Ok(vec!["8.8.8.8:443".parse::<SocketAddr>()?])
            },
            |_| bail!("connector must not run without a grant"),
        );
        drop(input_tx);
        assert!(!resolver_called.load(Ordering::SeqCst));
        assert!(matches!(
            event_rx.recv_timeout(Duration::from_secs(1)).unwrap(),
            PumpEvent::Frame(WireMessage::Error { code, .. }) if code == "connect_denied"
        ));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let fixture = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut request = [0; 5];
            socket.read_exact(&mut request).unwrap();
            assert_eq!(&request, b"hello");
            socket.write_all(b"world").unwrap();
            let mut end = [0; 1];
            assert_eq!(socket.read(&mut end).unwrap(), 0);
        });
        let policy = PolicyState::memory();
        let grant = policy
            .grant(
                "docs".into(),
                "example.test",
                addr.port(),
                Duration::from_secs(60),
            )
            .unwrap();
        let policy = Arc::new(RwLock::new(policy));
        let worker_policy = policy.clone();
        let (event_tx, event_rx) = mpsc::sync_channel(8);
        let (input_tx, input_rx) = mpsc::sync_channel(8);
        let worker = thread::spawn(move || {
            network_worker_with(
                worker_policy,
                CancellationToken::default(),
                event_tx,
                input_rx,
                "active".into(),
                "example.test".into(),
                addr.port(),
                move |_, port| Ok(vec![format!("8.8.8.8:{port}").parse::<SocketAddr>()?]),
                move |_| TcpStream::connect(addr).map_err(Into::into),
            );
        });
        assert!(matches!(
            event_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            PumpEvent::Frame(WireMessage::ConnectReady { stream_id, .. }) if stream_id == "active"
        ));
        use base64::Engine;
        input_tx
            .send(NetworkInput::Data {
                seq: 0,
                data_b64: base64::engine::general_purpose::STANDARD.encode(b"hello"),
            })
            .unwrap();
        match event_rx.recv_timeout(Duration::from_secs(2)).unwrap() {
            PumpEvent::Frame(WireMessage::Data { data_b64, .. }) => {
                assert_eq!(
                    base64::engine::general_purpose::STANDARD
                        .decode(data_b64)
                        .unwrap(),
                    b"world"
                );
            }
            _ => panic!("expected data returned from the fixture tunnel"),
        }
        policy.write().unwrap().revoke(&grant.id).unwrap();
        fixture.join().unwrap();
        drop(input_tx);
        worker.join().unwrap();
    }

    /// (a) The run token is not an egress credential: a guest cannot nominate
    /// any grant id (the frame validation refuses it outright), and the
    /// egress worker authorizes by destination only — no token, grant, or
    /// credential argument exists in its interface, and a non-granted
    /// destination is denied before DNS resolution or connect.
    #[test]
    fn run_token_is_never_an_egress_credential() {
        let token = "0123456789abcdef".repeat(4);
        let smuggled = format!(
            r#"{{"type":"connect_open","v":1,"stream_id":"s1","grant_id":"{token}","hostname":"example.com","port":443}}"#
        );
        let mut frame = (smuggled.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(smuggled.as_bytes());
        let error = decode_frame(&frame).unwrap_err();
        assert!(
            error.to_string().contains("guest may not nominate"),
            "token-bearing frame must be refused: {error}"
        );

        let denied_policy = Arc::new(RwLock::new(PolicyState::memory()));
        let (event_tx, event_rx) = mpsc::sync_channel(8);
        let (input_tx, input_rx) = mpsc::sync_channel(8);
        network_worker_with(
            denied_policy,
            CancellationToken::default(),
            event_tx,
            input_rx,
            "token".into(),
            "example.com".into(),
            443,
            |_, _| Ok(Vec::new()),
            |_| bail!("connector must not run for a non-granted destination"),
        );
        drop(input_tx);
        assert!(matches!(
            event_rx.recv_timeout(Duration::from_secs(1)).unwrap(),
            PumpEvent::Frame(WireMessage::Error { code, .. }) if code == "connect_denied"
        ));
    }
}

#[cfg(test)]
mod provider_redaction_tests {
    use super::*;

    #[test]
    fn provider_sse_masks_literal_host_key_and_replaces_error_events() {
        let mut events = Vec::new();
        emit_sanitized_sse(
            b"event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"sk-test-secret\"}\n\n",
            b"sk-test-secret",
            &mut |event| {
                events.extend_from_slice(event);
                Ok(())
            },
        )
        .unwrap();
        let text = String::from_utf8(events).unwrap();
        assert!(!text.contains("sk-test-secret"));
        assert!(text.contains("[REDACTED]"));

        let mut error = Vec::new();
        emit_sanitized_sse(
            b"event: error\ndata: {\"type\":\"error\",\"message\":\"private provider detail\"}\n\n",
            b"sk-test-secret",
            &mut |event| {
                error.extend_from_slice(event);
                Ok(())
            },
        )
        .unwrap();
        let text = String::from_utf8(error).unwrap();
        assert!(!text.contains("private provider detail"));
        assert!(text.contains("provider request failed"));
    }
}

#[cfg(all(test, unix))]
mod secret_binding_tests {
    use super::*;
    use crate::secret_provider::SecretProviders;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static POLICY_SERIAL: AtomicU64 = AtomicU64::new(0);

    fn policy_with_bindings(bindings: &[serde_json::Value]) -> (PathBuf, PolicyState) {
        let dir = std::env::temp_dir().join(format!(
            "vmcrate-binding-{}-{}",
            std::process::id(),
            POLICY_SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("policy.json");
        let document = serde_json::json!({
            "schema": 1,
            "grants": {},
            "secret_bindings": bindings,
        });
        fs::write(&path, serde_json::to_vec_pretty(&document).unwrap()).unwrap();
        (dir, PolicyState::open(path).unwrap())
    }

    fn openai_binding(secret_ref: &str) -> serde_json::Value {
        serde_json::json!({
            "host_pattern": "api.openai.com",
            "port": 443,
            "path_prefix": "/v1/",
            "method": "POST",
            "secret_ref": secret_ref,
        })
    }

    fn file_ref(path: &Path) -> String {
        format!("file:{}", path.display())
    }

    /// (b) Host-side substitution: a policy binding for the destination
    /// replaces the ProviderStore credential with the SecretProvider value.
    /// The guest can never nominate a binding or supply a competing
    /// Authorization — the wire envelope has no header channel (unknown
    /// fields are refused), so the policy value is the only possible
    /// credential and any resolution failure fails the request closed.
    #[test]
    fn binding_substitutes_credential_per_request_and_fails_closed() {
        let dir =
            std::env::temp_dir().join(format!("vmcrate-binding-secret-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let secret_path = dir.join("openai.key");
        fs::write(&secret_path, b"sk-bound-secret-123").unwrap();
        fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o600)).unwrap();
        let (policy_dir, policy) = policy_with_bindings(&[openai_binding(&file_ref(&secret_path))]);
        let secrets = SecretProviders::default();
        let store_credential = b"sk-store-key-999999999".to_vec();

        // binding present: the resolved secret wins, the store value is not used
        let resolved = resolve_provider_credential(
            store_credential.clone(),
            &policy,
            &secrets,
            &ProviderKind::OpenAi,
        )
        .unwrap();
        assert_eq!(resolved, b"sk-bound-secret-123");

        // rotation without restart: the next request re-resolves the file
        fs::write(&secret_path, b"sk-bound-secret-456").unwrap();
        fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o600)).unwrap();
        let resolved = resolve_provider_credential(
            store_credential.clone(),
            &policy,
            &secrets,
            &ProviderKind::OpenAi,
        )
        .unwrap();
        assert_eq!(resolved, b"sk-bound-secret-456");

        // no binding for the destination: the store credential passes through
        let (_, no_bindings) = policy_with_bindings(&[]);
        let resolved = resolve_provider_credential(
            store_credential.clone(),
            &no_bindings,
            &secrets,
            &ProviderKind::OpenAi,
        )
        .unwrap();
        assert_eq!(resolved, store_credential);

        // a binding that cannot resolve fails the request closed — it never
        // silently falls back to the store credential
        let (_, keychain_policy) = policy_with_bindings(&[openai_binding("keychain:openai-main")]);
        assert!(
            resolve_provider_credential(
                store_credential.clone(),
                &keychain_policy,
                &secrets,
                &ProviderKind::OpenAi,
            )
            .is_err()
        );
        // an unparsable reference in a binding is refused at load, so no
        // request can ever fall back to the store credential
        let broken_dir =
            std::env::temp_dir().join(format!("vmcrate-binding-broken-{}", std::process::id()));
        let _ = fs::remove_dir_all(&broken_dir);
        fs::create_dir_all(&broken_dir).unwrap();
        let broken_path = broken_dir.join("policy.json");
        let document = serde_json::json!({
            "schema": 1,
            "grants": {},
            "secret_bindings": [openai_binding("env:")],
        });
        fs::write(&broken_path, serde_json::to_vec_pretty(&document).unwrap()).unwrap();
        assert!(PolicyState::open(broken_path).is_err());
        let _ = fs::remove_dir_all(broken_dir);

        // local Responses providers are loopback-bound and never consult
        // bindings (bindings require canonical DNS names anyway)
        let resolved = resolve_provider_credential(
            Vec::new(),
            &policy,
            &secrets,
            &ProviderKind::LocalResponses { port: 1 },
        )
        .unwrap();
        assert!(resolved.is_empty());

        // invalid binding documents are refused at load, before any request
        let bad_dir =
            std::env::temp_dir().join(format!("vmcrate-binding-bad-{}", std::process::id()));
        let _ = fs::remove_dir_all(&bad_dir);
        fs::create_dir_all(&bad_dir).unwrap();
        let bad_path = bad_dir.join("policy.json");
        let mut bad_binding = openai_binding(&file_ref(&secret_path));
        bad_binding["host_pattern"] = serde_json::Value::String("*.openai.com".into());
        let document = serde_json::json!({
            "schema": 1,
            "grants": {},
            "secret_bindings": [bad_binding],
        });
        fs::write(&bad_path, serde_json::to_vec_pretty(&document).unwrap()).unwrap();
        assert!(PolicyState::open(bad_path).is_err());

        let _ = fs::remove_dir_all(dir);
        let _ = fs::remove_dir_all(policy_dir);
        let _ = fs::remove_dir_all(bad_dir);
    }

    /// The host selects bindings strictly by destination: exact canonical
    /// host, exact port, method (case-insensitive), and path prefix. The
    /// guest destination never influences the choice and IP-literal
    /// destinations can never match.
    #[test]
    fn binding_selection_is_exact_and_host_authoritative() {
        let (policy_dir, policy) = policy_with_bindings(&[openai_binding("env:OPENAI_KEY")]);

        let matched = policy
            .secret_binding_for("api.openai.com", 443, "POST", "/v1/responses")
            .unwrap();
        assert_eq!(matched.secret_ref, "env:OPENAI_KEY");
        // canonicalization is applied to the destination, not just the policy
        assert!(
            policy
                .secret_binding_for("API.OpenAI.COM", 443, "post", "/v1/responses")
                .is_some()
        );
        // near-misses never match
        assert!(
            policy
                .secret_binding_for("api.openai.com", 443, "GET", "/v1/responses")
                .is_none()
        );
        assert!(
            policy
                .secret_binding_for("api.openai.com", 8443, "POST", "/v1/responses")
                .is_none()
        );
        assert!(
            policy
                .secret_binding_for("sub.api.openai.com", 443, "POST", "/v1/responses")
                .is_none()
        );
        assert!(
            policy
                .secret_binding_for("api.openai.com", 443, "POST", "/v2/responses")
                .is_none()
        );
        assert!(
            policy
                .secret_binding_for("api.openai.com", 443, "POST", "v1/responses")
                .is_none()
        );
        // IP-literal destinations are never canonical hostnames
        assert!(
            policy
                .secret_binding_for("127.0.0.1", 443, "POST", "/v1/responses")
                .is_none()
        );
        let _ = fs::remove_dir_all(policy_dir);
    }
}

#[cfg(test)]
mod provider_config_tests {
    use super::*;

    #[test]
    fn provider_config_disables_redirects_without_starting_transport() {
        let config = provider_curl_config_prefix(
            "https://provider.invalid",
            "http/1.1",
            Path::new("request.json"),
        );
        assert!(config.lines().any(|line| line == "max-redirs = 0"));
    }
}

#[cfg(all(test, windows))]
mod provider_pipe_platform_tests {
    use super::*;
    use std::os::windows::io::OwnedHandle;
    use std::process::ChildStdout;

    #[test]
    fn bounded_provider_pipe_is_explicitly_unsupported_on_windows() {
        // Anonymous in-process pipe: no subprocess, socket, credentials or
        // wait loop. Exercise the production capability seam itself.
        let (read_end, _write_end) = std::io::pipe().unwrap();
        let stdout = ChildStdout::from(OwnedHandle::from(read_end));
        let error = set_pipe_nonblocking(&stdout).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("bounded provider response pipes require Unix descriptor control"),
            "{error}"
        );
    }
}

// The existing wire fixture requires Unix descriptor control and curl;
// keep it out of Windows test inventories rather than starting a fixture
// there and joining a server that the unsupported transport cannot use.
#[cfg(all(test, unix))]
mod provider_transport_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    /// A response that reaches the host despite the redirect-off config
    /// still fails header validation before any body is forwarded.
    #[test]
    fn provider_transport_refuses_cross_host_redirects() {
        // behavioral pin: a 302 answer fails closed
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let fixture = thread::spawn(move || {
            let (mut client, _) = listener.accept().unwrap();
            let mut request = [0u8; 4096];
            let _ = client.read(&mut request).unwrap();
            write!(
                client,
                "HTTP/1.1 302 Found\r\nLocation: http://evil.example/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
        });
        let dir = std::env::temp_dir().join(format!("vmcrate-redirect-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let body_path = dir.join("request.json");
        fs::write(&body_path, b"{}").unwrap();
        let error = run_provider_curl(
            &format!("http://127.0.0.1:{port}"),
            None,
            port,
            "http/1.1",
            b"",
            &body_path,
            &CancellationToken::default(),
            &mut |_| Ok(()),
        )
        .unwrap_err();
        fixture.join().unwrap();
        assert!(
            error.to_string().contains("non-success"),
            "a redirect answer must fail header validation: {error}"
        );
        let _ = fs::remove_dir_all(dir);
    }
}

#[cfg(all(test, unix))]
mod broker_loop_tests {
    use super::*;
    use crate::guest_transport::GuestStreamFactory;
    use std::net::{TcpListener, TcpStream};
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Command, Stdio};

    type TestChild = Arc<std::sync::Mutex<std::process::Child>>;
    type TestStderr = Arc<std::sync::Mutex<std::collections::VecDeque<u8>>>;

    #[derive(Clone, Default)]
    struct PythonBridgeFactory {
        child: Arc<std::sync::Mutex<Option<TestChild>>>,
        stderr: Arc<std::sync::Mutex<Option<TestStderr>>>,
    }

    impl GuestStreamFactory for PythonBridgeFactory {
        fn spawn_stream(&self, argv: &[OsString], limits: StreamLimits) -> Result<GuestExecStream> {
            let mut command = Command::new(
                argv.first()
                    .ok_or_else(|| anyhow::anyhow!("missing bridge argv"))?,
            );
            command
                .args(&argv[1..])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let (stream, child, stderr) = GuestExecStream::from_test_child_with_diagnostics(
                command.spawn()?,
                limits.max_total_bytes,
            )?;
            *self
                .child
                .lock()
                .map_err(|_| anyhow::anyhow!("test child lock poisoned"))? = Some(child);
            *self
                .stderr
                .lock()
                .map_err(|_| anyhow::anyhow!("test stderr lock poisoned"))? = Some(stderr);
            Ok(stream)
        }

        fn startup_diagnostics(&self) -> Option<String> {
            let child = self.child.lock().ok()?.as_ref()?.clone();
            let deadline = Instant::now() + Duration::from_millis(100);
            let status = loop {
                if let Some(status) = child.lock().ok()?.try_wait().ok()? {
                    break format!("exited ({status})");
                }
                if Instant::now() >= deadline {
                    break "running".into();
                }
                thread::sleep(Duration::from_millis(5));
            };
            let tail = self
                .stderr
                .lock()
                .ok()?
                .as_ref()?
                .lock()
                .ok()?
                .iter()
                .copied()
                .collect::<Vec<_>>();
            Some(format!(
                "bridge process {status}; stderr tail: {}",
                String::from_utf8_lossy(&tail).trim()
            ))
        }
    }

    #[test]
    fn failed_bridge_start_reports_child_exit_and_stderr() {
        let script = std::env::temp_dir().join(format!(
            "vmcrate-broker-failing-bridge-{}.py",
            std::process::id()
        ));
        fs::write(
            &script,
            "import sys\nsys.stderr.write('simulated bridge startup failure\\n')\nsys.stderr.flush()\nsys.exit(17)\n",
        )
        .unwrap();
        let result = BrokerBridge::start(
            Arc::new(PythonBridgeFactory::default()),
            BrokerConfig {
                state_dir: std::env::temp_dir(),
                provider_id: "fixture".into(),
                guest_bridge_path: script.clone(),
                guest_port: 1,
                model: "loopback-bound".into(),
            },
            PolicyState::memory(),
        );
        let error = match result {
            Ok(mut bridge) => {
                let _ = bridge.shutdown();
                panic!("bridge unexpectedly started")
            }
            Err(error) => error,
        };
        let message = error.to_string();
        assert!(
            message.contains("exited"),
            "missing child exit evidence: {message}"
        );
        assert!(
            message.contains("simulated bridge startup failure"),
            "missing stderr evidence: {message}"
        );
        let _ = fs::remove_file(script);
    }

    #[test]
    fn broker_loop_forwards_python_http_to_local_responses_fixture() {
        let fixture_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let fixture_port = fixture_listener.local_addr().unwrap().port();
        let fixture = thread::spawn(move || {
            let (mut client, _) = fixture_listener.accept().unwrap();
            let mut request = Vec::new();
            let mut buffer = [0u8; 4096];
            let header_end = loop {
                let count = client.read(&mut buffer).unwrap();
                assert!(count > 0);
                request.extend_from_slice(&buffer[..count]);
                if let Some(index) = request.windows(4).position(|window| window == b"\r\n\r\n") {
                    break index + 4;
                }
            };
            let headers = String::from_utf8_lossy(&request[..header_end]).to_ascii_lowercase();
            assert!(headers.contains("post /v1/responses"));
            let length = headers
                .lines()
                .find_map(|line| {
                    line.strip_prefix("content-length:")
                        .and_then(|value| value.trim().parse::<usize>().ok())
                })
                .unwrap();
            while request.len() < header_end + length {
                let count = client.read(&mut buffer).unwrap();
                assert!(count > 0);
                request.extend_from_slice(&buffer[..count]);
            }
            let body: serde_json::Value =
                serde_json::from_slice(&request[header_end..header_end + length]).unwrap();
            assert_eq!(body["model"], "loopback-bound");
            let sse = b"event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"host pump fixture\"}\n\nevent: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp-test\"}}\n\n";
            write!(client, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", sse.len()).unwrap();
            client.write_all(sse).unwrap();
        });

        let guest_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let guest_port = guest_listener.local_addr().unwrap().port();
        drop(guest_listener);
        let bridge_path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("guest/agent-linux-arm64/bridge.py");
        let state_dir = std::env::temp_dir().join(format!(
            "vmcrate-broker-loop-{}-{}",
            std::process::id(),
            guest_port
        ));
        let _ = fs::remove_dir_all(&state_dir);
        fs::create_dir(&state_dir).unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
        ProviderStore::new(&state_dir)
            .unwrap()
            .configure(
                "fixture",
                ProviderConfig {
                    kind: ProviderKind::LocalResponses { port: fixture_port },
                    model: "loopback-bound".into(),
                    max_output_tokens: 128,
                },
                b"",
            )
            .unwrap();

        let mut bridge = BrokerBridge::start(
            Arc::new(PythonBridgeFactory::default()),
            BrokerConfig {
                state_dir: state_dir.clone(),
                provider_id: "fixture".into(),
                guest_bridge_path: bridge_path,
                guest_port,
                model: "loopback-bound".into(),
            },
            PolicyState::memory(),
        )
        .unwrap();
        assert!(bridge.ready());

        let client = thread::spawn(move || {
            let mut socket = TcpStream::connect(("127.0.0.1", guest_port)).unwrap();
            let body = br#"{"model":"untrusted-guest-model","stream":true,"input":"synthetic"}"#;
            write!(socket, "POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer dummy-only\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).unwrap();
            socket.write_all(body).unwrap();
            let mut response = Vec::new();
            socket.read_to_end(&mut response).unwrap();
            response
        });
        let response = String::from_utf8(client.join().unwrap()).unwrap();
        assert!(response.starts_with("HTTP/1.1 200"));
        assert!(response.contains("text/event-stream"));
        assert!(response.contains("host pump fixture"));
        assert!(response.contains("response.completed"));
        fixture.join().unwrap();
        bridge.shutdown().unwrap();
        fs::remove_dir_all(state_dir).unwrap();
    }

    #[test]
    fn broker_loop_relays_a_host_published_guest_loopback_port() {
        let guest_service = TcpListener::bind("127.0.0.1:0").unwrap();
        let guest_service_port = guest_service.local_addr().unwrap().port();
        let service = thread::spawn(move || {
            let (mut socket, _) = guest_service.accept().unwrap();
            let mut incoming = [0u8; 9];
            socket.read_exact(&mut incoming).unwrap();
            assert_eq!(&incoming, b"host-data");
            socket.write_all(b"guest-data").unwrap();
            let mut eof = [0u8; 1];
            assert_eq!(socket.read(&mut eof).unwrap(), 0);
        });

        let guest_bridge = TcpListener::bind("127.0.0.1:0").unwrap();
        let guest_bridge_port = guest_bridge.local_addr().unwrap().port();
        drop(guest_bridge);
        let bridge_path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("guest/agent-linux-arm64/bridge.py");
        let state_dir = std::env::temp_dir().join(format!(
            "vmcrate-port-loop-{}-{}",
            std::process::id(),
            guest_bridge_port
        ));
        let _ = fs::remove_dir_all(&state_dir);
        fs::create_dir(&state_dir).unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let mut bridge = BrokerBridge::start(
            Arc::new(PythonBridgeFactory::default()),
            BrokerConfig {
                state_dir: state_dir.clone(),
                provider_id: "fixture".into(),
                guest_bridge_path: bridge_path,
                guest_port: guest_bridge_port,
                model: "loopback-bound".into(),
            },
            PolicyState::memory(),
        )
        .unwrap();

        let mut stream = bridge.open_guest_port(guest_service_port).unwrap();
        stream
            .write_data(b"host-data", Instant::now() + Duration::from_secs(2))
            .unwrap();
        stream.half_close_write().unwrap();
        let mut response = [0u8; 10];
        let count = stream
            .read_data_poll(&mut response, Instant::now() + Duration::from_secs(2))
            .unwrap()
            .unwrap();
        assert_eq!(count, response.len());
        assert_eq!(&response, b"guest-data");
        assert_eq!(
            stream
                .read_data_poll(&mut response, Instant::now() + Duration::from_secs(2))
                .unwrap(),
            Some(0)
        );
        stream.close();
        service.join().unwrap();
        bridge.shutdown().unwrap();
        fs::remove_dir_all(state_dir).unwrap();
    }

    /// C4 isolation class (e), oversized/malformed frames: the pump's frame
    /// reader fails closed. A frame whose declared length is out of range, a
    /// frame whose JSON does not decode, and a frame truncated mid-body are
    /// each a hard error that tears the bridge down — never a skipped or
    /// partially-applied frame. (Decode-level bounds are additionally pinned
    /// by `tests/broker.rs`.)
    #[test]
    fn pump_frame_reader_fails_closed_on_hostile_frames() {
        let cases: Vec<(&str, Vec<u8>, bool, &str)> = vec![
            (
                "declared length beyond MAX_FRAME_BYTES",
                0x0010_0001u32.to_be_bytes().to_vec(),
                true,
                "invalid broker frame length",
            ),
            (
                "valid length but malformed JSON",
                {
                    let body = b"{\"type\":\"not-a-message\"}";
                    let mut frame = (body.len() as u32).to_be_bytes().to_vec();
                    frame.extend_from_slice(body);
                    frame
                },
                true,
                "invalid broker frame JSON",
            ),
            (
                "truncated frame body then EOF",
                {
                    let mut frame = 64u32.to_be_bytes().to_vec();
                    frame.extend_from_slice(b"{\"partial\"");
                    frame
                },
                false,
                "closed mid-frame",
            ),
        ];
        for (tag, payload, hold_open, expected) in cases {
            let payload_list = payload
                .iter()
                .map(|byte| byte.to_string())
                .collect::<Vec<_>>()
                .join(",");
            let tail = if hold_open {
                "sys.stdout.flush(); time.sleep(30)"
            } else {
                "sys.stdout.flush()"
            };
            let script = format!(
                "import sys,time; sys.stdout.buffer.write(bytes([{payload_list}])); {tail}"
            );
            let child = Command::new("python3")
                .arg("-c")
                .arg(&script)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let mut stream = GuestExecStream::from_test_child(child, 64 * 1024).unwrap();
            let error = read_wire_frame(
                &mut stream,
                Instant::now() + Duration::from_secs(5),
                &CancellationToken::default(),
            )
            .err()
            .unwrap_or_else(|| panic!("{tag}: hostile frame must be refused"));
            assert!(
                error.to_string().contains(expected),
                "{tag}: unexpected error: {error}"
            );
            // Drop kills the sleeping fixture child.
            drop(stream);
        }
    }
}
