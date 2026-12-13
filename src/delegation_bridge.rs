//! Host side byte bridge for delegated microVM control sockets.

#![allow(dead_code)]

use crate::guest_transport::{
    CancellationToken, GuestExecStream, GuestStreamFactory, StreamLimits,
};
#[cfg(unix)]
use anyhow::anyhow;
use anyhow::{Context, Result, bail};
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[cfg(unix)]
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::net::UnixStream;

const DEFAULT_MAX_FRAME: usize = 1024 * 1024;
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

#[cfg(unix)]
struct PumpState {
    idle: Duration,
    cancel: CancellationToken,
    activity: Arc<Mutex<std::time::Instant>>,
}

#[derive(Debug, Clone)]
pub struct BridgeConfig {
    pub micro_id: String,
    pub guest_side_argv: Vec<OsString>,
    pub micro_socket: PathBuf,
    pub max_frame: usize,
    pub idle_timeout: Duration,
}

impl BridgeConfig {
    pub fn new(
        micro_id: impl Into<String>,
        guest_side_argv: Vec<OsString>,
        micro_socket: impl Into<PathBuf>,
    ) -> Self {
        Self {
            micro_id: micro_id.into(),
            guest_side_argv,
            micro_socket: micro_socket.into(),
            max_frame: DEFAULT_MAX_FRAME,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BridgeStats {
    pub opened: u64,
    pub closed: u64,
    pub bytes: u64,
}

#[derive(Clone, Default)]
struct Stats(Arc<Mutex<BridgeStats>>);

pub struct BridgeHandle {
    factory: Arc<dyn GuestStreamFactory>,
    cfg: BridgeConfig,
    cancelled: CancellationToken,
    stats: Stats,
    stream: Option<GuestExecStream>,
}

impl BridgeHandle {
    #[cfg(unix)]
    pub fn handle_local_conn(&self, local: UnixStream) -> Result<()> {
        if self.cancelled.is_cancelled() {
            bail!("delegation bridge is closed");
        }
        let _factory = &self.factory;
        let micro = UnixStream::connect(&self.cfg.micro_socket)
            .context("cannot connect to micro socket")?;
        micro.set_read_timeout(Some(Duration::from_millis(100)))?;
        micro.set_write_timeout(Some(Duration::from_millis(100)))?;
        local.set_read_timeout(Some(Duration::from_millis(100)))?;
        local.set_write_timeout(Some(Duration::from_millis(100)))?;
        let l_to_m = local.try_clone()?;
        let m_to_l = micro.try_clone()?;
        {
            let mut stats = self
                .stats
                .0
                .lock()
                .map_err(|_| anyhow!("bridge stats lock poisoned"))?;
            stats.opened = stats.opened.saturating_add(1);
        }
        let activity = Arc::new(Mutex::new(std::time::Instant::now()));
        let cancel = self.cancelled.clone();
        let timeout = self.cfg.idle_timeout;
        let max_frame = self.cfg.max_frame;
        let a = activity.clone();
        let c = cancel.clone();
        let worker_control = micro.try_clone()?;
        let forward_control = local.try_clone()?;
        let worker = std::thread::spawn(move || {
            pump(
                l_to_m,
                m_to_l,
                worker_control,
                max_frame,
                PumpState {
                    idle: timeout,
                    cancel: c,
                    activity: a,
                },
            )
        });
        let forward = pump(
            micro,
            local,
            forward_control,
            max_frame,
            PumpState {
                idle: timeout,
                cancel,
                activity,
            },
        );
        let reverse = worker.join().map_err(|_| anyhow!("bridge pump panicked"))?;
        let mut stats = self
            .stats
            .0
            .lock()
            .map_err(|_| anyhow!("bridge stats lock poisoned"))?;
        stats.closed = stats.closed.saturating_add(1);
        let transferred = forward
            .as_ref()
            .copied()
            .unwrap_or(0)
            .saturating_add(reverse.as_ref().copied().unwrap_or(0));
        stats.bytes = stats.bytes.saturating_add(transferred);
        forward.and(reverse).map(|_| ())
    }

    #[cfg(not(unix))]
    pub fn handle_local_conn<S>(&self, _local: S) -> Result<()> {
        bail!("delegation bridge local sockets require a Unix host")
    }

    pub fn stats(&self) -> BridgeStats {
        self.stats.0.lock().map(|s| *s).unwrap_or_default()
    }
    pub fn cancellation_token(&self) -> CancellationToken {
        self.cancelled.clone()
    }
    pub fn shutdown(&mut self) -> Result<()> {
        self.cancelled.cancel();
        if let Some(mut stream) = self.stream.take() {
            stream
                .terminate()
                .context("cannot close delegation guest stream")?;
        }
        Ok(())
    }
}

impl Drop for BridgeHandle {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

pub fn start_guest_bridge(
    factory: Arc<dyn GuestStreamFactory>,
    cfg: BridgeConfig,
) -> Result<BridgeHandle> {
    if cfg.micro_id.is_empty() || cfg.max_frame == 0 || cfg.idle_timeout.is_zero() {
        bail!("invalid delegation bridge configuration");
    }
    let mut argv = cfg.guest_side_argv.clone();
    if argv.is_empty() {
        argv.extend([
            OsString::from("vmcrate-guest"),
            OsString::from("bridge"),
            OsString::from(&cfg.micro_id),
        ]);
    }
    let stream = factory
        .spawn_stream(
            &argv,
            StreamLimits {
                total_timeout: None,
                max_total_bytes: usize::MAX,
            },
        )
        .context("cannot start guest delegation bridge")?;
    Ok(BridgeHandle {
        factory,
        cfg,
        cancelled: CancellationToken::default(),
        stats: Stats::default(),
        stream: Some(stream),
    })
}

#[cfg(unix)]
fn pump(
    mut reader: UnixStream,
    mut writer: UnixStream,
    control: UnixStream,
    max_frame: usize,
    state: PumpState,
) -> Result<u64> {
    let mut buf = vec![0; max_frame];
    let mut bytes = 0u64;
    let result = loop {
        if state.cancel.is_cancelled() {
            break Err(anyhow!("delegation bridge cancelled"));
        }
        if state
            .activity
            .lock()
            .map_err(|_| anyhow!("bridge activity lock poisoned"))?
            .elapsed()
            >= state.idle
        {
            break Err(anyhow!("delegation bridge idle timeout"));
        }
        match reader.read(&mut buf) {
            Ok(0) => {
                // Propagate EOF only in this direction. The reverse pump
                // may still have data to send.
                let _ = writer.flush();
                let _ = writer.shutdown(std::net::Shutdown::Write);
                break Ok(bytes);
            }
            Ok(n) => {
                writer
                    .write_all(&buf[..n])
                    .context("cannot write delegation stream")?;
                writer.flush().context("cannot flush delegation stream")?;
                *state
                    .activity
                    .lock()
                    .map_err(|_| anyhow!("bridge activity lock poisoned"))? =
                    std::time::Instant::now();
                bytes = bytes.saturating_add(n as u64);
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(e) => break Err(anyhow!(e).context("cannot read delegation stream")),
        }
    };
    if result.is_err() {
        let _ = control.shutdown(std::net::Shutdown::Both);
    }
    result
}
