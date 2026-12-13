//! Bounded guest command transports behind the backend-neutral
//! [`GuestTransport`] trait (task B2.1, `docs/plan/two-track-backlog.md`):
//!
//! - `TartAgentStdio` (back-compat alias [`TartGuestTransport`]): the
//!   original Tart Guest Agent stdio channel. Every exec spawns a bounded
//!   `tart exec -i <vm>` child; behavior is unchanged and pinned by
//!   `tests/guest_transport.rs`.
//!
//! The former serial RPC transport (the vmcrate serial control protocol v1
//! and its guest-side relay) moved to the separate `vmicro` project together
//! with the microVM runner (repo split, backlog R0.5/M1.2); this module no
//! longer carries it — the microVM guest transport is provided by `vmicro`.
//!
//! No transport here uses guest networking or inherits host environment
//! variables. Callers own any additional framing layered over the opaque
//! stdio stream.

#![allow(dead_code)] // the module is also compiled directly by its integration tests.

use anyhow::{Context, Result, anyhow, bail};
use std::ffi::OsString;
#[cfg(unix)]
use std::io::Write;
use std::io::{self, Read};
#[cfg(unix)]
use std::os::fd::{AsRawFd, RawFd};
use std::path::PathBuf;
#[cfg(unix)]
use std::process::ChildStderr;
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct TartAgentStdio {
    tart_bin: PathBuf,
    vm_name: String,
}

/// Back-compat alias: the implementation was refactored under the
/// backend-neutral [`GuestTransport`] trait (task B2.1); existing call sites
/// keep the old name.
pub type TartGuestTransport = TartAgentStdio;

/// Backend-neutral guest control channel: bounded exec, a health/ready probe
/// and channel teardown.
///
/// The surface deliberately mirrors only what the existing transports can
/// honestly honor:
/// - **No file push/pull.** The current Tart path has no transport-level file
///   operations — bulk copies are layered above this module (`commands::run`
///   streams tar over `exec`/[`GuestStreamFactory`]). A serial file channel
///   would be a new invention, so it stays out until a verified design
///   exists (fail-closed rule).
/// - **No interactive TTY exec.** PTY allocation is Tart-specific and no
///   other backend honors it yet.
///
/// Teardown ([`GuestTransport::shutdown`]) releases only the transport's own
/// channel resources; it never stops the guest VM — VM lifecycle stays with
/// the backend.
pub trait GuestTransport: Send + Sync {
    /// Run `argv` in the guest with stdin/stdout/stderr bounded by `limits`.
    fn exec(
        &self,
        argv: &[OsString],
        input: Option<&[u8]>,
        limits: ExecLimits,
    ) -> Result<ExecOutput>;

    /// Health/ready probe of the guest control channel, bounded by `budget`.
    /// Fail-closed: any timeout or non-success answer is an error.
    fn probe(&self, budget: Duration) -> Result<()>;

    /// Release the transport's own channel resources. Stateless transports
    /// (one process/connection per exec) simply return `Ok(())`.
    fn shutdown(&self) -> Result<()>;
}

#[derive(Debug, Clone, Copy)]
pub struct ExecLimits {
    pub timeout: Duration,
    pub max_stdin_bytes: usize,
    pub max_stdout_bytes: usize,
    pub max_stderr_bytes: usize,
}

#[derive(Debug, Clone, Copy)]
pub struct StreamLimits {
    pub total_timeout: Option<Duration>,
    pub max_total_bytes: usize,
}

/// Bound for one host-to-guest artifact copy over the same agent stdio path.
pub const BULK_TRANSFER_LIMITS: StreamLimits = StreamLimits {
    total_timeout: Some(Duration::from_secs(300)),
    max_total_bytes: 512 * 1024 * 1024,
};

#[allow(dead_code)] // used by the bulk guest-transfer stage
pub const BULK_EXEC_LIMITS: ExecLimits = ExecLimits {
    timeout: Duration::from_secs(300),
    max_stdin_bytes: 512 * 1024 * 1024,
    max_stdout_bytes: 64 * 1024,
    max_stderr_bytes: 64 * 1024,
};

/// Detached stderr is drained up to this many bytes; a guest that floods
/// stderr must not consume unbounded host CPU.
const STDERR_DRAIN_LIMIT: usize = 64 * 1024;
/// Stderr poll interval, keeping the deadline/cancellation checks prompt.
const STDERR_DRAIN_POLL: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, Default)]
pub struct CancellationToken(Arc<AtomicBool>);

impl CancellationToken {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

#[derive(Debug)]
pub enum GuestStreamError {
    Timeout,
    Cancelled,
    Io(io::Error),
    QuotaExceeded,
}

impl std::fmt::Display for GuestStreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Timeout => f.write_str("guest stream operation timed out"),
            Self::Cancelled => f.write_str("guest stream was cancelled"),
            Self::Io(error) => write!(f, "guest stream I/O failed: {error}"),
            Self::QuotaExceeded => f.write_str("guest stream byte quota exceeded"),
        }
    }
}
impl std::error::Error for GuestStreamError {}

#[derive(Debug)]
pub struct ExecOutput {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Minimal adapter boundary for a persistent broker connection.
pub trait GuestStreamFactory: Send + Sync {
    fn spawn_stream(&self, argv: &[OsString], limits: StreamLimits) -> Result<GuestExecStream>;

    /// Optional host-side startup details for transports that launch a local
    /// helper process. Remote transports such as Tart have no host child.
    fn startup_diagnostics(&self) -> Option<String> {
        None
    }
}

impl TartAgentStdio {
    pub fn new(tart_bin: impl Into<PathBuf>, vm_name: impl Into<String>) -> Result<Self> {
        let tart_bin = tart_bin.into();
        let vm_name = vm_name.into();
        if vm_name.is_empty()
            || vm_name.contains('/')
            || vm_name.bytes().any(|b| b.is_ascii_control())
        {
            bail!("invalid Tart VM name for guest transport");
        }
        if tart_bin.as_os_str().is_empty() {
            bail!("Tart binary path is empty");
        }
        Ok(Self { tart_bin, vm_name })
    }

    pub fn exec(
        &self,
        argv: &[OsString],
        input: Option<&[u8]>,
        limits: ExecLimits,
    ) -> Result<ExecOutput> {
        if argv.is_empty() {
            bail!("guest command argv must not be empty");
        }
        let mut child = self
            .command(argv, input.is_some())
            .spawn()
            .context("cannot start Tart guest command")?;
        let deadline = match Instant::now().checked_add(limits.timeout) {
            Some(deadline) => deadline,
            None => {
                // `Instant + Duration` panics on overflow; the timeout is
                // caller-supplied, so fail the command instead.
                let _ = child.kill();
                let _ = child.wait();
                bail!("guest command timeout is out of range");
            }
        };
        let mut stdin = child.stdin.take();
        let mut out = child
            .stdout
            .take()
            .ok_or_else(|| anyhow!("Tart guest stdout pipe missing"))?;
        let mut err = child
            .stderr
            .take()
            .ok_or_else(|| anyhow!("Tart guest stderr pipe missing"))?;
        // Start the readers before writing stdin: a guest that emits output
        // while still consuming a large stdin must not fill the pipes and
        // deadlock the parent. Separate threads also keep stderr from blocking
        // stdout.
        let out_limit = limits.max_stdout_bytes;
        let err_limit = limits.max_stderr_bytes;
        let out_thread = std::thread::spawn(move || read_capped(&mut out, out_limit));
        let err_thread = std::thread::spawn(move || read_capped(&mut err, err_limit));
        if let (Some(writer), Some(bytes)) = (stdin.as_mut(), input)
            && let Err(error) = write_deadline(
                writer,
                bytes,
                deadline,
                limits.max_stdin_bytes,
                &CancellationToken::default(),
            )
        {
            let _ = child.kill();
            let _ = child.wait();
            let _ = out_thread.join();
            let _ = err_thread.join();
            return Err(error.into());
        }
        drop(stdin);
        let status = wait_until(&mut child, deadline)?;
        let stdout = out_thread
            .join()
            .map_err(|_| anyhow!("stdout reader panicked"))??;
        let stderr = err_thread
            .join()
            .map_err(|_| anyhow!("stderr reader panicked"))??;
        Ok(ExecOutput {
            status,
            stdout,
            stderr,
        })
    }

    /// Run an interactive command attached to the caller's controlling
    /// terminal. Tart owns PTY allocation and SIGWINCH resize forwarding.
    /// This path intentionally does not create a background process group.
    #[cfg(unix)]
    pub fn exec_interactive_tty(&self, argv: &[OsString]) -> Result<ExitStatus> {
        if argv.is_empty() {
            bail!("interactive guest argv must not be empty");
        }
        if unsafe { libc::isatty(libc::STDIN_FILENO) } != 1
            || unsafe { libc::isatty(libc::STDOUT_FILENO) } != 1
        {
            bail!("interactive Tart exec requires a terminal on stdin and stdout");
        }
        let mut command = Command::new(&self.tart_bin);
        command
            .arg("exec")
            .arg("-i")
            .arg("-t")
            .arg(&self.vm_name)
            .args(argv);
        command.env_clear();
        command.env("PATH", "/usr/bin:/bin:/opt/homebrew/bin");
        if let Some(home) = std::env::var_os("HOME") {
            command.env("HOME", home);
        }
        // Only terminal and locale settings cross into Tart's host process.
        for key in ["TERM", "COLORTERM", "LANG", "LC_ALL", "LC_CTYPE"] {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        command
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        command
            .status()
            .context("cannot start interactive Tart guest command")
    }

    /// Fail closed: the interactive path probes the caller's terminal with
    /// `isatty(3)` and Tart is a macOS host tool, so there is no Windows
    /// counterpart to honor (house pattern of `fsx::windows`).
    #[cfg(not(unix))]
    pub fn exec_interactive_tty(&self, argv: &[OsString]) -> Result<ExitStatus> {
        if argv.is_empty() {
            bail!("interactive guest argv must not be empty");
        }
        bail!(
            "interactive Tart exec requires a Unix host terminal; \
             Windows hosts are not supported yet"
        )
    }

    fn command(&self, argv: &[OsString], stdin: bool) -> Command {
        let mut command = Command::new(&self.tart_bin);
        command.arg("exec").arg("-i").arg(&self.vm_name).args(argv);
        command.env_clear();
        // PATH is needed when Tart itself resolves guest-side helper commands;
        // HOME is a harmless CLI config lookup path. No other host variables
        // (especially provider/auth credentials) cross this boundary.
        command.env("PATH", "/usr/bin:/bin:/opt/homebrew/bin");
        if let Some(home) = std::env::var_os("HOME") {
            command.env("HOME", home);
        }
        command.stdin(if stdin { Stdio::piped() } else { Stdio::null() });
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        command
    }
}

impl GuestStreamFactory for TartAgentStdio {
    /// Deadline enforcement below depends on non-blocking pipe descriptors
    /// (`O_NONBLOCK` + poll); non-Unix hosts fail closed instead of silently
    /// running unbounded streams (house pattern of `fsx::windows`).
    #[cfg(unix)]
    fn spawn_stream(&self, argv: &[OsString], limits: StreamLimits) -> Result<GuestExecStream> {
        if argv.is_empty() {
            bail!("guest stream argv must not be empty");
        }
        let mut child = self
            .command(argv, true)
            .spawn()
            .context("cannot start Tart guest stream")?;
        let started = Instant::now();
        let stderr_deadline = match limits.total_timeout {
            Some(timeout) => match started.checked_add(timeout) {
                Some(deadline) => Some(deadline),
                None => {
                    let _ = child.kill();
                    let _ = child.wait();
                    bail!("guest stream total timeout is out of range");
                }
            },
            None => None,
        };
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| anyhow!("Tart guest stdin pipe missing"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| anyhow!("Tart guest stdout pipe missing"))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| anyhow!("Tart guest stderr pipe missing"))?;
        set_nonblocking(stdout.as_raw_fd())?;
        let cancellation = CancellationToken::default();
        let stderr_cancellation = cancellation.clone();
        let stderr_thread = std::thread::spawn(move || {
            drain_stderr(
                stderr,
                STDERR_DRAIN_LIMIT,
                stderr_deadline,
                &stderr_cancellation,
            )
        });
        Ok(GuestExecStream {
            child: Arc::new(Mutex::new(child)),
            stdin: Some(stdin),
            stdout,
            stderr_thread: Some(stderr_thread),
            started,
            total_timeout: limits.total_timeout,
            max_total_bytes: limits.max_total_bytes,
            total_read: 0,
            total_written: 0,
            exited: None,
            cancellation,
        })
    }

    /// Fail closed: see the Unix arm above — the stream deadline machinery is
    /// non-blocking-descriptor based and has no Windows counterpart yet.
    #[cfg(not(unix))]
    fn spawn_stream(&self, _argv: &[OsString], _limits: StreamLimits) -> Result<GuestExecStream> {
        bail!(
            "guest streaming requires Unix non-blocking pipe descriptors; \
             Windows hosts are not supported yet"
        )
    }
}

pub struct GuestExecStream {
    child: Arc<Mutex<Child>>,
    stdin: Option<ChildStdin>,
    stdout: ChildStdout,
    stderr_thread: Option<std::thread::JoinHandle<io::Result<()>>>,
    started: Instant,
    total_timeout: Option<Duration>,
    max_total_bytes: usize,
    total_read: usize,
    total_written: usize,
    exited: Option<ExitStatus>,
    cancellation: CancellationToken,
}

#[cfg(all(test, unix))]
type TestStderrTail = Arc<Mutex<std::collections::VecDeque<u8>>>;

impl GuestExecStream {
    /// Construct a stream around a subprocess in unit tests so the production
    /// broker protocol loop can be exercised without Tart.
    #[cfg(all(test, unix))]
    pub(crate) fn from_test_child(mut child: Child, max_total_bytes: usize) -> Result<Self> {
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| anyhow!("test guest child has no piped stdin"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| anyhow!("test guest child has no piped stdout"))?;
        set_nonblocking(stdout.as_raw_fd())?;
        let cancellation = CancellationToken::default();
        let stderr_thread = child.stderr.take().map(|stderr| {
            let cancellation = cancellation.clone();
            std::thread::spawn(move || {
                drain_stderr(stderr, STDERR_DRAIN_LIMIT, None, &cancellation)
            })
        });
        Ok(Self {
            child: Arc::new(Mutex::new(child)),
            stdin: Some(stdin),
            stdout,
            stderr_thread,
            started: Instant::now(),
            total_timeout: None,
            max_total_bytes,
            total_read: 0,
            total_written: 0,
            exited: None,
            cancellation,
        })
    }

    /// Test-only stream constructor that exposes the owned child handle and a
    /// bounded stderr tail to the local broker test transport.
    #[cfg(all(test, unix))]
    pub(crate) fn from_test_child_with_diagnostics(
        mut child: Child,
        max_total_bytes: usize,
    ) -> Result<(Self, Arc<Mutex<Child>>, TestStderrTail)> {
        use std::collections::VecDeque;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| anyhow!("test guest child has no piped stdin"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| anyhow!("test guest child has no piped stdout"))?;
        set_nonblocking(stdout.as_raw_fd())?;
        let child = Arc::new(Mutex::new(child));
        let stderr_tail = Arc::new(Mutex::new(VecDeque::with_capacity(500)));
        let stderr_thread = child
            .lock()
            .map_err(|_| anyhow!("test guest child lock poisoned"))?
            .stderr
            .take()
            .map(|mut stderr| {
                let tail = stderr_tail.clone();
                std::thread::spawn(move || {
                    let mut buffer = [0u8; 256];
                    loop {
                        let count = stderr.read(&mut buffer)?;
                        if count == 0 {
                            break;
                        }
                        let mut tail = tail
                            .lock()
                            .map_err(|_| io::Error::other("stderr tail lock poisoned"))?;
                        for byte in &buffer[..count] {
                            if tail.len() == 500 {
                                tail.pop_front();
                            }
                            tail.push_back(*byte);
                        }
                    }
                    Ok::<(), io::Error>(())
                })
            });
        let cancellation = CancellationToken::default();
        let stream = Self {
            child: child.clone(),
            stdin: Some(stdin),
            stdout,
            stderr_thread,
            started: Instant::now(),
            total_timeout: None,
            max_total_bytes,
            total_read: 0,
            total_written: 0,
            exited: None,
            cancellation,
        };
        Ok((stream, child, stderr_tail))
    }

    /// Write all bytes before this operation's deadline. A timeout does not
    /// kill the process or discard already written bytes.
    pub fn write_all(
        &mut self,
        bytes: &[u8],
        deadline: Instant,
    ) -> std::result::Result<(), GuestStreamError> {
        self.check_live(deadline)?;
        if self
            .total_written
            .saturating_add(self.total_read)
            .saturating_add(bytes.len())
            > self.max_total_bytes
        {
            return Err(GuestStreamError::QuotaExceeded);
        }
        let operation_deadline = self.effective_deadline(deadline)?;
        let cancellation = self.cancellation.clone();
        let stdin = self.stdin.as_mut().ok_or_else(|| {
            GuestStreamError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "guest stream stdin is closed",
            ))
        })?;
        write_deadline(
            stdin,
            bytes,
            operation_deadline,
            self.max_total_bytes,
            &cancellation,
        )?;
        self.total_written += bytes.len();
        Ok(())
    }

    /// Read some bytes. A timeout returns an error without discarding bytes
    /// already copied to the caller's buffer.
    pub fn read_some(
        &mut self,
        buffer: &mut [u8],
        deadline: Instant,
    ) -> std::result::Result<usize, GuestStreamError> {
        if buffer.is_empty() {
            return Ok(0);
        }
        self.check_live(deadline)?;
        let left = self
            .max_total_bytes
            .saturating_sub(self.total_read.saturating_add(self.total_written));
        if left == 0 {
            // Permit an exact-quota stream to reach EOF. If another byte is
            // available, reject it without copying beyond the configured cap.
            let deadline = self.effective_deadline(deadline)?;
            let mut excess = [0u8; 1];
            loop {
                self.check_live(deadline)?;
                match self.stdout.read(&mut excess) {
                    Ok(0) => return Ok(0),
                    Ok(_) => return Err(GuestStreamError::QuotaExceeded),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        self.wait_stdout_readable(deadline)?
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(GuestStreamError::Io(error)),
                }
            }
        }
        let amount = buffer.len().min(left);
        let deadline = self.effective_deadline(deadline)?;
        loop {
            self.check_live(deadline)?;
            match self.stdout.read(&mut buffer[..amount]) {
                Ok(n) => {
                    self.total_read += n;
                    return Ok(n);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    self.wait_stdout_readable(deadline)?
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(GuestStreamError::Io(error)),
            }
        }
    }

    pub fn close_stdin(&mut self) {
        self.stdin.take();
    }

    /// Wait until stdout has data. The `WouldBlock` arms in `read_some` are
    /// reachable only while the pipe is non-blocking, which is a Unix-only
    /// setup (`set_nonblocking`); non-Unix hosts fail closed — streams cannot
    /// be constructed there in the first place (see `spawn_stream`).
    #[cfg(unix)]
    fn wait_stdout_readable(
        &mut self,
        deadline: Instant,
    ) -> std::result::Result<(), GuestStreamError> {
        poll_readable(self.stdout.as_raw_fd(), deadline, &self.cancellation)
    }

    #[cfg(not(unix))]
    fn wait_stdout_readable(
        &mut self,
        _deadline: Instant,
    ) -> std::result::Result<(), GuestStreamError> {
        Err(GuestStreamError::Io(io::Error::other(
            "guest streaming requires Unix non-blocking pipe descriptors; \
             Windows hosts are not supported yet",
        )))
    }

    pub fn wait(&mut self, deadline: Instant) -> std::result::Result<ExitStatus, GuestStreamError> {
        if let Some(status) = self.exited {
            return Ok(status);
        }
        let status = loop {
            self.check_live(deadline)?;
            if let Some(status) = self
                .child
                .lock()
                .map_err(|_| GuestStreamError::Io(io::Error::other("guest child lock poisoned")))?
                .try_wait()
                .map_err(GuestStreamError::Io)?
            {
                break status;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        self.exited = Some(status);
        if let Some(thread) = self.stderr_thread.take() {
            thread
                .join()
                .map_err(|_| {
                    GuestStreamError::Io(io::Error::other("guest stderr reader panicked"))
                })?
                .map_err(GuestStreamError::Io)?;
        }
        Ok(status)
    }

    /// Terminate only the Tart exec child owned by this stream.
    #[allow(dead_code)] // used by the runtime termination path
    pub fn terminate(&mut self) -> Result<()> {
        if self.exited.is_some() {
            return Ok(());
        }
        let mut child = self
            .child
            .lock()
            .map_err(|_| anyhow!("guest child lock poisoned"))?;
        child
            .kill()
            .context("cannot terminate owned Tart guest command")?;
        self.exited = Some(
            child
                .wait()
                .context("cannot reap owned Tart guest command")?,
        );
        self.stdin.take();
        Ok(())
    }

    pub fn cancellation_token(&self) -> CancellationToken {
        self.cancellation.clone()
    }

    fn effective_deadline(
        &self,
        operation: Instant,
    ) -> std::result::Result<Instant, GuestStreamError> {
        match self.total_timeout {
            Some(timeout) => {
                let total_deadline = self.started.checked_add(timeout).ok_or_else(|| {
                    GuestStreamError::Io(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "guest stream total timeout is out of range",
                    ))
                })?;
                Ok(operation.min(total_deadline))
            }
            None => Ok(operation),
        }
    }

    fn check_live(&self, deadline: Instant) -> std::result::Result<(), GuestStreamError> {
        if self.cancellation.is_cancelled() {
            return Err(GuestStreamError::Cancelled);
        }
        if Instant::now() >= deadline
            || self
                .total_timeout
                .is_some_and(|timeout| self.started.elapsed() >= timeout)
        {
            return Err(GuestStreamError::Timeout);
        }
        Ok(())
    }
}

impl Drop for GuestExecStream {
    fn drop(&mut self) {
        if self.exited.is_none()
            && let Ok(mut child) = self.child.lock()
        {
            let _ = child.kill();
            self.exited = child.wait().ok();
        }
    }
}

fn read_capped(reader: &mut impl Read, cap: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > cap {
            bail!("guest command output quota exceeded");
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

/// Drain a detached stderr pipe with a hard byte cap and, when configured, a
/// deadline and cancellation check.
///
/// `spawn_stream` has no consumer for stderr, so this thread is its only
/// reader. `io::copy(.., io::sink())` would spin forever for a guest that
/// keeps writing stderr; after `cap` bytes the read end is closed so the
/// guest sees EPIPE instead of consuming unbounded host CPU.
#[cfg(unix)]
fn drain_stderr(
    mut stderr: ChildStderr,
    cap: usize,
    deadline: Option<Instant>,
    cancellation: &CancellationToken,
) -> io::Result<()> {
    set_nonblocking(stderr.as_raw_fd()).map_err(|error| io::Error::other(error.to_string()))?;
    let mut buffer = [0u8; 8192];
    let mut total = 0usize;
    loop {
        if cancellation.is_cancelled() {
            return Ok(());
        }
        let remaining = deadline.map(|deadline| deadline.saturating_duration_since(Instant::now()));
        if remaining.is_some_and(|left| left.is_zero()) {
            return Ok(());
        }
        match stderr.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                total = total.saturating_add(n);
                if total > cap {
                    return Ok(());
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                let timeout = remaining
                    .map(|left| left.as_millis().min(STDERR_DRAIN_POLL.as_millis()) as i32)
                    .unwrap_or(STDERR_DRAIN_POLL.as_millis() as i32)
                    .max(1);
                let mut polled = libc::pollfd {
                    fd: stderr.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                if unsafe { libc::poll(&mut polled, 1, timeout) } < 0 {
                    let error = io::Error::last_os_error();
                    if error.kind() != io::ErrorKind::Interrupted {
                        return Err(error);
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

fn wait_until(child: &mut Child, deadline: Instant) -> Result<ExitStatus> {
    loop {
        if let Some(status) = child.try_wait().context("cannot poll Tart guest process")? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            bail!("Tart guest command deadline exceeded");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Bounded stdin write. The deadline is honored through the pipe's
/// non-blocking mode (Unix-only); non-Unix hosts fail closed instead of
/// writing with no deadline guarantee (house pattern of `fsx::windows`).
#[cfg(unix)]
fn write_deadline(
    writer: &mut ChildStdin,
    bytes: &[u8],
    deadline: Instant,
    cap: usize,
    cancellation: &CancellationToken,
) -> std::result::Result<(), GuestStreamError> {
    if bytes.len() > cap {
        return Err(GuestStreamError::QuotaExceeded);
    }
    // Pipes are blocking by default. Set O_NONBLOCK on the owned write fd so a
    // stalled guest cannot defeat the caller's deadline.
    let fd = writer.as_raw_fd();
    set_nonblocking(fd)
        .map_err(|error| GuestStreamError::Io(io::Error::other(error.to_string())))?;
    let mut offset = 0;
    while offset < bytes.len() {
        if cancellation.is_cancelled() {
            return Err(GuestStreamError::Cancelled);
        }
        if Instant::now() >= deadline {
            return Err(GuestStreamError::Timeout);
        }
        match writer.write(&bytes[offset..]) {
            Ok(0) => {
                return Err(GuestStreamError::Io(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "guest stdin closed during write",
                )));
            }
            Ok(n) => offset += n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                poll_writable(fd, deadline, cancellation)?
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(GuestStreamError::Io(e)),
        }
    }
    Ok(())
}

/// Fail closed: a blocking pipe write can stall past any deadline in the
/// kernel, so honoring `deadline` honestly requires the Unix non-blocking
/// descriptor machinery.
#[cfg(not(unix))]
fn write_deadline(
    _writer: &mut ChildStdin,
    bytes: &[u8],
    _deadline: Instant,
    cap: usize,
    _cancellation: &CancellationToken,
) -> std::result::Result<(), GuestStreamError> {
    if bytes.len() > cap {
        return Err(GuestStreamError::QuotaExceeded);
    }
    Err(GuestStreamError::Io(io::Error::other(
        "bounded guest stdin writes require Unix non-blocking pipe descriptors; \
         Windows hosts are not supported yet",
    )))
}

#[cfg(unix)]
fn set_nonblocking(fd: RawFd) -> Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error()).context("cannot inspect guest pipe flags");
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error()).context("cannot configure guest pipe deadline");
    }
    Ok(())
}

#[cfg(unix)]
fn poll_readable(
    fd: RawFd,
    deadline: Instant,
    cancellation: &CancellationToken,
) -> std::result::Result<(), GuestStreamError> {
    poll_fd(fd, libc::POLLIN, deadline, cancellation)
}
#[cfg(unix)]
fn poll_writable(
    fd: RawFd,
    deadline: Instant,
    cancellation: &CancellationToken,
) -> std::result::Result<(), GuestStreamError> {
    poll_fd(fd, libc::POLLOUT, deadline, cancellation)
}
#[cfg(unix)]
fn poll_fd(
    fd: RawFd,
    events: i16,
    deadline: Instant,
    cancellation: &CancellationToken,
) -> std::result::Result<(), GuestStreamError> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(GuestStreamError::Timeout);
        }
        let mut pfd = libc::pollfd {
            fd,
            events,
            revents: 0,
        };
        if cancellation.is_cancelled() {
            return Err(GuestStreamError::Cancelled);
        }
        let timeout = remaining.as_millis().clamp(1, 100) as i32;
        let result = unsafe { libc::poll(&mut pfd, 1, timeout) };
        if result > 0 {
            return Ok(());
        }
        if result == 0 {
            continue;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(GuestStreamError::Io(error));
        }
    }
}

impl GuestTransport for TartAgentStdio {
    fn exec(
        &self,
        argv: &[OsString],
        input: Option<&[u8]>,
        limits: ExecLimits,
    ) -> Result<ExecOutput> {
        // Inherent method (same behavior the tests pin); the trait form adds
        // only backend-neutral dispatch.
        TartAgentStdio::exec(self, argv, input, limits)
    }

    /// The agent channel answers only when the guest agent is up: probe with
    /// a trivial bounded exec and fail closed on timeout or non-zero exit.
    fn probe(&self, budget: Duration) -> Result<()> {
        let argv = [OsString::from("true")];
        let output = TartAgentStdio::exec(
            self,
            &argv,
            None,
            ExecLimits {
                timeout: budget,
                max_stdin_bytes: 0,
                max_stdout_bytes: 1024,
                max_stderr_bytes: 4096,
            },
        )?;
        if !output.status.success() {
            bail!("guest agent probe command failed ({})", output.status);
        }
        Ok(())
    }

    fn shutdown(&self) -> Result<()> {
        // Stateless: every exec runs its own short-lived `tart exec` child
        // that is reaped by that call. Nothing to tear down.
        Ok(())
    }
}
