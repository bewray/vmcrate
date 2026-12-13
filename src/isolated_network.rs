//! Tart `--net-fd` attachment with a discard-only userspace datagram drain.
//!
//! This primitive intentionally has no forwarding sockets, NAT, DNS, or
//! fallback path. The datagram FD is the only network attachment passed to
//! Tart. A future broker must use a separate explicit host service channel.

#[cfg(unix)]
use anyhow::{Context, Result, bail};
#[cfg(unix)]
use std::fs::{self, OpenOptions};
#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::process::CommandExt;
#[cfg(unix)]
use std::path::PathBuf;
#[cfg(unix)]
use std::process::{Child, ExitStatus};
#[cfg(unix)]
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(unix)]
use std::thread;
#[cfg(unix)]
use std::thread::JoinHandle;
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
#[derive(Debug, Clone)]
pub struct IsolatedNetworkConfig {
    pub tart_bin: PathBuf,
    pub vm_name: String,
    pub log_path: PathBuf,
    /// Arguments are extra non-network run options. Network, mounts, and VM
    /// identity are controlled by this module and cannot be overridden.
    pub run_args: Vec<String>,
    pub home: Option<PathBuf>,
}

#[cfg(unix)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DrainStats {
    pub frames_dropped: u64,
    pub bytes_dropped: u64,
}

#[cfg(unix)]
#[derive(Default)]
struct Counters {
    frames: AtomicU64,
    bytes: AtomicU64,
    alive: AtomicBool,
}

#[cfg(unix)]
pub struct IsolatedVm {
    child: Child,
    drainer: Option<JoinHandle<()>>,
    counters: Arc<Counters>,
    generation: String,
}

#[cfg(unix)]
impl IsolatedVm {
    /// Launch is Unix-only by nature: it hands a datagram socketpair endpoint
    /// to Tart via `--net-fd` and clears CLOEXEC in `pre_exec`. Non-Unix
    /// hosts fail closed instead of launching an unisolated VM (house
    /// pattern of `fsx::windows` / `backends::BackendKind::select`).
    #[cfg(unix)]
    pub fn launch(config: IsolatedNetworkConfig) -> Result<Self> {
        validate_config(&config)?;
        let (host_fd, peer_fd) =
            datagram_pair().context("isolated launch stage: create Unix datagram socketpair")?;
        let actual_fd = peer_fd.as_raw_fd();
        let mut command = Command::new(&config.tart_bin);
        command
            .arg("run")
            .args(["--no-graphics", "--no-audio", "--no-clipboard"]);
        command.arg(format!("--net-fd={actual_fd}"));
        command.args(&config.run_args).arg(&config.vm_name);
        command.env_clear();
        command.env("PATH", "/usr/bin:/bin:/opt/homebrew/bin");
        if let Some(home) = &config.home {
            command.env("HOME", home);
        }
        let log = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&config.log_path)
            .with_context(|| {
                format!(
                    "cannot create private Tart log {}",
                    config.log_path.display()
                )
            })?;
        let stderr = log
            .try_clone()
            .context("cannot duplicate Tart log handle")?;
        command
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(stderr));
        // Rust's child FD setup honors CLOEXEC. Clear it only for the exact
        // peer descriptor immediately before exec; do not assume FD 3.
        unsafe {
            command.pre_exec(move || clear_cloexec(actual_fd));
        }
        let mut child = command
            .spawn()
            .context("isolated launch stage: spawn Tart with selected datagram FD")?;
        drop(peer_fd);
        let generation = format!("{}:{}", std::process::id(), child.id());
        let counters = Arc::new(Counters::default());
        counters.alive.store(true, Ordering::Release);
        let drain_counters = counters.clone();
        let drainer = thread::Builder::new()
            .name(format!("vmcrate-netdrain-{}", child.id()))
            .spawn(move || drain_and_drop(host_fd, drain_counters))
            .context("isolated launch stage: start discard-only network drainer")?;
        // A launch can fail immediately (invalid Tart options, absent VM).
        thread::sleep(Duration::from_millis(100));
        if let Some(status) = child
            .try_wait()
            .context("isolated launch stage: inspect Tart child after spawn")?
        {
            let _ = drainer.join();
            bail!("Tart isolated-network launch exited immediately ({status})");
        }
        Ok(Self {
            child,
            drainer: Some(drainer),
            counters,
            generation,
        })
    }

    /// Fail closed: the isolated network attachment depends on Unix datagram
    /// socketpairs and exec-time descriptor control.
    #[cfg(not(unix))]
    pub fn launch(_config: IsolatedNetworkConfig) -> Result<Self> {
        bail!(
            "isolated Tart network launches require Unix datagram socketpairs and \
             --net-fd descriptor passing; Windows hosts are not supported yet"
        )
    }

    pub fn generation(&self) -> &str {
        &self.generation
    }

    pub fn stats(&self) -> DrainStats {
        DrainStats {
            frames_dropped: self.counters.frames.load(Ordering::Relaxed),
            bytes_dropped: self.counters.bytes.load(Ordering::Relaxed),
        }
    }

    pub fn drainer_alive(&self) -> bool {
        self.counters.alive.load(Ordering::Acquire)
    }

    pub fn try_wait(&mut self) -> Result<Option<ExitStatus>> {
        let status = self
            .child
            .try_wait()
            .context("cannot inspect owned Tart process")?;
        if status.is_some() {
            self.join_drainer();
        }
        Ok(status)
    }

    #[allow(dead_code)] // used by the runtime shutdown path
    pub fn wait(&mut self) -> Result<ExitStatus> {
        let status = self
            .child
            .wait()
            .context("cannot wait for owned Tart process")?;
        self.join_drainer();
        Ok(status)
    }

    /// Stop only the Tart child owned by this handle. It does not issue
    /// `tart stop <name>`, which could affect a later VM generation.
    pub fn stop(&mut self) -> Result<ExitStatus> {
        match self
            .child
            .try_wait()
            .context("cannot inspect owned Tart process")?
        {
            Some(status) => {
                self.join_drainer();
                Ok(status)
            }
            None => {
                self.child
                    .kill()
                    .context("cannot stop owned Tart process")?;
                let status = self
                    .child
                    .wait()
                    .context("cannot reap owned Tart process")?;
                self.join_drainer();
                Ok(status)
            }
        }
    }

    fn join_drainer(&mut self) {
        if let Some(join) = self.drainer.take() {
            let _ = join.join();
        }
    }
}

#[cfg(unix)]
impl Drop for IsolatedVm {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        self.join_drainer();
    }
}

#[cfg(all(test, unix))]
#[allow(clippy::items_after_test_module)] // test module precedes staged helpers; moving them would churn the file
mod tests {
    use super::{clear_cloexec, datagram_pair};
    use std::mem::size_of;
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    use std::process::Command;
    use std::time::Duration;

    #[test]
    fn selected_datagram_fd_stays_connected_across_exec() {
        let (host, peer) = datagram_pair().unwrap();
        let peer_fd = peer.as_raw_fd();
        let mut actual_type = 0;
        let mut type_len = size_of::<libc::c_int>() as libc::socklen_t;
        assert_eq!(
            unsafe {
                libc::getsockopt(
                    peer_fd,
                    libc::SOL_SOCKET,
                    libc::SO_TYPE,
                    (&mut actual_type as *mut libc::c_int).cast(),
                    &mut type_len,
                )
            },
            0
        );
        assert_eq!(actual_type, libc::SOCK_DGRAM);
        let mut peer_address: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut peer_address_len = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        assert_eq!(
            unsafe {
                libc::getpeername(
                    peer_fd,
                    (&mut peer_address as *mut libc::sockaddr_storage).cast(),
                    &mut peer_address_len,
                )
            },
            0,
            "socketpair peer must be connected before exec"
        );
        assert_eq!(peer_address.ss_family as libc::c_int, libc::AF_UNIX);
        assert_ne!(
            unsafe { libc::fcntl(peer_fd, libc::F_GETFD) } & libc::FD_CLOEXEC,
            0,
            "socketpair descriptors must start close-on-exec"
        );

        // Exercise the same exact-FD CLOEXEC clear used for Tart. The Python
        // child verifies socket type/peer and sends a datagram back.
        let fd_arg = peer_fd.to_string();
        let mut child = Command::new("python3");
        child
            .arg("-c")
            .arg("import socket,sys; s=socket.socket(fileno=int(sys.argv[1])); assert s.getsockopt(socket.SOL_SOCKET,socket.SO_TYPE)==socket.SOCK_DGRAM; s.getpeername(); s.send(b'fd-survived-exec')")
            .arg(fd_arg);
        unsafe {
            child.pre_exec(move || clear_cloexec(peer_fd));
        }
        let mut process = child.spawn().expect("spawn FD verification helper");
        drop(peer);

        let mut pollfd = libc::pollfd {
            fd: host.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        assert_eq!(
            unsafe { libc::poll(&mut pollfd, 1, Duration::from_secs(2).as_millis() as i32) },
            1,
            "child datagram did not reach connected host endpoint"
        );
        let mut bytes = [0u8; 64];
        let received =
            unsafe { libc::recv(host.as_raw_fd(), bytes.as_mut_ptr().cast(), bytes.len(), 0) };
        assert_eq!(&bytes[..received as usize], b"fd-survived-exec");
        assert!(process.wait().unwrap().success());

        let host_flags = unsafe { libc::fcntl(host.as_raw_fd(), libc::F_GETFL) };
        assert!(host_flags >= 0);
        assert_eq!(host_flags & libc::O_NONBLOCK, 0);

        let mut read_timeout: libc::timeval = unsafe { std::mem::zeroed() };
        let mut read_timeout_len = std::mem::size_of::<libc::timeval>() as libc::socklen_t;
        assert_eq!(
            unsafe {
                libc::getsockopt(
                    host.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    (&mut read_timeout as *mut libc::timeval).cast(),
                    &mut read_timeout_len,
                )
            },
            0
        );
        assert_eq!((read_timeout.tv_sec, read_timeout.tv_usec), (0, 0));
    }
}

#[cfg(unix)]
fn validate_config(config: &IsolatedNetworkConfig) -> Result<()> {
    if config.vm_name.is_empty()
        || config.vm_name.contains('/')
        || config.vm_name.bytes().any(|b| b.is_ascii_control())
    {
        bail!("invalid Tart VM name for isolated launch");
    }
    if config.tart_bin.as_os_str().is_empty() {
        bail!("Tart binary path is empty");
    }
    if config.log_path.as_os_str().is_empty() {
        bail!("isolated Tart log path is empty");
    }
    if config
        .run_args
        .iter()
        .any(|arg| arg.starts_with("--net-") || arg.starts_with("--dir") || arg == "--rosetta")
    {
        bail!(
            "isolated Tart launch does not accept alternate networking, mounts, or Rosetta arguments"
        );
    }
    if let Some(parent) = config.log_path.parent() {
        let meta = fs::symlink_metadata(parent).with_context(|| {
            format!("cannot inspect private log directory {}", parent.display())
        })?;
        if !meta.is_dir() || meta.file_type().is_symlink() || meta.permissions().mode() & 0o077 != 0
        {
            bail!("isolated Tart log directory must be a real directory with mode 0700");
        }
    }
    Ok(())
}

#[cfg(unix)]
fn datagram_pair() -> Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1, -1];
    let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) };
    if rc != 0 {
        return Err(io::Error::last_os_error()).context("cannot create Unix datagram pair");
    }
    // SAFETY: socketpair returned two owned descriptors.
    let host = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let peer = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    // Darwin libc does not expose SOCK_CLOEXEC. Set close-on-exec immediately
    // after socketpair and clear it only for the selected Tart child in
    // pre_exec. The descriptors are not exposed to any other code path.
    for fd in [host.as_raw_fd(), peer.as_raw_fd()] {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error())
                .context("cannot protect network FDs from exec inheritance");
        }
    }
    Ok((host, peer))
}

#[cfg(unix)]
fn clear_cloexec(fd: libc::c_int) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        let error = io::Error::last_os_error();
        return Err(io::Error::new(
            error.kind(),
            format!("F_GETFD failed for selected Tart network descriptor: {error}"),
        ));
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) } < 0 {
        let error = io::Error::last_os_error();
        return Err(io::Error::new(
            error.kind(),
            format!("F_SETFD failed to clear CLOEXEC on selected Tart network descriptor: {error}"),
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn drain_and_drop(fd: OwnedFd, counters: Arc<Counters>) {
    let raw = fd.as_raw_fd();
    let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        counters.alive.store(false, Ordering::Release);
        return;
    }
    let mut buffer = vec![0u8; 65535];
    let mut pollfd = libc::pollfd {
        fd: raw,
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        let rc = unsafe { libc::poll(&mut pollfd, 1, 100) };
        if rc < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if rc == 0 {
            continue;
        }
        loop {
            let n = unsafe { libc::recv(raw, buffer.as_mut_ptr().cast(), buffer.len(), 0) };
            if n > 0 {
                counters.frames.fetch_add(1, Ordering::Relaxed);
                counters.bytes.fetch_add(n as u64, Ordering::Relaxed);
                // Intentionally discard data. No response or forwarding path.
                continue;
            }
            if n == 0 {
                break;
            }
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::WouldBlock {
                break;
            }
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            counters.alive.store(false, Ordering::Release);
            return;
        }
        if pollfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            break;
        }
    }
    counters.alive.store(false, Ordering::Release);
}
