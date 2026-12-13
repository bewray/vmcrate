//! Bounded line input for confirmations made while an operation lock is held.
//!
//! Reads use the raw descriptor after readiness polling, avoiding a detached
//! reader thread and buffered-reader prefetch after a timeout.

use std::io;
use std::time::Duration;

#[cfg(unix)]
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);
#[cfg(unix)]
pub(crate) const MAX_TIMEOUT: Duration = Duration::from_secs(3600);
#[cfg(unix)]
pub const DEFAULT_MAX_BYTES: usize = 4096;
#[cfg(unix)]
const ENV_TIMEOUT: &str = "VMCRATE_CONFIRM_TIMEOUT_SECONDS";

/// A bounded line and whether it ended with a newline rather than EOF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BoundedLine {
    pub bytes: Vec<u8>,
    pub complete: bool,
}

/// Resolve the confirmation timeout from `VMCRATE_CONFIRM_TIMEOUT_SECONDS`.
/// The value must be a positive integer no greater than one hour.
#[cfg(unix)]
pub(crate) fn timeout_from_env() -> io::Result<Duration> {
    let Some(value) = std::env::var_os(ENV_TIMEOUT) else {
        return parse_timeout(None);
    };
    let value = value.to_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{ENV_TIMEOUT} must be a positive integer from 1 to 3600"),
        )
    })?;
    parse_timeout(Some(value))
}

#[cfg(unix)]
fn parse_timeout(value: Option<&str>) -> io::Result<Duration> {
    let Some(value) = value else {
        return Ok(DEFAULT_TIMEOUT);
    };
    let seconds = value.parse::<u64>().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{ENV_TIMEOUT} must be a positive integer from 1 to 3600"),
        )
    })?;
    if seconds == 0 || seconds > MAX_TIMEOUT.as_secs() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{ENV_TIMEOUT} must be a positive integer from 1 to 3600"),
        ));
    }
    Ok(Duration::from_secs(seconds))
}

/// Read a confirmation line from stdin using the configured timeout and byte
/// limit. Timeout and oversized input are errors; EOF returns any partial line.
#[cfg(unix)]
pub(crate) fn read_confirmation_line() -> io::Result<BoundedLine> {
    let stdin = io::stdin();
    read_line_bounded(&stdin, timeout_from_env()?, DEFAULT_MAX_BYTES)
}

/// Read one line without waiting beyond `timeout` or retaining more than
/// `max_bytes`. `bytes` includes the terminating newline, when present.
/// EOF returns a partial line just as `Read::read_line` does.
#[cfg(unix)]
pub(crate) fn read_line_bounded<R>(
    reader: &R,
    timeout: Duration,
    max_bytes: usize,
) -> io::Result<BoundedLine>
where
    R: std::os::fd::AsRawFd,
{
    use std::time::Instant;

    let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "confirmation timeout is out of range",
        )
    })?;
    let fd = reader.as_raw_fd();
    match classify_fd(fd)? {
        DescriptorKind::Null => {
            return Ok(BoundedLine {
                bytes: Vec::new(),
                complete: false,
            });
        }
        DescriptorKind::Regular => return read_regular_file_line(fd, timeout, max_bytes),
        DescriptorKind::Pollable => {}
    }
    let mut bytes = Vec::with_capacity(max_bytes.min(128));
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out waiting for confirmation",
            ));
        }
        let millis = remaining.as_millis() + u128::from(remaining.subsec_nanos() % 1_000_000 != 0);
        let millis = millis.clamp(1, i32::MAX as u128) as i32;
        let mut descriptor = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: descriptor points to one initialized pollfd for this call.
        let ready = unsafe { libc::poll(&mut descriptor, 1, millis) };
        if ready == 0 {
            continue;
        }
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if descriptor.revents & libc::POLLNVAL != 0 {
            if is_null_device_fd(fd)? {
                return Ok(BoundedLine {
                    bytes,
                    complete: false,
                });
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "confirmation input descriptor is invalid",
            ));
        }
        if descriptor.revents & libc::POLLERR != 0 {
            return Err(io::Error::other("confirmation input reported a poll error"));
        }
        if descriptor.revents & (libc::POLLIN | libc::POLLHUP) == 0 {
            continue;
        }

        let mut byte = [0u8; 1];
        // SAFETY: the reader owns a live descriptor and `byte` points to a
        // writable one-byte buffer for the duration of this call.
        let read = unsafe { libc::read(fd, byte.as_mut_ptr().cast(), 1) };
        if read >= 0 {
            match read {
                0 => {
                    return Ok(BoundedLine {
                        bytes,
                        complete: false,
                    });
                }
                _ => {
                    if bytes.len() == max_bytes {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "confirmation input exceeds the maximum line length",
                        ));
                    }
                    let complete = byte[0] == b'\n';
                    bytes.push(byte[0]);
                    if complete {
                        return Ok(BoundedLine { bytes, complete });
                    }
                }
            }
        } else {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted
                || error.kind() == io::ErrorKind::WouldBlock
            {
                continue;
            }
            return Err(error);
        }
    }
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DescriptorKind {
    Null,
    Regular,
    Pollable,
}

#[cfg(unix)]
fn classify_fd(fd: std::os::fd::RawFd) -> io::Result<DescriptorKind> {
    use std::mem::MaybeUninit;

    let mut stat = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstat initializes the supplied stat when it succeeds.
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful fstat initialized the full stat structure.
    let stat = unsafe { stat.assume_init() };
    let file_type = stat.st_mode & libc::S_IFMT;
    if file_type == libc::S_IFREG {
        return Ok(DescriptorKind::Regular);
    }
    if file_type == libc::S_IFCHR && is_null_device_fd(fd)? {
        return Ok(DescriptorKind::Null);
    }
    Ok(DescriptorKind::Pollable)
}

#[cfg(unix)]
fn is_null_device_fd(fd: std::os::fd::RawFd) -> io::Result<bool> {
    use std::mem::MaybeUninit;
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let null_metadata = std::fs::metadata("/dev/null")?;
    if !null_metadata.file_type().is_char_device() {
        return Ok(false);
    }
    let mut stat = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstat initializes the supplied stat when it succeeds.
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful fstat initialized the full stat structure.
    let stat = unsafe { stat.assume_init() };
    Ok((stat.st_mode & libc::S_IFMT) == libc::S_IFCHR
        && u64::try_from(stat.st_rdev).ok() == Some(null_metadata.rdev()))
}

#[cfg(unix)]
fn read_regular_file_line(
    fd: std::os::fd::RawFd,
    timeout: Duration,
    max_bytes: usize,
) -> io::Result<BoundedLine> {
    use std::time::Instant;

    let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "confirmation timeout is out of range",
        )
    })?;
    let mut bytes = Vec::with_capacity(max_bytes.min(128));
    loop {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out waiting for confirmation",
            ));
        }
        let mut byte = [0u8; 1];
        // SAFETY: the descriptor was validated by fstat and `byte` is a
        // writable one-byte buffer. A regular-file read may still block in
        // the filesystem; the deadline is checked before each read.
        let read = unsafe { libc::read(fd, byte.as_mut_ptr().cast(), 1) };
        if read == 0 {
            return Ok(BoundedLine {
                bytes,
                complete: false,
            });
        }
        if read < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if bytes.len() == max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "confirmation input exceeds the maximum line length",
            ));
        }
        let complete = byte[0] == b'\n';
        bytes.push(byte[0]);
        if complete {
            return Ok(BoundedLine { bytes, complete });
        }
    }
}

#[cfg(not(unix))]
pub(crate) fn read_confirmation_line() -> io::Result<BoundedLine> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "bounded confirmation input is supported only on Unix hosts",
    ))
}

#[cfg(not(unix))]
#[allow(dead_code)] // Unsupported-platform counterpart to the Unix implementation.
pub(crate) fn read_line_bounded<R>(
    _reader: &R,
    _timeout: Duration,
    _max_bytes: usize,
) -> io::Result<BoundedLine> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "bounded confirmation input is supported only on Unix hosts",
    ))
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use super::*;
    #[cfg(unix)]
    use std::io::Write;

    #[cfg(unix)]
    #[test]
    fn reads_complete_line_and_preserves_legacy_y_bytes() {
        use std::os::unix::net::UnixStream;

        let (mut writer, reader) = UnixStream::pair().unwrap();
        writer.write_all(b"y\r\n").unwrap();
        let line = read_line_bounded(&reader, Duration::from_secs(1), 8).unwrap();
        assert_eq!(line.bytes, b"y\r\n");
        assert!(line.complete);
    }

    #[cfg(unix)]
    #[test]
    fn eof_returns_partial_line_without_treating_it_as_complete() {
        use std::os::unix::net::UnixStream;

        let (mut writer, reader) = UnixStream::pair().unwrap();
        writer.write_all(b"Y").unwrap();
        drop(writer);
        let line = read_line_bounded(&reader, Duration::from_secs(1), 8).unwrap();
        assert_eq!(line.bytes, b"Y");
        assert!(!line.complete);
    }

    #[cfg(unix)]
    #[test]
    fn open_input_without_newline_times_out() {
        use std::os::unix::net::UnixStream;

        let (mut writer, reader) = UnixStream::pair().unwrap();
        writer.write_all(b"y").unwrap();
        let error = read_line_bounded(&reader, Duration::from_millis(30), 8).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_input_over_byte_limit() {
        use std::os::unix::net::UnixStream;

        let (mut writer, reader) = UnixStream::pair().unwrap();
        writer.write_all(b"answer\n").unwrap();
        let error = read_line_bounded(&reader, Duration::from_secs(1), 5).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[cfg(unix)]
    #[test]
    fn complete_line_returns_while_writer_remains_open() {
        use std::os::unix::net::UnixStream;

        let (mut writer, reader) = UnixStream::pair().unwrap();
        writer.write_all(b"y\n").unwrap();
        let line = read_line_bounded(&reader, Duration::from_secs(1), 8).unwrap();
        assert_eq!(line.bytes, b"y\n");
        assert!(line.complete);
    }

    #[cfg(unix)]
    #[test]
    fn null_device_is_eof_and_regular_files_keep_line_behavior() {
        use std::fs::File;
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;

        let null = File::open("/dev/null").unwrap();
        let eof = read_line_bounded(&null, Duration::from_secs(1), 8).unwrap();
        assert!(eof.bytes.is_empty());
        assert!(!eof.complete);

        let path = std::env::temp_dir().join(format!(
            "vmcrate-confirmation-{}-{}.txt",
            std::process::id(),
            std::thread::current().name().unwrap_or("test")
        ));
        let mut writer = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        writer.write_all(b"y\n").unwrap();
        drop(writer);
        let input = File::open(&path).unwrap();
        let line = read_line_bounded(&input, Duration::from_secs(1), 8).unwrap();
        assert_eq!(line.bytes, b"y\n");
        assert!(line.complete);
        drop(input);
        std::fs::remove_file(path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn invalid_descriptor_is_an_error_not_eof() {
        struct InvalidFd;
        impl std::os::fd::AsRawFd for InvalidFd {
            fn as_raw_fd(&self) -> std::os::fd::RawFd {
                -1
            }
        }

        let error = read_line_bounded(&InvalidFd, Duration::from_secs(1), 8).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EBADF));
    }

    #[cfg(unix)]
    #[test]
    fn timeout_setting_is_capped_and_rejects_zero() {
        assert_eq!(parse_timeout(Some("60")).unwrap(), Duration::from_secs(60));
        assert!(parse_timeout(Some("0")).is_err());
        assert!(parse_timeout(Some("3601")).is_err());
        assert_eq!(parse_timeout(None).unwrap(), DEFAULT_TIMEOUT);
    }
}
