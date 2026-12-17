//! Test-only append path for two already provisioned fixed log files.
//! No path-based fallback, log rotation, setup, or application routing.

use super::*;
use private_file::{PrivateFileParent, flush_file, regular_single_link_identity};
use std::io::{Read, Seek, SeekFrom, Write};
use windows_sys::Wdk::Storage::FileSystem::FILE_NON_DIRECTORY_FILE;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_APPEND_DATA, FILE_GENERIC_READ, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
    LockFileEx, UnlockFileEx,
};
use windows_sys::Win32::System::IO::OVERLAPPED;

const MAX_LOG_BYTES: u64 = 8 * 1024 * 1024;
const MAX_LINE_BYTES: usize = 16 * 1024;

#[derive(Clone, Copy)]
enum LogLeaf {
    Audit,
    Events,
}

impl LogLeaf {
    fn name(self) -> &'static str {
        match self {
            Self::Audit => "audit.log",
            Self::Events => "events.jsonl",
        }
    }

    fn component(self) -> ChildName {
        // These are two fixed ordinary disk filenames, not user input.
        ChildName(OrdinaryChild(self.name().encode_utf16().collect()))
    }
}

struct CompleteLine<'line>(&'line [u8]);

impl<'line> CompleteLine<'line> {
    fn check(bytes: &'line [u8]) -> io::Result<Self> {
        if !(2..=MAX_LINE_BYTES).contains(&bytes.len())
            || bytes.last() != Some(&b'\n')
            || bytes[..bytes.len() - 1]
                .iter()
                .any(|b| matches!(b, b'\0' | b'\r' | b'\n'))
            || std::str::from_utf8(bytes).is_err()
        {
            return Err(unsupported("expected one bounded UTF-8 log line"));
        }
        Ok(Self(bytes))
    }

    fn expected_len(&self, before: u64) -> io::Result<u64> {
        before
            .checked_add(self.0.len() as u64)
            .filter(|&len| len <= MAX_LOG_BYTES)
            .ok_or_else(|| unsupported("private log size limit reached; no rotation"))
    }
}

struct PrivateLogs<'borrow, 'root> {
    checked: &'borrow PrivateLogsDirectory<'root>,
}

#[derive(Debug)]
enum AppendError {
    Refused(io::Error),
    UnverifiedAfterWrite(io::Error),
}

impl std::fmt::Display for AppendError {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(error) => write!(out, "no log append issued: {error}"),
            Self::UnverifiedAfterWrite(error) => {
                write!(out, "log append unverified; preserve bytes: {error}")
            }
        }
    }
}

impl std::error::Error for AppendError {}

struct ExclusiveAppendFile(File);

impl ExclusiveAppendFile {
    fn lock(file: File) -> io::Result<Self> {
        let mut range = OVERLAPPED::default(); // offset zero
        // SAFETY: File owns the checked synchronous handle. This fixed
        // byte-range lock is non-blocking and keeps the file identity held.
        if unsafe {
            LockFileEx(
                file.as_raw_handle(),
                LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                0,
                MAX_LOG_BYTES as u32,
                0,
                &mut range,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(file))
    }
}

impl Drop for ExclusiveAppendFile {
    fn drop(&mut self) {
        let mut range = OVERLAPPED::default();
        // SAFETY: unlock the same range on the same live owned handle;
        // it closes immediately afterward regardless of unlock result.
        unsafe {
            UnlockFileEx(
                self.0.as_raw_handle(),
                0,
                MAX_LOG_BYTES as u32,
                0,
                &mut range,
            )
        };
    }
}

impl PrivateLogs<'_, '_> {
    fn append(&self, leaf: LogLeaf, bytes: &[u8]) -> Result<DirectoryIdentity, AppendError> {
        let line = CompleteLine::check(bytes).map_err(AppendError::Refused)?;
        let user = process_user().map_err(AppendError::Refused)?;
        let directory = self
            .checked_directory(&user)
            .map_err(AppendError::Refused)?;
        let file = open_append_only(directory, leaf).map_err(AppendError::Refused)?;
        let opened_length = file.metadata().map_err(AppendError::Refused)?.len();
        let identity = self
            .prove_file(leaf, &file, &user, opened_length)
            .map_err(AppendError::Refused)?;
        let mut locked = ExclusiveAppendFile::lock(file).map_err(AppendError::Refused)?;
        let before = locked.0.metadata().map_err(AppendError::Refused)?.len();
        let expected = line.expected_len(before).map_err(AppendError::Refused)?;
        let current = self
            .prove_file(leaf, &locked.0, &user, before)
            .map_err(AppendError::Refused)?;
        if current != identity {
            return Err(AppendError::Refused(unsupported(
                "log identity changed before append",
            )));
        }
        if before != 0 {
            let mut last = [0];
            locked
                .0
                .seek(SeekFrom::Start(before - 1))
                .map_err(AppendError::Refused)?;
            locked
                .0
                .read_exact(&mut last)
                .map_err(AppendError::Refused)?;
            if last[0] != b'\n' {
                return Err(AppendError::Refused(unsupported(
                    "last log line not complete",
                )));
            }
        }
        // No FILE_WRITE_DATA on this handle; the kernel only appends.
        // On any I/O failure preserve the file; there is no truncate/retry.
        let written = locked
            .0
            .write(line.0)
            .map_err(AppendError::UnverifiedAfterWrite)?;
        if written != line.0.len() {
            return Err(AppendError::UnverifiedAfterWrite(io::Error::other(
                "short append; preserve bytes and do not retry",
            )));
        }
        flush_file(&locked.0).map_err(AppendError::UnverifiedAfterWrite)?;
        let after = self
            .prove_file(leaf, &locked.0, &user, expected)
            .map_err(AppendError::UnverifiedAfterWrite)?;
        let mut tail = vec![0; line.0.len()];
        locked
            .0
            .seek(SeekFrom::Start(before))
            .map_err(AppendError::UnverifiedAfterWrite)?;
        locked
            .0
            .read_exact(&mut tail)
            .map_err(AppendError::UnverifiedAfterWrite)?;
        if after != identity || tail != line.0 {
            return Err(AppendError::UnverifiedAfterWrite(unsupported(
                "log append readback not exact",
            )));
        }
        Ok(identity)
    }

    fn checked_directory(&self, user: &ProcessUser) -> io::Result<&HeldDirectory> {
        let logs = &self.checked.child.directory;
        let checked_root = &self.checked.child._parent.checked;
        let root = verify_private_parent(checked_root, user)?;
        let mut expected = held_name(root, VOLUME_NAME_NT)?;
        expected.extend(r"\logs".encode_utf16());
        if !is_ordinary_directory(&logs.handle)?
            || directory_identity(&logs.handle)? != logs.identity
            || logs.identity.volume_serial != root.identity.volume_serial
            || logs.identity == root.identity
            || held_name(logs, VOLUME_NAME_NT)? != expected
            || private_snapshot(logs, user).is_err()
        {
            return Err(unsupported("held logs directory is unverified"));
        }
        Ok(logs)
    }

    fn prove_file(
        &self,
        leaf: LogLeaf,
        file: &File,
        user: &ProcessUser,
        bytes: u64,
    ) -> io::Result<DirectoryIdentity> {
        let logs = self.checked_directory(user)?;
        let mut expected = held_name(logs, VOLUME_NAME_NT)?;
        expected.push(u16::from(b'\\'));
        expected.extend(leaf.name().encode_utf16());
        let id = regular_single_link_identity(file, bytes)?;
        if id.volume_serial != logs.identity.volume_serial
            || id == logs.identity
            || held_file_name(file, VOLUME_NAME_NT)? != expected
            || volume_guid_prefix(&held_file_name(file, VOLUME_NAME_GUID)?)?
                != volume_guid_prefix(&held_name(logs, VOLUME_NAME_GUID)?)?
            || private_file_snapshot(file, user).is_err()
            || regular_single_link_identity(file, bytes)? != id
        {
            return Err(unsupported("fixed private log identity or ACL unverified"));
        }
        Ok(id)
    }
}

fn open_append_only(directory: &HeldDirectory, leaf: LogLeaf) -> io::Result<File> {
    let mut wide: Vec<_> = leaf.name().encode_utf16().collect();
    let len = (wide.len() * size_of::<u16>()) as u16;
    let name = UNICODE_STRING {
        Length: len,
        MaximumLength: len,
        Buffer: wide.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: directory.handle.as_raw_handle(),
        ObjectName: &name,
        Attributes: OBJ_DONT_REPARSE,
        SecurityDescriptor: null(),
        SecurityQualityOfService: null(),
    };
    let mut raw = null_mut();
    let mut info = IO_STATUS_BLOCK::default();
    // SAFETY: held private logs directory, fixed one-component counted
    // name and aligned outputs remain live. Exclusive OPEN only.
    let status = unsafe {
        NtCreateFile(
            &mut raw,
            FILE_APPEND_DATA | FILE_GENERIC_READ | SYNCHRONIZE,
            &attributes,
            &mut info,
            null(),
            0,
            0,
            FILE_OPEN,
            FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            null(),
            0,
        )
    };
    if status < 0 {
        // SAFETY: value-only native status conversion.
        return Err(io::Error::from_raw_os_error(unsafe {
            RtlNtStatusToDosError(status) as i32
        }));
    }
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(unsupported("native log open returned no handle"));
    }
    // SAFETY: a nonnegative result transferred the owned file handle.
    let file = unsafe { File::from_raw_handle(raw) };
    if status != STATUS_SUCCESS || info.Information != FILE_OPENED as usize {
        return Err(unsupported(
            "native log open has no exact FILE_OPENED receipt",
        ));
    }
    Ok(file)
}

#[test]
fn private_log_line_and_growth_bounds_are_exact() {
    for invalid in [
        b"".as_slice(),
        b"\n",
        b"a",
        b"a\nb\n",
        b"a\r\n",
        b"\0\n",
        b"\xff\n",
    ] {
        assert!(CompleteLine::check(invalid).is_err());
    }
    assert!(CompleteLine::check(&vec![b'a'; MAX_LINE_BYTES + 1]).is_err());
    let line = CompleteLine::check(b"value\n").unwrap();
    assert_eq!(line.expected_len(MAX_LOG_BYTES - 6).unwrap(), MAX_LOG_BYTES);
    assert!(line.expected_len(MAX_LOG_BYTES - 5).is_err());
    assert!(line.expected_len(u64::MAX).is_err());
}

fn copy_identity(id: &DirectoryIdentity) -> DirectoryIdentity {
    DirectoryIdentity {
        volume_serial: id.volume_serial,
        file_id: id.file_id,
    }
}

pub(super) fn verify_native_append_fixture(
    parent: &PrivateFileParent,
    checked: &PrivateLogsDirectory<'_>,
) -> Result<(), Box<dyn std::error::Error>> {
    let logs = PrivateLogs { checked };
    let audit = LogLeaf::Audit;
    let events = LogLeaf::Events;
    assert!(matches!(
        logs.append(audit, b"missing\n"),
        Err(AppendError::Refused(_))
    ));
    // Newly created files inside the pre-existing private diagnostic logs
    // directory. Production append can neither create nor open arbitrary names.
    let audit_file = parent.create_and_flush(&audit.component(), 0o600, b"before\n")?;
    let audit_id = copy_identity(&audit_file.identity);
    drop(audit_file);
    let events_file = parent.create_and_flush(&events.component(), 0o600, b"")?;
    let events_id = copy_identity(&events_file.identity);
    drop(events_file);

    assert!(matches!(
        logs.append(audit, b"not a complete line"),
        Err(AppendError::Refused(_))
    ));
    assert_eq!(logs.append(audit, b"after\n")?, audit_id);
    assert_eq!(logs.append(events, b"{\"fixture\":true}\n")?, events_id);
    let held = logs.checked_directory(&process_user()?)?;
    let mut audit_observation = open_append_only(held, audit)?;
    let mut audit_bytes = Vec::new();
    (&mut audit_observation)
        .take(128)
        .read_to_end(&mut audit_bytes)?;
    assert_eq!(audit_bytes, b"before\nafter\n");
    // A competing ordinary open is refused while the same held file is
    // exclusively open, without seeking, writing, or replacing anything.
    assert!(matches!(
        logs.append(audit, b"never appended\n"),
        Err(AppendError::Refused(_))
    ));
    drop(audit_observation);
    assert_eq!(logs.append(audit, b"after release\n")?, audit_id);
    let mut final_bytes = Vec::new();
    open_append_only(held, audit)?
        .take(128)
        .read_to_end(&mut final_bytes)?;
    assert_eq!(final_bytes, b"before\nafter\nafter release\n");

    Ok(())
}
