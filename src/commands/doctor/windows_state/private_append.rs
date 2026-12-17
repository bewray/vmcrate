//! Test-only append path for two already provisioned fixed log files.
//! No path-based fallback, log rotation, setup, or application routing.

use super::*;
use file_evidence::{flush_file, regular_single_link_identity};
use private_file::PrivateFileParent;
use std::io::{Read, Seek, SeekFrom, Write};
use windows_sys::Wdk::Storage::FileSystem::FILE_NON_DIRECTORY_FILE;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_APPEND_DATA, FILE_GENERIC_READ, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
    LockFileEx, UnlockFileEx,
};
use windows_sys::Win32::System::IO::OVERLAPPED;

#[path = "private_append_flow.rs"]
mod flow;
#[path = "private_append_process_fixture.rs"]
pub(super) mod process_fixture;
use flow::{
    AppendError, AppendIo, AppendStage, CompleteLine, LogLeaf, MAX_LOG_BYTES, append_locked,
};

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

struct PrivateLogs<'borrow, 'root> {
    checked: &'borrow PrivateLogsDirectory<'root>,
}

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

struct LockedLogIo<'file, 'borrow, 'root> {
    logs: &'file PrivateLogs<'borrow, 'root>,
    file: ExclusiveAppendFile,
    leaf: LogLeaf,
    user: &'file ProcessUser,
    identity: &'file DirectoryIdentity,
}

impl AppendIo for LockedLogIo<'_, '_, '_> {
    fn prove_same_file(&mut self, length: u64) -> io::Result<bool> {
        Ok(self
            .logs
            .prove_file(self.leaf, &self.file.0, self.user, length)?
            == *self.identity)
    }

    fn read_exact_at(&mut self, offset: u64, bytes: &mut [u8]) -> io::Result<()> {
        self.file.0.seek(SeekFrom::Start(offset))?;
        self.file.0.read_exact(bytes)
    }

    fn append_once(&mut self, bytes: &[u8]) -> io::Result<usize> {
        // No FILE_WRITE_DATA on this handle; the kernel only appends.
        self.file.0.write(bytes)
    }

    fn flush_file(&mut self) -> io::Result<()> {
        flush_file(&self.file.0)
    }
}

impl PrivateLogs<'_, '_> {
    fn append(&self, leaf: LogLeaf, bytes: &[u8]) -> Result<DirectoryIdentity, AppendError> {
        self.append_with_fixture_proof(leaf, bytes, |_, _| Ok(()))
    }

    fn append_with_fixture_proof(
        &self,
        leaf: LogLeaf,
        bytes: &[u8],
        fixture_proof: impl FnOnce(&mut LockedLogIo<'_, '_, '_>, u64) -> io::Result<()>,
    ) -> Result<DirectoryIdentity, AppendError> {
        let refused = |stage, error: io::Error| AppendError::refused_io(leaf, stage, &error);
        let line = CompleteLine::check(leaf, bytes)?;
        let user =
            process_user().map_err(|error| refused(AppendStage::VerifyProcessOwner, error))?;
        let directory = self
            .checked_directory(&user)
            .map_err(|error| refused(AppendStage::VerifyDirectory, error))?;
        let file = open_append_only(directory, leaf)
            .map_err(|error| refused(AppendStage::OpenExisting, error))?;
        let opened_length = file
            .metadata()
            .map_err(|error| refused(AppendStage::ReadInitialLength, error))?
            .len();
        let identity = self
            .prove_file(leaf, &file, &user, opened_length)
            .map_err(|error| refused(AppendStage::VerifyOpenedFile, error))?;
        let locked = ExclusiveAppendFile::lock(file)
            .map_err(|error| refused(AppendStage::LockFile, error))?;
        let before = locked
            .0
            .metadata()
            .map_err(|error| refused(AppendStage::ReadLockedLength, error))?
            .len();
        let mut io = LockedLogIo {
            logs: self,
            file: locked,
            leaf,
            user: &user,
            identity: &identity,
        };
        fixture_proof(&mut io, before)
            .map_err(|error| refused(AppendStage::VerifyLockedFile, error))?;
        append_locked(leaf, &mut io, before, line)?;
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
        Err(AppendError {
            status: flow::AppendStatus::RefusedBeforeWrite,
            stage: AppendStage::OpenExisting,
            ..
        })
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
        Err(AppendError {
            status: flow::AppendStatus::RefusedBeforeWrite,
            stage: AppendStage::ValidateRecord,
            ..
        })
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
        Err(AppendError {
            status: flow::AppendStatus::RefusedBeforeWrite,
            stage: AppendStage::OpenExisting,
            ..
        })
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
