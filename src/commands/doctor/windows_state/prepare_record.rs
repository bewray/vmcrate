//! One explicit Windows preparation receipt. This is not application logging;
//! the fixed entry is never opened, adopted, repaired, rotated, or replaced.

use super::super::super::prepare_record_flow::RecordOutcome;
use super::*;
use file_evidence::{flush_file, regular_single_link_identity};
use std::io::{Read, Seek, SeekFrom, Write};
use windows_sys::Wdk::Storage::FileSystem::FILE_NON_DIRECTORY_FILE;
use windows_sys::Win32::Storage::FileSystem::{FILE_APPEND_DATA, FILE_GENERIC_READ};

const NAME: &str = "state-prepare.v1.jsonl";
pub(super) fn create(logs: &PrivateLogsDirectory<'_>) -> StateRecord {
    create_and_finish(logs, |mut io| finish(&mut io))
}

/// The OS authority and all checks up to acquisition are independent of
/// the post-create collaborator. The normal caller uses only NativeReceipt.
fn create_and_finish(
    logs: &PrivateLogsDirectory<'_>,
    finish_created: impl FnOnce(NativeReceipt<'_, '_>) -> RecordOutcome,
) -> StateRecord {
    let owner = match process_user() {
        Ok(user) => user,
        Err(_) => return StateRecord::RefusedBeforeCreate,
    };
    let descriptor = match owner_only_descriptor(&owner) {
        Ok(descriptor) => descriptor,
        Err(_) => return StateRecord::RefusedBeforeCreate,
    };
    let log_name = ChildName(OrdinaryChild("logs".encode_utf16().collect()));
    let directory = &logs.child.directory;
    let parent = logs.child._parent;
    if parent.check_child(&log_name, directory, &owner).is_err() {
        return StateRecord::RefusedBeforeCreate;
    }

    let file = match create_relative_receipt(directory, &descriptor) {
        Ok(file) => file,
        Err(status) => return status,
    };
    StateRecord::Created(finish_created(NativeReceipt {
        file,
        logs,
        log_name,
        owner,
    }))
}

struct NativeReceipt<'logs, 'root> {
    file: File,
    logs: &'logs PrivateLogsDirectory<'root>,
    log_name: ChildName,
    owner: ProcessUser,
}

impl ReceiptIo for NativeReceipt<'_, '_> {
    type Identity = DirectoryIdentity;

    fn prove(&mut self, expected_len: u64) -> io::Result<DirectoryIdentity> {
        prove(
            &self.file,
            self.logs,
            &self.log_name,
            &self.owner,
            expected_len,
        )
    }

    fn write_once(&mut self, bytes: &[u8]) -> io::Result<usize> {
        // Fresh FILE_CREATE + ShareAccess=0. Without FILE_WRITE_DATA this
        // live handle can append, never replace or write at an offset.
        self.file.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        flush_file(&self.file)
    }

    fn read_back(&mut self, bytes: &mut [u8]) -> io::Result<()> {
        self.file.seek(SeekFrom::Start(0))?;
        self.file.read_exact(bytes)
    }
}

fn prove(
    file: &File,
    logs: &PrivateLogsDirectory<'_>,
    log_name: &ChildName,
    owner: &ProcessUser,
    expected_len: u64,
) -> io::Result<DirectoryIdentity> {
    let directory = &logs.child.directory;
    let parent = logs.child._parent;
    parent.check_child(log_name, directory, owner)?;
    let mut expected = held_name(directory, VOLUME_NAME_NT)?;
    expected.push(u16::from(b'\\'));
    expected.extend(NAME.encode_utf16());
    let id = regular_single_link_identity(file, expected_len)?;
    if id.volume_serial != directory.identity.volume_serial
        || id == directory.identity
        || parent
            .checked
            .walk
            .directories
            .iter()
            .any(|ancestor| ancestor.identity == id)
        || held_file_name(file, VOLUME_NAME_NT)? != expected
        || volume_guid_prefix(&held_file_name(file, VOLUME_NAME_GUID)?)?
            != volume_guid_prefix(&held_name(directory, VOLUME_NAME_GUID)?)?
        || private_file_snapshot(file, owner).is_err()
        || regular_single_link_identity(file, expected_len)? != id
    {
        return Err(unsupported(
            "preparation receipt identity or privacy unverified",
        ));
    }
    parent.check_child(log_name, directory, owner)?;
    Ok(id)
}

fn create_relative_receipt(
    logs: &HeldDirectory,
    descriptor: &SecurityDescriptor,
) -> Result<File, StateRecord> {
    let mut wide: Vec<_> = NAME.encode_utf16().collect();
    let len = (wide.len() * size_of::<u16>()) as u16;
    let name = UNICODE_STRING {
        Length: len,
        MaximumLength: len,
        Buffer: wide.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: logs.handle.as_raw_handle(),
        ObjectName: &name,
        Attributes: OBJ_DONT_REPARSE,
        SecurityDescriptor: descriptor.allocation.0.cast(),
        SecurityQualityOfService: null(),
    };
    let mut raw = null_mut();
    let mut info = IO_STATUS_BLOCK::default();
    // SAFETY: the held verified parent, fixed counted component, protected
    // descriptor, and aligned outputs live through this synchronous request.
    // No target OPEN/overwrite/delete semantics or path walk is supplied.
    let status = unsafe {
        NtCreateFile(
            &mut raw,
            FILE_APPEND_DATA | FILE_GENERIC_READ | SYNCHRONIZE,
            &attributes,
            &mut info,
            null(),
            FILE_ATTRIBUTE_NORMAL,
            0,
            FILE_CREATE,
            FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            null(),
            0,
        )
    };
    if status == STATUS_OBJECT_NAME_COLLISION && raw.is_null() {
        return Err(StateRecord::Collision);
    }
    if status < 0 || raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(StateRecord::UnverifiedCreate);
    }
    // SAFETY: nonnegative result transferred the owned live file handle.
    let file = unsafe { File::from_raw_handle(raw) };
    if status != STATUS_SUCCESS || info.Information != FILE_CREATED as usize {
        return Err(StateRecord::UnverifiedCreate);
    }
    Ok(file)
}

#[cfg(test)]
#[path = "prepare_record_production_fault_fixture.rs"]
mod tests;
