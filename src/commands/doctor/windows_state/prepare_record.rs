//! One explicit Windows preparation receipt. This is not application logging;
//! the fixed entry is never opened, adopted, repaired, rotated, or replaced.

use super::*;
use file_evidence::{flush_file, regular_single_link_identity};
use std::io::{Read, Seek, SeekFrom, Write};
use windows_sys::Wdk::Storage::FileSystem::FILE_NON_DIRECTORY_FILE;
use windows_sys::Win32::Storage::FileSystem::{FILE_APPEND_DATA, FILE_GENERIC_READ};

const NAME: &str = "state-prepare.v1.jsonl";
const RECORD: &[u8] = b"{\"schema\":1,\"event\":\"private_logs_prepared\"}\n";

pub(super) fn create(logs: &PrivateLogsDirectory<'_>) -> StateRecord {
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

    let mut file = match create_relative_receipt(directory, &descriptor) {
        Ok(file) => file,
        Err(status) => return status,
    };
    let id = match prove(&file, logs, &log_name, &owner, 0) {
        Ok(id) => id,
        Err(_) => return StateRecord::Unverified(RecordStage::VerifyEmpty),
    };

    // ShareAccess=0 and this handle created a new file exclusively. No
    // FILE_WRITE_DATA: one kernel append only, not a replace or offset write.
    // On any short request or failure preserve the file as-is; do not retry.
    if !file
        .write(RECORD)
        .is_ok_and(|written| written == RECORD.len())
    {
        return StateRecord::Unverified(RecordStage::Write);
    }
    if flush_file(&file).is_err() {
        return StateRecord::Unverified(RecordStage::Flush);
    }
    let proof = || prove(&file, logs, &log_name, &owner, RECORD.len() as u64);
    if !proof().is_ok_and(|current| current == id) {
        return StateRecord::Unverified(RecordStage::VerifyWritten);
    }
    let mut readback = [0; RECORD.len()];
    if file.seek(SeekFrom::Start(0)).is_err()
        || file.read_exact(&mut readback).is_err()
        || readback != RECORD
    {
        return StateRecord::Unverified(RecordStage::ReadBack);
    }
    if !prove(&file, logs, &log_name, &owner, RECORD.len() as u64)
        .is_ok_and(|current| current == id)
    {
        return StateRecord::Unverified(RecordStage::VerifyWritten);
    }
    StateRecord::Confirmed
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
        return Err(StateRecord::Unverified(RecordStage::Create));
    }
    // SAFETY: nonnegative result transferred the owned live file handle.
    let file = unsafe { File::from_raw_handle(raw) };
    if status != STATUS_SUCCESS || info.Information != FILE_CREATED as usize {
        return Err(StateRecord::Unverified(RecordStage::Create));
    }
    Ok(file)
}

#[test]
fn preparation_receipt_is_one_closed_fixed_json_line() {
    assert!(NAME.is_ascii() && NAME.len() <= 64 && !NAME.contains(['/', '\\', ':']));
    assert_eq!(RECORD.iter().filter(|&&byte| byte == b'\n').count(), 1,);
    assert_eq!(RECORD.last(), Some(&b'\n'));
    let value = serde_json::from_slice::<serde_json::Value>(RECORD).unwrap();
    assert_eq!(
        value,
        serde_json::json!({"schema": 1, "event": "private_logs_prepared"})
    );
}
