//! Narrow read capability: one enrolled run below an explicitly held root.
//! No default root, create/retry/delete, application writer, or VM control.

use super::*;
use crate::commands::run::RunRecord;
use crate::windows_private_journal::SLOT_BYTES;
use crate::windows_run_record::{DIRECTORY, RecordedRunReceipt, leaf_name};
use std::io::Read;
use windows_sys::Wdk::Storage::FileSystem::FILE_NON_DIRECTORY_FILE;
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_GENERIC_READ, GetFileInformationByHandle,
    LOCKFILE_FAIL_IMMEDIATELY, LockFileEx, UnlockFileEx,
};
use windows_sys::Win32::System::IO::OVERLAPPED;

const JOURNAL_LEN: u32 = (2 * SLOT_BYTES) as u32;

pub(super) fn read(
    path: &Path,
    name: &str,
    receipt: &RecordedRunReceipt,
) -> anyhow::Result<RunRecord> {
    let leaf = OrdinaryChild(leaf_name(name)?.encode_utf16().collect());
    let path = parse_explicit_dos(path)?;
    if path.children.is_empty() {
        return Err(unsupported("the volume itself cannot be a recorded-run root").into());
    }
    let root = VerifiedPrivateDirectory::verify(HeldWalk::open_with_leaf_access(
        path,
        READ_CONTROL | FILE_TRAVERSE,
    )?)
    .map_err(|_| unsupported("recorded-run root is not an exact protected owner-only directory"))?;
    let owner = process_user()?;
    let root_dir = prove_root(&root, &owner, receipt)?;
    let directory = OrdinaryChild(DIRECTORY.encode_utf16().collect());
    let run_dir = open_directory(
        DirectoryName::Child {
            parent: root_dir,
            name: &directory,
        },
        READ_CONTROL | FILE_TRAVERSE,
    )?;
    prove_directory(&root, &run_dir, &directory, &owner, receipt)?;
    let file = open_leaf(&run_dir, &leaf)?;
    // Identity and privacy must be proved before taking a lock on the object.
    prove_file(&run_dir, &file, &leaf, &owner, receipt)?;
    let mut locked = ReadLease::take(file)?;
    let prove = |file: &File| {
        prove_directory(&root, &run_dir, &directory, &owner, receipt)?;
        prove_file(&run_dir, file, &leaf, &owner, receipt)
    };
    prove(&locked.0)?;
    let mut slot_a = vec![0; SLOT_BYTES];
    let mut slot_b = vec![0; SLOT_BYTES];
    locked.0.read_exact(&mut slot_a)?;
    locked.0.read_exact(&mut slot_b)?;
    prove(&locked.0)?;
    let record = receipt.decode(name, &slot_a, &slot_b)?;
    prove(&locked.0)?;
    Ok(record)
}

fn prove_root<'a>(
    root: &'a VerifiedPrivateDirectory,
    owner: &ProcessUser,
    receipt: &RecordedRunReceipt,
) -> io::Result<&'a HeldDirectory> {
    let held = private_child::verify_private_parent(root, owner)?;
    let root_guid = held_name(&root.walk.directories[0], VOLUME_NAME_GUID)?;
    let expected = format!("\\\\?\\Volume{{{}}}\\", receipt.volume_guid);
    let is_expected_root =
        String::from_utf16(&root_guid).is_ok_and(|value| value.eq_ignore_ascii_case(&expected));
    if !is_expected_root
        || held.identity.volume_serial != receipt.volume_serial
        || held.identity.file_id != receipt.root_id
        || volume_guid_prefix(&held_name(held, VOLUME_NAME_GUID)?)? != root_guid
        || root.walk.directories.iter().any(|d| {
            d.identity.file_id == receipt.directory_id || d.identity.file_id == receipt.file_id
        })
    {
        return Err(unsupported(
            "recorded-run root does not match the retained receipt",
        ));
    }
    Ok(held)
}

fn exact_child(parent: &HeldDirectory, child: &File, name: &OrdinaryChild) -> io::Result<bool> {
    let mut expected = held_name(parent, VOLUME_NAME_NT)?;
    expected.push(u16::from(b'\\'));
    expected.extend_from_slice(&name.0);
    Ok(held_file_name(child, VOLUME_NAME_NT)? == expected
        && volume_guid_prefix(&held_file_name(child, VOLUME_NAME_GUID)?)?
            == volume_guid_prefix(&held_name(parent, VOLUME_NAME_GUID)?)?)
}

fn prove_directory(
    root: &VerifiedPrivateDirectory,
    directory: &HeldDirectory,
    name: &OrdinaryChild,
    owner: &ProcessUser,
    receipt: &RecordedRunReceipt,
) -> io::Result<()> {
    let held = prove_root(root, owner, receipt)?;
    if directory.identity.volume_serial != receipt.volume_serial
        || directory.identity.file_id != receipt.directory_id
        || !is_ordinary_directory(&directory.handle)?
        || !exact_child(held, &directory.handle, name)?
        || private_snapshot(directory, owner).is_err()
        || directory_identity(&directory.handle)? != directory.identity
    {
        return Err(unsupported(
            "recorded-run directory does not match the retained receipt",
        ));
    }
    Ok(())
}

fn file_identity(file: &File) -> io::Result<DirectoryIdentity> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the live File handle and aligned metadata output are valid for
    // this non-mutating synchronous metadata request.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || info.nNumberOfLinks != 1
        || info.nFileSizeHigh != 0
        || info.nFileSizeLow != JOURNAL_LEN
    {
        return Err(unsupported(
            "expected an ordinary single-link recorded-run file of exact size",
        ));
    }
    directory_identity(file)
}

fn prove_file(
    directory: &HeldDirectory,
    file: &File,
    name: &OrdinaryChild,
    owner: &ProcessUser,
    receipt: &RecordedRunReceipt,
) -> io::Result<()> {
    let id = file_identity(file)?;
    if id.volume_serial != receipt.volume_serial
        || id.file_id != receipt.file_id
        || !exact_child(directory, file, name)?
        || private_file_snapshot(file, owner).is_err()
        || file_identity(file)? != id
    {
        return Err(unsupported(
            "recorded-run file does not match the retained receipt",
        ));
    }
    Ok(())
}

fn open_leaf(parent: &HeldDirectory, leaf: &OrdinaryChild) -> io::Result<File> {
    let mut wide = leaf.0.clone();
    let len = (wide.len() * size_of::<u16>()) as u16;
    let name = UNICODE_STRING {
        Length: len,
        MaximumLength: len,
        Buffer: wide.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent.handle.as_raw_handle(),
        ObjectName: &name,
        Attributes: OBJ_DONT_REPARSE,
        SecurityDescriptor: null(),
        SecurityQualityOfService: null(),
    };
    let mut raw = null_mut();
    let mut info = IO_STATUS_BLOCK::default();
    // SAFETY: a private caller retains the held parent and the generated
    // fixed-length counted leaf, and both synchronous outputs are valid.
    // FILE_OPEN uses read-only rights; never traverse a leaf reparse point.
    let status = unsafe {
        NtCreateFile(
            &mut raw,
            FILE_GENERIC_READ | READ_CONTROL | SYNCHRONIZE,
            &attributes,
            &mut info,
            null(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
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
        return Err(unsupported("recorded-run open returned no handle"));
    }
    // SAFETY: a nonnegative status returned a live transferred handle.
    let file = unsafe { File::from_raw_handle(raw) };
    if status != STATUS_SUCCESS || info.Information != FILE_OPENED as usize {
        return Err(unsupported(
            "recorded-run open lacked an exact FILE_OPENED receipt",
        ));
    }
    Ok(file)
}

struct ReadLease(File);

impl ReadLease {
    fn take(file: File) -> io::Result<Self> {
        let mut range = OVERLAPPED::default(); // exactly the two slots starting at zero
        // SAFETY: a synchronous read-only file and aligned range remain
        // valid for this immediate, shared byte-range lock request.
        if unsafe {
            LockFileEx(
                file.as_raw_handle(),
                LOCKFILE_FAIL_IMMEDIATELY,
                0,
                JOURNAL_LEN,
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

impl Drop for ReadLease {
    fn drop(&mut self) {
        let mut range = OVERLAPPED::default();
        // SAFETY: the held open synchronous handle owns this exact range.
        unsafe { UnlockFileEx(self.0.as_raw_handle(), 0, JOURNAL_LEN, 0, &mut range) };
    }
}

#[cfg(test)]
pub(super) fn assert_fixture_unchanged_under_lock_test(
    dir: &HeldDirectory,
    leaf: &OrdinaryChild,
    before: &[u8],
) -> io::Result<()> {
    use windows_sys::Win32::Foundation::ERROR_LOCK_VIOLATION;
    use windows_sys::Win32::Storage::FileSystem::LOCKFILE_EXCLUSIVE_LOCK;
    let file = open_leaf(dir, leaf)?;
    let mut range = OVERLAPPED::default();
    // SAFETY: this test owns a live read handle and an initialized synchronous range.
    if unsafe {
        LockFileEx(
            file.as_raw_handle(),
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            JOURNAL_LEN,
            0,
            &mut range,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let guard = ReadLease(file);
    assert!(matches!(
        ReadLease::take(open_leaf(dir, leaf)?),
        Err(error) if error.raw_os_error() == Some(ERROR_LOCK_VIOLATION as i32)
    ));
    drop(guard);
    let mut reader = ReadLease::take(open_leaf(dir, leaf)?)?;
    let mut bytes = vec![0; JOURNAL_LEN as usize];
    reader.0.read_exact(&mut bytes)?;
    assert_eq!(bytes, before);
    Ok(())
}
