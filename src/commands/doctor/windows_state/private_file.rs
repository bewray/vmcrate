//! Precisely one canonical private file, staged for isolated native diagnosis.
//! No startup routing, rename, delete, lock, or parent-directory durability.

use super::*;

#[path = "private_journal_io.rs"]
mod private_journal_io;
use std::io::Write;
use windows_sys::Wdk::Storage::FileSystem::{FILE_NON_DIRECTORY_FILE, NtFlushBuffersFileEx};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ADD_FILE, FILE_WRITE_DATA, GetFileInformationByHandle,
};

const MAX_PRIVATE_PAYLOAD: usize = 1024 * 1024;

struct PrivatePayload<'data>(&'data [u8]);

impl<'data> PrivatePayload<'data> {
    fn new(mode: u32, bytes: &'data [u8]) -> io::Result<Self> {
        if mode != 0o600 || bytes.len() > MAX_PRIVATE_PAYLOAD {
            return Err(unsupported(
                "expected mode 0600 and a bounded private payload",
            ));
        }
        Ok(Self(bytes))
    }
}

pub(super) struct PrivateFileParent {
    checked: VerifiedPrivateDirectory,
}

pub(super) struct FlushedPrivateFile<'parent> {
    _handle: File,
    pub(super) identity: DirectoryIdentity,
    _parent: &'parent PrivateFileParent,
}

impl PrivateFileParent {
    fn open(path: &Path) -> io::Result<Self> {
        let path = parse_explicit_dos(path)?;
        if path.children.is_empty() {
            return Err(unsupported("the volume itself cannot be a create parent"));
        }
        let walk = HeldWalk::open_with_leaf_access(path, READ_CONTROL | FILE_ADD_FILE)?;
        let checked = VerifiedPrivateDirectory::verify(walk).map_err(|_| {
            unsupported("file parent is not an exact protected owner-only directory")
        })?;
        Ok(Self { checked })
    }

    pub(super) fn create_and_flush(
        &self,
        name: &ChildName,
        mode: u32,
        bytes: &[u8],
    ) -> Result<FlushedPrivateFile<'_>, CreateRefusal> {
        self.create_file_with_flush(name, mode, bytes, flush_file)
    }

    fn create_file_with_flush(
        &self,
        name: &ChildName,
        mode: u32,
        bytes: &[u8],
        flush: impl FnOnce(&File) -> io::Result<()>,
    ) -> Result<FlushedPrivateFile<'_>, CreateRefusal> {
        let payload = PrivatePayload::new(mode, bytes).map_err(CreateRefusal::BeforeRequest)?;
        let user = process_user().map_err(CreateRefusal::BeforeRequest)?;
        let acl = owner_only_descriptor(&user).map_err(CreateRefusal::BeforeRequest)?;
        let parent =
            verify_private_parent(&self.checked, &user).map_err(CreateRefusal::BeforeRequest)?;

        let mut file = create_file_relative(parent, name, &acl)?;
        let identity = self
            .prove_file(name, &file, &user, 0)
            .map_err(CreateRefusal::UnverifiedAfterRequest)?;
        write_and_flush(&mut file, &payload, flush)
            .map_err(CreateRefusal::UnverifiedAfterRequest)?;
        let after = self
            .prove_file(name, &file, &user, bytes.len() as u64)
            .map_err(CreateRefusal::UnverifiedAfterRequest)?;
        if after != identity {
            return Err(CreateRefusal::UnverifiedAfterRequest(unsupported(
                "file identity changed",
            )));
        }
        Ok(FlushedPrivateFile {
            _handle: file,
            identity,
            _parent: self,
        })
    }

    fn prove_file(
        &self,
        name: &ChildName,
        file: &File,
        user: &ProcessUser,
        expected_bytes: u64,
    ) -> io::Result<DirectoryIdentity> {
        let parent = verify_private_parent(&self.checked, user)?;
        let walk = &self.checked.walk;
        let root_guid = held_name(&walk.directories[0], VOLUME_NAME_GUID)?;
        let mut expected = held_name(parent, VOLUME_NAME_NT)?;
        expected.push(u16::from(b'\\'));
        expected.extend_from_slice(&name.0.0);
        let id = regular_single_link_identity(file, expected_bytes)?;
        if id.volume_serial != parent.identity.volume_serial
            || walk.directories.iter().any(|dir| dir.identity == id)
            || held_file_name(file, VOLUME_NAME_NT)? != expected
            || volume_guid_prefix(&held_file_name(file, VOLUME_NAME_GUID)?)? != root_guid
            || private_file_snapshot(file, user).is_err()
            || regular_single_link_identity(file, expected_bytes)? != id
        {
            return Err(unsupported(
                "new file owner, location or identity not proved",
            ));
        }
        verify_private_parent(&self.checked, user)?;
        Ok(id)
    }
}

pub(super) fn regular_single_link_identity(
    file: &File,
    expected_bytes: u64,
) -> io::Result<DirectoryIdentity> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: File owns the live handle and info is an aligned output.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let bytes = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
    if info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || info.nNumberOfLinks != 1
        || bytes != expected_bytes
    {
        return Err(unsupported(
            "expected one ordinary file link with the recorded length",
        ));
    }
    directory_identity(file)
}

/// One handle, no seek, path reopen or second write attempt after any error.
/// The acknowledgement describes file flush only, not a durable directory entry.
fn write_and_flush<W: Write>(
    writer: &mut W,
    payload: &PrivatePayload<'_>,
    flush: impl FnOnce(&W) -> io::Result<()>,
) -> io::Result<()> {
    writer.write_all(payload.0)?;
    flush(writer)
}

/// The native flush contract accepts FILE_WRITE_DATA; no GENERIC_WRITE
/// upgrade or fallback. Flags zero requests the normal file flush.
pub(super) fn flush_file(file: &File) -> io::Result<()> {
    let mut info = IO_STATUS_BLOCK::default();
    // SAFETY: File owns the live synchronous file handle; no flag
    // parameters and one aligned writable result slot.
    let status = unsafe { NtFlushBuffersFileEx(file.as_raw_handle(), 0, null(), 0, &mut info) };
    if status != STATUS_SUCCESS {
        return Err(io::Error::other("native file flush not confirmed"));
    }
    Ok(())
}

fn create_file_relative(
    parent: &HeldDirectory,
    name: &ChildName,
    descriptor: &SecurityDescriptor,
) -> Result<File, CreateRefusal> {
    create_file_relative_with(parent, name, descriptor, 0, 0)
}

fn create_file_relative_with(
    parent: &HeldDirectory,
    name: &ChildName,
    descriptor: &SecurityDescriptor,
    extra_access: u32,
    share: u32,
) -> Result<File, CreateRefusal> {
    let mut wide = name.0.0.clone();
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
        SecurityDescriptor: descriptor.allocation.0.cast(),
        SecurityQualityOfService: null(),
    };
    let mut raw = null_mut();
    let mut info = IO_STATUS_BLOCK::default();
    // SAFETY: the live held parent, bounded single name, explicit ACL and
    // writable outputs survive the synchronous request. Only explicit sharing;
    // never delete access, existing-file disposition or fallback open.
    let status = unsafe {
        NtCreateFile(
            &mut raw,
            FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE | extra_access,
            &attributes,
            &mut info,
            null(),
            FILE_ATTRIBUTE_NORMAL,
            share,
            FILE_CREATE,
            FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            null(),
            0,
        )
    };
    if status == STATUS_OBJECT_NAME_COLLISION {
        return Err(CreateRefusal::AlreadyExists);
    }
    if status < 0 {
        // SAFETY: value-only translation of the returned NTSTATUS.
        return Err(CreateRefusal::UnverifiedAfterRequest(
            io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) as i32 }),
        ));
    }
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(CreateRefusal::UnverifiedAfterRequest(io::Error::other(
            "no file handle",
        )));
    }
    // SAFETY: nonnegative status returned a valid owned handle.
    let file = unsafe { File::from_raw_handle(raw) };
    if status != STATUS_SUCCESS || info.Information != FILE_CREATED as usize {
        return Err(CreateRefusal::UnverifiedAfterRequest(io::Error::other(
            "no exact FILE_CREATED receipt",
        )));
    }
    Ok(file)
}

#[test]
fn private_file_rejects_bad_input_and_never_flushes_a_failed_write() {
    assert!(PrivatePayload::new(0o644, b"").is_err());
    assert!(PrivatePayload::new(0o600, &vec![0; MAX_PRIVATE_PAYLOAD + 1]).is_err());
    let payload = PrivatePayload::new(0o600, b"valid").unwrap();
    let mut short = [0; 1];
    let mut sink = short.as_mut_slice();
    let error = write_and_flush(&mut sink, &payload, |_| {
        panic!("failed write must not flush")
    })
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::WriteZero);
    assert_eq!(short, [b'v']);
    let mut completed = Vec::new();
    assert!(
        write_and_flush(&mut completed, &payload, |buffer| {
            assert_eq!(buffer, b"valid");
            Err(io::Error::other("flush unavailable"))
        })
        .is_err()
    );
    assert_eq!(completed, b"valid");
}

pub(super) fn verify_native_file_fixture(
    path: &Path,
    expected_parent: &DirectoryIdentity,
    checked_logs: &PrivateLogsDirectory<'_>,
) -> Result<(), Box<dyn std::error::Error>> {
    let parent = PrivateFileParent::open(path)?;
    assert_eq!(
        &verify_private_parent(&parent.checked, &process_user()?)?.identity,
        expected_parent
    );
    let name = ChildName::parse("new-private-file")?;
    let payload = b"private fixture payload";
    assert!(matches!(
        parent.create_and_flush(&name, 0o644, payload),
        Err(CreateRefusal::BeforeRequest(_))
    ));
    assert!(!path.join("new-private-file").try_exists()?);
    let receipt = parent.create_and_flush(&name, 0o600, payload)?;
    let file_id = receipt.identity.file_id;
    drop(receipt);
    assert!(matches!(
        parent.create_and_flush(&name, 0o600, b"not original"),
        Err(CreateRefusal::AlreadyExists)
    ));

    // Diagnostic-only independent observation in the owned runner fixture.
    use std::os::windows::fs::OpenOptionsExt as _;
    let observed = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path.join("new-private-file"))?;
    assert_eq!(
        parent
            .prove_file(&name, &observed, &process_user()?, payload.len() as u64)?
            .file_id,
        file_id
    );
    use std::io::Read as _;
    let mut bytes = Vec::new();
    observed
        .take((MAX_PRIVATE_PAYLOAD + 1) as u64)
        .read_to_end(&mut bytes)?;
    assert_eq!(bytes, payload);

    let uncertain_name = ChildName::parse("uncertain-private-file")?;
    let result = parent.create_file_with_flush(&uncertain_name, 0o600, payload, |_| {
        Err(io::Error::other("injected fixture flush failure"))
    });
    assert!(matches!(
        result,
        Err(CreateRefusal::UnverifiedAfterRequest(_))
    ));
    assert!(path.join("uncertain-private-file").try_exists()?);
    assert!(matches!(
        parent.create_and_flush(&uncertain_name, 0o600, b"not original"),
        Err(CreateRefusal::AlreadyExists)
    ));
    let uncertain = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path.join("uncertain-private-file"))?;
    parent.prove_file(
        &uncertain_name,
        &uncertain,
        &process_user()?,
        payload.len() as u64,
    )?;
    let mut bytes = Vec::new();
    uncertain
        .take((MAX_PRIVATE_PAYLOAD + 1) as u64)
        .read_to_end(&mut bytes)?;
    assert_eq!(bytes, payload);
    private_journal_io::verify_native_journal(&parent)?;
    private_append::verify_native_append_fixture(&parent, checked_logs)?;

    Ok(())
}
