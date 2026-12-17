//! Held Windows directory metadata proof and experimental explicit logs-only preparation.
//! No authorization for default state I/O or future path reopens.

use super::prepare_record_flow::{ReceiptIo, finish};
use super::{StatePreparation, StateRecord, StateRootSnapshot};

// Not routed into normal state startup. Only explicit preparation uses writes.
mod private_child;
#[cfg(test)]
mod recorded_run;
mod ssh_config;
pub(super) use ssh_config::preview_ssh_config;
use std::fs::File;
use std::io;
use std::mem::offset_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut};
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT,
    FileFsDeviceInformation, NtCreateFile, NtQuerySecurityObject, NtQueryVolumeInformationFile,
};
use windows_sys::Wdk::System::SystemServices::{
    FILE_FS_DEVICE_INFORMATION, FILE_REMOTE_DEVICE, FILE_REMOVABLE_MEDIA,
};
use windows_sys::Win32::Foundation::{
    INVALID_HANDLE_VALUE, OBJ_DONT_REPARSE, RtlNtStatusToDosError, STATUS_SUCCESS, UNICODE_STRING,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, EqualSid, GetAce,
    GetTokenInformation, IsValidAcl, IsValidSid, OWNER_SECURITY_INFORMATION, PSID, SE_DACL_PRESENT,
    SE_DACL_PROTECTED, SE_SELF_RELATIVE, SECURITY_DESCRIPTOR_RELATIVE, TOKEN_QUERY, TOKEN_USER,
    TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ALL_ACCESS, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DEVICE_DISK,
    FILE_ID_INFO, FILE_NAME_OPENED, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_TRAVERSE, FileIdInfo, GETFINALPATHNAMEBYHANDLE_FLAGS, GetFileInformationByHandleEx,
    GetFinalPathNameByHandleW, GetVolumeInformationByHandleW, QueryDosDeviceW, READ_CONTROL,
    SYNCHRONIZE, VOLUME_NAME_GUID, VOLUME_NAME_NT,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::SystemServices::{
    ACCESS_ALLOWED_ACE_TYPE, SECURITY_DESCRIPTOR_REVISION,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::System::WindowsProgramming::FILE_OPENED;

#[derive(Debug, PartialEq, Eq)]
struct DirectoryIdentity {
    volume_serial: u64,
    file_id: [u8; 16],
}

struct HeldDirectory {
    handle: File,
    identity: DirectoryIdentity,
}

fn unsupported(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, reason)
}

// These owned counted UTF-16 names are constructed before any kernel open.
// The NT API receives one already-validated component, never an arbitrary path.
struct OrdinaryChild(Vec<u16>);

struct ExplicitDosPath {
    drive: u8,
    children: Vec<OrdinaryChild>,
}

fn parse_explicit_dos(path: &Path) -> io::Result<ExplicitDosPath> {
    let wide: Vec<_> = path.as_os_str().encode_wide().take(8193).collect();
    let separator = |unit: u16| unit == u16::from(b'\\') || unit == u16::from(b'/');
    let Some((&first, rest)) = wide.split_first() else {
        return Err(unsupported("expected an absolute DOS directory path"));
    };
    let Ok(drive) = u8::try_from(first) else {
        return Err(unsupported("expected an ordinary DOS drive"));
    };
    if wide.len() > 8192
        || !drive.is_ascii_alphabetic()
        || rest.first() != Some(&u16::from(b':'))
        || !rest.get(1).copied().is_some_and(separator)
    {
        return Err(unsupported("expected an absolute DOS directory path"));
    }
    let tail = &rest[2..];
    let mut children = Vec::new();
    if !tail.is_empty() {
        let bad: Vec<_> = r#"<>:"|?*"#.encode_utf16().collect();
        for part in tail.split(|unit| separator(*unit)) {
            if children.len() == 128
                || part.is_empty()
                || part.len() > 255
                || part.iter().any(|unit| *unit < 32 || bad.contains(unit))
                || matches!(part.last(), Some(32 | 46))
            {
                return Err(unsupported("expected bounded ordinary DOS components"));
            }
            children.push(OrdinaryChild(part.to_vec()));
        }
    }
    Ok(ExplicitDosPath { drive, children })
}

enum DirectoryName<'a> {
    Child {
        parent: &'a HeldDirectory,
        name: &'a OrdinaryChild,
    },
    DirectVolumeRoot(&'a DirectVolumeDevice),
}

fn open_directory(target: DirectoryName<'_>, access: u32) -> io::Result<HeldDirectory> {
    open_directory_observed(target, access)?.ok_or_else(|| {
        io::Error::from_raw_os_error(windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND as i32)
    })
}

/// Only an exact absent leaf from NtCreateFile is None. A subsequent
/// metadata, volume, identity or ACL failure can never stand in for absence.
fn open_directory_observed(
    target: DirectoryName<'_>,
    access: u32,
) -> io::Result<Option<HeldDirectory>> {
    let relative = matches!(&target, DirectoryName::Child { .. });

    let (root, mut wide, open_options) = match target {
        // A relative request has only this final component. Even if a
        // filesystem returns a handle for a reparse point, open the point
        // itself and reject it before any volume query or child open.
        DirectoryName::Child { parent, name } => (
            parent.handle.as_raw_handle(),
            name.0.clone(),
            FILE_OPEN_REPARSE_POINT,
        ),
        DirectoryName::DirectVolumeRoot(device) => {
            (null_mut(), device.root_name(), FILE_DIRECTORY_FILE)
        }
    };
    let bytes = (wide.len() * size_of::<u16>()) as u16;
    let name = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: wide.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: root,
        ObjectName: &name,
        Attributes: OBJ_DONT_REPARSE,
        SecurityDescriptor: null(),
        SecurityQualityOfService: null(),
    };
    let mut opened = null_mut();
    let mut io_status = IO_STATUS_BLOCK::default();
    // SAFETY: the child case borrows the live parent handle and the volume
    // case has a validated absolute device-root name with a null parent.
    // Both names are bounded counted UTF-16; outputs are live and writable.
    // OPEN is noncreating; callers choose only the scoped directory access
    // needed for subsequent separately checked operations.
    let status = unsafe {
        NtCreateFile(
            &mut opened,
            access | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            &attributes,
            &mut io_status,
            null(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_OPEN,
            open_options | FILE_SYNCHRONOUS_IO_NONALERT,
            null(),
            0,
        )
    };
    if relative
        && status == windows_sys::Win32::Foundation::STATUS_OBJECT_NAME_NOT_FOUND
        && opened.is_null()
    {
        return Ok(None);
    }
    if status < 0 {
        // SAFETY: this is a value-only NTSTATUS translation.
        return Err(io::Error::from_raw_os_error(unsafe {
            RtlNtStatusToDosError(status) as i32
        }));
    }
    if opened.is_null() || opened == INVALID_HANDLE_VALUE {
        return Err(io::Error::other("native directory open returned no handle"));
    }
    // SAFETY: a nonnegative result with a live handle transfers it here.
    let opened = unsafe { File::from_raw_handle(opened) };
    if status != STATUS_SUCCESS || io_status.Information != FILE_OPENED as usize {
        return Err(io::Error::other("unverified native directory open result"));
    }
    ordinary_ntfs_directory_handle(opened).map(Some)
}

fn is_ordinary_directory(file: &File) -> io::Result<bool> {
    let attributes = file.metadata()?.file_attributes();
    Ok(
        attributes & FILE_ATTRIBUTE_DIRECTORY != 0
            && attributes & FILE_ATTRIBUTE_REPARSE_POINT == 0,
    )
}

fn ordinary_ntfs_directory_handle(file: File) -> io::Result<HeldDirectory> {
    if !is_ordinary_directory(&file)? {
        return Err(unsupported("state root must be an ordinary directory"));
    }
    let handle = file.as_raw_handle();
    let mut file_system = [0u16; 16];
    // SAFETY: File owns the live handle. Unused outputs are null and the one
    // output buffer is writable for the specified count of UTF-16 elements.
    if unsafe {
        GetVolumeInformationByHandleW(
            handle,
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            null_mut(),
            file_system.as_mut_ptr(),
            file_system.len() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let ntfs = [
        u16::from(b'N'),
        u16::from(b'T'),
        u16::from(b'F'),
        u16::from(b'S'),
        0,
    ];
    if !file_system.starts_with(&ntfs) {
        return Err(unsupported("state root handle must refer to NTFS"));
    }

    let identity = directory_identity(&file)?;
    Ok(HeldDirectory {
        handle: file,
        identity,
    })
}

fn directory_identity(file: &File) -> io::Result<DirectoryIdentity> {
    let handle = file.as_raw_handle();
    let mut info = FILE_ID_INFO::default();
    // SAFETY: the same File still owns the handle. FileIdInfo selects
    // FILE_ID_INFO and the pointer is aligned and writable for that struct.
    if unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileIdInfo,
            (&mut info as *mut FILE_ID_INFO).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if info.FileId.Identifier == [0; 16] {
        return Err(unsupported("unverified directory identity"));
    }
    Ok(DirectoryIdentity {
        volume_serial: info.VolumeSerialNumber,
        file_id: info.FileId.Identifier,
    })
}

fn held_name(dir: &HeldDirectory, volume: GETFINALPATHNAMEBYHANDLE_FLAGS) -> io::Result<Vec<u16>> {
    held_file_name(&dir.handle, volume)
}

fn held_file_name(file: &File, volume: GETFINALPATHNAMEBYHANDLE_FLAGS) -> io::Result<Vec<u16>> {
    let mut name = vec![0u16; 32_768];
    // SAFETY: the caller retains the live handle; the output buffer is
    // writable for the stated capacity in UTF-16 units.
    let len = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle(),
            name.as_mut_ptr(),
            name.len() as u32,
            volume | FILE_NAME_OPENED,
        )
    } as usize;
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    if len >= name.len() {
        return Err(unsupported("unverified volume name"));
    }
    name.truncate(len);
    Ok(name)
}

fn volume_guid_prefix(name: &[u16]) -> io::Result<&[u16]> {
    let prefix: Vec<_> = r"\\?\Volume{".encode_utf16().collect();
    let Some(suffix) = name.strip_prefix(prefix.as_slice()) else {
        return Err(unsupported("expected a local volume GUID"));
    };
    let Some(guid) = suffix.get(..36) else {
        return Err(unsupported("invalid local volume GUID"));
    };
    if suffix.get(36..38) != Some(&[u16::from(b'}'), u16::from(b'\\')])
        || !guid.iter().enumerate().all(|(i, &unit)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                unit == u16::from(b'-')
            } else {
                u8::try_from(unit).is_ok_and(|byte| byte.is_ascii_hexdigit())
            }
        })
    {
        return Err(unsupported("invalid local volume GUID"));
    }
    Ok(&name[..prefix.len() + 38])
}

#[derive(PartialEq, Eq)]
struct DirectVolumeDevice(Vec<u16>);

impl DirectVolumeDevice {
    fn from_mapping(mapping: &[u16]) -> io::Result<Self> {
        // Reject SUBST, network mappings, historical alternatives and paths
        // into a device, not just paths outside the namespace.
        let target = mapping
            .strip_suffix(&[0, 0])
            .ok_or_else(|| unsupported("ambiguous DOS drive mapping"))?;
        let prefix: Vec<_> = r"\Device\HarddiskVolume".encode_utf16().collect();
        let ordinal = target
            .strip_prefix(prefix.as_slice())
            .ok_or_else(|| unsupported("not a direct local disk-device mapping"))?;
        if ordinal.is_empty()
            || ordinal.len() > 10
            || !ordinal
                .iter()
                .all(|&unit| u8::try_from(unit).is_ok_and(|byte| byte.is_ascii_digit()))
        {
            return Err(unsupported("not a direct local disk-device mapping"));
        }
        Ok(Self(target.to_vec()))
    }

    fn for_dos_drive(drive: u8) -> io::Result<Self> {
        if !drive.is_ascii_alphabetic() {
            return Err(unsupported("invalid drive letter"));
        }
        let dos = [u16::from(drive), u16::from(b':'), 0];
        let mut mapping = [0xFFFFu16; 512];
        // SAFETY: dos is a NUL-terminated device-map key, not a file path.
        // The writable buffer has the specified number of UTF-16 units.
        let len =
            unsafe { QueryDosDeviceW(dos.as_ptr(), mapping.as_mut_ptr(), mapping.len() as u32) }
                as usize;
        if len == 0 {
            return Err(io::Error::last_os_error());
        }
        let mapped = mapping
            .get(..len)
            .ok_or_else(|| unsupported("ambiguous DOS drive mapping"))?;
        Self::from_mapping(mapped)
    }

    fn root_name(&self) -> Vec<u16> {
        let mut root = self.0.clone();
        root.push(u16::from(b'\\'));
        root
    }
}

// This is an inquiry on the held native volume root, not a second pathname
// lookup through a drive letter or GUID that could be remapped.
fn require_local_fixed_disk(root: &HeldDirectory) -> io::Result<()> {
    let mut status = IO_STATUS_BLOCK::default();
    let mut device = FILE_FS_DEVICE_INFORMATION::default();
    // SAFETY: the directory owns the live synchronous handle, and both
    // outputs are aligned, live and writable for their exact ABI sizes.
    let result = unsafe {
        NtQueryVolumeInformationFile(
            root.handle.as_raw_handle(),
            &mut status,
            (&mut device as *mut FILE_FS_DEVICE_INFORMATION).cast(),
            size_of::<FILE_FS_DEVICE_INFORMATION>() as u32,
            FileFsDeviceInformation,
        )
    };
    if result != STATUS_SUCCESS || status.Information != size_of::<FILE_FS_DEVICE_INFORMATION>() {
        return Err(io::Error::other("unverified volume device characteristics"));
    }
    if device.DeviceType != FILE_DEVICE_DISK
        || device.Characteristics & (FILE_REMOTE_DEVICE | FILE_REMOVABLE_MEDIA) != 0
    {
        return Err(unsupported("state root is not on a fixed local disk"));
    }
    Ok(())
}

struct HeldWalk {
    drive: u8,
    device: DirectVolumeDevice,
    directories: Vec<HeldDirectory>,
}

impl HeldWalk {
    fn open(path: ExplicitDosPath) -> io::Result<Self> {
        Self::open_with_leaf_access(path, READ_CONTROL)
    }

    fn open_with_leaf_access(path: ExplicitDosPath, leaf_access: u32) -> io::Result<Self> {
        let device = DirectVolumeDevice::for_dos_drive(path.drive)?;
        let mut nt_name = device.root_name();
        let root = open_directory(
            DirectoryName::DirectVolumeRoot(&device),
            if path.children.is_empty() {
                leaf_access
            } else {
                FILE_TRAVERSE
            },
        )?;
        require_local_fixed_disk(&root)?;
        let guid = held_name(&root, VOLUME_NAME_GUID)?;
        if held_name(&root, VOLUME_NAME_NT)? != nt_name
            || volume_guid_prefix(&guid)? != guid
            || DirectVolumeDevice::for_dos_drive(path.drive)? != device
        {
            return Err(unsupported("unverified direct volume root"));
        }
        let serial = root.identity.volume_serial;
        let mut directories = vec![root];
        let child_count = path.children.len();
        for (index, component) in path.children.iter().enumerate() {
            let parent = directories
                .last()
                .ok_or_else(|| unsupported("missing held parent"))?;
            if !is_ordinary_directory(&parent.handle)? {
                return Err(unsupported("unverified held parent"));
            }
            let child = open_directory(
                DirectoryName::Child {
                    parent,
                    name: component,
                },
                if index + 1 == child_count {
                    leaf_access
                } else {
                    FILE_TRAVERSE
                },
            )?;
            if index != 0 {
                nt_name.push(u16::from(b'\\'));
            }
            nt_name.extend_from_slice(&component.0);
            // Both the exact opened name and the unique handle-derived volume
            // must match before this child can become a parent.
            if child.identity.volume_serial != serial
                || directories.iter().any(|dir| dir.identity == child.identity)
                || held_name(&child, VOLUME_NAME_NT)? != nt_name
                || volume_guid_prefix(&held_name(&child, VOLUME_NAME_GUID)?)? != guid
            {
                return Err(unsupported("unverified relative directory"));
            }
            directories.push(child);
        }
        Ok(Self {
            drive: path.drive,
            device,
            directories,
        })
    }

    fn still_direct(&self) -> bool {
        DirectVolumeDevice::for_dos_drive(self.drive).is_ok_and(|device| device == self.device)
    }
}

fn covers<T>(base: *const T, bytes: usize, pointer: *const u8, width: usize) -> bool {
    pointer
        .addr()
        .checked_sub(base.addr())
        .and_then(|offset| offset.checked_add(width))
        .is_some_and(|end| end <= bytes)
}

// The caller keeps the specified Win32 output allocation alive. Validate
// every SID span, including its variable-length suffix, before calling Win32.
fn sid_width<T>(base: *const T, bytes: usize, sid: PSID) -> Option<usize> {
    let data = sid.cast::<u8>();
    if !covers(base, bytes, data, 8) || !data.addr().is_multiple_of(4) {
        return None;
    }
    // SAFETY: covers() proved the complete fixed SID header is in bounds.
    let count = unsafe { *data.add(1) };
    let width = 8 + 4 * usize::from(count);
    if count > 15 || !covers(base, bytes, data, width) {
        return None;
    }
    // SAFETY: the aligned header and all advertised subauthorities are bounded.
    (unsafe { IsValidSid(sid) } != 0).then_some(width)
}

struct ProcessUser {
    _user_storage: Vec<usize>,
    sid: PSID,
    width: usize,
}

fn process_user() -> io::Result<ProcessUser> {
    let mut raw = null_mut();
    // SAFETY: current process pseudo-handle; Win32 writes a new owned handle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: success transfers the non-null token handle to the caller.
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut storage = vec![0usize; 512];
    let cap = size_of_val(storage.as_slice());
    let mut returned = 0;
    // SAFETY: storage is writable and naturally aligned for TOKEN_USER.
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            storage.as_mut_ptr().cast(),
            cap as u32,
            &mut returned,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let returned = returned as usize;
    if !(size_of::<TOKEN_USER>()..=cap).contains(&returned) {
        return Err(io::Error::other("invalid process token response size"));
    }
    // SAFETY: success returned the sized, aligned TOKEN_USER at buffer start.
    let sid = unsafe { (*storage.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let width = sid_width(storage.as_ptr(), returned, sid)
        .ok_or_else(|| io::Error::other("unverified process token identity"))?;
    Ok(ProcessUser {
        _user_storage: storage,
        sid,
        width,
    })
}

#[derive(Debug, PartialEq, Eq)]
enum SnapshotError {
    DescriptorUnavailable,
    DescriptorInvalid,
    OwnerNotProcessUser,
    NotProtected,
    AdditionalAccess,
    NotOwnerOnly,
}

// Support only a complete owner+DACL descriptor within this explicit policy
// limit. Never retry with a larger buffer or use a partial kernel result.
const DESCRIPTOR_LIMIT: usize = 4096;

struct DescriptorBuffer([u32; DESCRIPTOR_LIMIT / size_of::<u32>()]);

impl DescriptorBuffer {
    fn bytes(&self, len: usize) -> Result<&[u8], SnapshotError> {
        if !(size_of::<SECURITY_DESCRIPTOR_RELATIVE>()..=DESCRIPTOR_LIMIT).contains(&len) {
            return Err(SnapshotError::DescriptorInvalid);
        }
        // SAFETY: the aligned buffer owns this many initialized bytes even
        // prior to the kernel call; len is bounded by the entire buffer.
        Ok(unsafe { std::slice::from_raw_parts(self.0.as_ptr().cast(), len) })
    }
}

fn descriptor_offset(bytes: &[u8], offset: u32) -> Result<usize, SnapshotError> {
    let offset = offset as usize;
    if !(size_of::<SECURITY_DESCRIPTOR_RELATIVE>()..bytes.len()).contains(&offset)
        || !offset.is_multiple_of(4)
    {
        return Err(SnapshotError::DescriptorInvalid);
    }
    Ok(offset)
}

fn owner_and_dacl(bytes: &[u8]) -> Result<(&[u8], &[u8]), SnapshotError> {
    if bytes.len() < size_of::<SECURITY_DESCRIPTOR_RELATIVE>()
        || !bytes
            .as_ptr()
            .cast::<SECURITY_DESCRIPTOR_RELATIVE>()
            .is_aligned()
    {
        return Err(SnapshotError::DescriptorInvalid);
    }
    // SAFETY: the aligned, initialized fixed header is in bounds; all fields
    // are integers. No relative offset is dereferenced in this read.
    let header = unsafe { &*bytes.as_ptr().cast::<SECURITY_DESCRIPTOR_RELATIVE>() };
    if u32::from(header.Revision) != SECURITY_DESCRIPTOR_REVISION
        || header.Control & SE_SELF_RELATIVE == 0
        || header.Group != 0
        || header.Sacl != 0
    {
        return Err(SnapshotError::DescriptorInvalid);
    }
    let owner_begin = descriptor_offset(bytes, header.Owner)?;
    let owner = bytes[owner_begin..].as_ptr().cast_mut().cast();
    let owner_width =
        sid_width(bytes.as_ptr(), bytes.len(), owner).ok_or(SnapshotError::DescriptorInvalid)?;
    let owner_end = owner_begin + owner_width;
    if header.Control & (SE_DACL_PRESENT | SE_DACL_PROTECTED) != SE_DACL_PRESENT | SE_DACL_PROTECTED
        || header.Dacl == 0
    {
        return Err(SnapshotError::NotProtected);
    }
    let acl_begin = descriptor_offset(bytes, header.Dacl)?;
    let acl = bytes[acl_begin..].as_ptr().cast::<ACL>();
    if !acl.is_aligned() || !covers(bytes.as_ptr(), bytes.len(), acl.cast(), size_of::<ACL>()) {
        return Err(SnapshotError::DescriptorInvalid);
    }
    // SAFETY: the aligned ACL header is wholly in the live descriptor.
    let acl_width = unsafe { (*acl).AclSize as usize };
    if acl_width < size_of::<ACL>() || !covers(bytes.as_ptr(), bytes.len(), acl.cast(), acl_width) {
        return Err(SnapshotError::DescriptorInvalid);
    }
    let acl_end = acl_begin + acl_width;
    if owner_begin < acl_end && acl_begin < owner_end {
        return Err(SnapshotError::DescriptorInvalid);
    }
    Ok((&bytes[owner_begin..owner_end], &bytes[acl_begin..acl_end]))
}

fn private_snapshot(dir: &HeldDirectory, user: &ProcessUser) -> Result<(), SnapshotError> {
    private_file_snapshot(&dir.handle, user)
}

fn private_file_snapshot(file: &File, user: &ProcessUser) -> Result<(), SnapshotError> {
    let mut descriptor = DescriptorBuffer([0; DESCRIPTOR_LIMIT / size_of::<u32>()]);
    let mut returned = 0;
    // SAFETY: the held file supplied the same FILE_ID_INFO and was
    // opened for READ_CONTROL. The aligned output is writable and bounded.
    let status = unsafe {
        NtQuerySecurityObject(
            file.as_raw_handle(),
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            descriptor.0.as_mut_ptr().cast(),
            DESCRIPTOR_LIMIT as u32,
            &mut returned,
        )
    };
    if status != STATUS_SUCCESS {
        return Err(SnapshotError::DescriptorUnavailable);
    }
    verify_private_descriptor(descriptor.bytes(returned as usize)?, user)
}

fn verify_private_descriptor(bytes: &[u8], user: &ProcessUser) -> Result<(), SnapshotError> {
    let (owner, dacl) = owner_and_dacl(bytes)?;
    let owner = owner.as_ptr().cast_mut().cast();
    // SAFETY: both SIDs were validated, bounded and remain alive.
    if unsafe { EqualSid(owner, user.sid) } == 0 {
        return Err(SnapshotError::OwnerNotProcessUser);
    }
    let acl = dacl.as_ptr().cast::<ACL>();
    let acl_bytes = dacl.len();
    // SAFETY: owner_and_dacl validated the aligned ACL header and extent.
    let ace_count = unsafe { (*acl).AceCount };
    // SAFETY: the entire advertised ACL is live and bounded.
    if unsafe { IsValidAcl(acl) } == 0 {
        return Err(SnapshotError::DescriptorInvalid);
    }
    if ace_count > 1 {
        return Err(SnapshotError::AdditionalAccess);
    }
    if ace_count != 1 {
        return Err(SnapshotError::NotOwnerOnly);
    }
    let mut entry = null_mut();
    // SAFETY: validated live ACL with one entry and a writable output slot.
    if unsafe { GetAce(acl, 0, &mut entry) } == 0
        || !entry.cast::<ACE_HEADER>().is_aligned()
        || !covers(acl, acl_bytes, entry.cast(), size_of::<ACE_HEADER>())
    {
        return Err(SnapshotError::DescriptorInvalid);
    }
    // SAFETY: the aligned ACE header was bounded before dereference.
    let header = unsafe { &*entry.cast::<ACE_HEADER>() };
    let expected = offset_of!(ACCESS_ALLOWED_ACE, SidStart) + user.width;
    if u32::from(header.AceType) != ACCESS_ALLOWED_ACE_TYPE
        || header.AceFlags != 0
        || usize::from(header.AceSize) != expected
        || !entry.cast::<ACCESS_ALLOWED_ACE>().is_aligned()
        || !covers(acl, acl_bytes, entry.cast(), expected)
    {
        return Err(SnapshotError::NotOwnerOnly);
    }
    // SAFETY: the correctly typed and aligned ACE, including its full SID
    // region, fits in the verified ACL allocation.
    let allowed = unsafe { &*entry.cast::<ACCESS_ALLOWED_ACE>() };
    // SAFETY: expected ACE size included the SID region at this ABI offset.
    let sid = unsafe {
        entry
            .cast::<u8>()
            .add(offset_of!(ACCESS_ALLOWED_ACE, SidStart))
    }
    .cast();
    if allowed.Mask != FILE_ALL_ACCESS
        || sid_width(entry, expected, sid) != Some(user.width)
        // SAFETY: both verified SID spans remain allocated.
        || unsafe { EqualSid(sid, user.sid) } == 0
    {
        return Err(SnapshotError::NotOwnerOnly);
    }
    Ok(())
}

// Holding a successful proof keeps every opened ancestor and the exact
// verified leaf open. There is deliberately no accessor for a path or handle,
// no write authorization, and no guarantee about later ACL/namespace changes.
struct VerifiedPrivateDirectory {
    walk: HeldWalk,
}

impl VerifiedPrivateDirectory {
    fn verify(walk: HeldWalk) -> Result<Self, SnapshotError> {
        let dir = walk
            .directories
            .last()
            .ok_or(SnapshotError::DescriptorUnavailable)?;
        if !is_ordinary_directory(&dir.handle).unwrap_or(false) {
            return Err(SnapshotError::DescriptorUnavailable);
        }
        let user = process_user().map_err(|_| SnapshotError::DescriptorUnavailable)?;
        let result = private_snapshot(dir, &user);
        // Keep even negative replies tied to the same ordinary object and
        // the same fixed local DOS walk. A moved drive is not evidence.
        if !walk.still_direct()
            || !walk.directories.iter().all(|dir| {
                is_ordinary_directory(&dir.handle).unwrap_or(false)
                    && directory_identity(&dir.handle).is_ok_and(|id| id == dir.identity)
            })
        {
            return Err(SnapshotError::DescriptorUnavailable);
        }
        result?;
        Ok(Self { walk })
    }

    fn state_snapshot(&self) -> StateRootSnapshot {
        // The metadata report cannot turn this capability into later access.
        // Keep ownership of the verified handles until the report is chosen.
        if self.walk.still_direct() {
            StateRootSnapshot::Verified
        } else {
            StateRootSnapshot::Unavailable
        }
    }
}

pub(super) fn prepare_logs(path: &Path, record: bool) -> StatePreparation {
    private_child::prepare_logs(path, record)
}

pub(super) fn inspect(path: &Path) -> StateRootSnapshot {
    let path = match parse_explicit_dos(path) {
        Ok(path) => path,
        Err(_) => return StateRootSnapshot::Unsupported,
    };
    let walk = match HeldWalk::open(path) {
        Ok(walk) => walk,
        Err(error) if error.kind() == io::ErrorKind::Unsupported => {
            return StateRootSnapshot::Unsupported;
        }
        Err(_) => return StateRootSnapshot::Unavailable,
    };
    match VerifiedPrivateDirectory::verify(walk) {
        Ok(proof) => proof.state_snapshot(),
        Err(SnapshotError::DescriptorUnavailable | SnapshotError::DescriptorInvalid) => {
            StateRootSnapshot::Unavailable
        }
        Err(_) => StateRootSnapshot::NotPrivate,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn bounded_descriptor_rejects_partial_or_missing_relative_fields() {
        let buffer = DescriptorBuffer([0; DESCRIPTOR_LIMIT / size_of::<u32>()]);
        assert!(buffer.bytes(DESCRIPTOR_LIMIT + 1).is_err());
        assert!(
            buffer
                .bytes(size_of::<SECURITY_DESCRIPTOR_RELATIVE>() - 1)
                .is_err()
        );
        let header_only = buffer
            .bytes(size_of::<SECURITY_DESCRIPTOR_RELATIVE>())
            .unwrap();
        assert_eq!(
            owner_and_dacl(header_only),
            Err(SnapshotError::DescriptorInvalid)
        );
        assert!(descriptor_offset(header_only, u32::MAX).is_err());
        assert!(descriptor_offset(header_only, 4).is_err());
    }

    #[test]
    fn bounded_descriptor_reads_only_the_requested_owner_and_dacl() {
        // Fixed self-relative descriptor, local-system SID and empty ACL.
        // This verifies the kernel buffer parser only, not owner-only access.
        let mut buffer = DescriptorBuffer([0; DESCRIPTOR_LIMIT / size_of::<u32>()]);
        let control = SE_SELF_RELATIVE | SE_DACL_PROTECTED | SE_DACL_PRESENT;
        buffer.0[0] = u32::from(control) << 16 | SECURITY_DESCRIPTOR_REVISION;
        buffer.0[1] = 20;
        buffer.0[4] = 32;
        buffer.0[5] = 0x0000_0101;
        buffer.0[6] = 0x0500_0000;
        buffer.0[7] = 18;
        buffer.0[8] = 0x0008_0002;
        let bytes = buffer.bytes(40).unwrap();
        let (owner, dacl) = owner_and_dacl(bytes).unwrap();
        assert_eq!(owner.as_ptr().addr() - bytes.as_ptr().addr(), 20);
        assert_eq!(dacl.as_ptr().addr() - bytes.as_ptr().addr(), 32);

        // A returned incomplete SID cannot support authorization.
        assert_eq!(
            owner_and_dacl(buffer.bytes(30).unwrap()),
            Err(SnapshotError::DescriptorInvalid)
        );
    }

    #[test]
    fn ordinary_dos_scope_parses_but_ambiguous_names_fail_before_any_io() {
        let ordinary = parse_explicit_dos(Path::new(r"D:\workspace\project")).unwrap();
        assert_eq!(ordinary.drive, b'D');
        assert_eq!(ordinary.children.len(), 2);
        for spelling in [
            "",
            "workspace",
            "D:workspace",
            r"D:\workspace\.\project",
            r"D:\workspace\..\project",
            r"D:\workspace\folder.",
            r"D:\workspace\folder:stream",
            r"D:\workspace\\project",
            r"\\?\D:\workspace",
        ] {
            assert!(parse_explicit_dos(Path::new(spelling)).is_err());
        }
    }
}
