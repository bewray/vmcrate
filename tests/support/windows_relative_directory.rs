//! Test-only SDK ABI probe. Only freshly created ordinary directories below a
//! trusted CI fixture anchor are opened. This is not an arbitrary-path walk.

use super::{
    FixtureDir, HeldDirectory, open_checked_directory, open_checked_directory_with_access,
    ordinary_ntfs_directory_handle, runner_temp_anchor, unsupported,
};
use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Component, Path};
use std::ptr::{null, null_mut};
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_DIRECTORY_FILE, FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT, NtCreateFile,
};
use windows_sys::Win32::Foundation::{
    INVALID_HANDLE_VALUE, OBJ_DONT_REPARSE, RtlNtStatusToDosError, STATUS_SUCCESS, UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_NAME_OPENED, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_TRAVERSE, GetDriveTypeW, GetFinalPathNameByHandleW, SYNCHRONIZE, VOLUME_NAME_GUID,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::WindowsProgramming::{DRIVE_FIXED, FILE_OPENED};

fn single_component(name: &OsStr) -> io::Result<Vec<u16>> {
    let mut components = Path::new(name).components();
    if !matches!(components.next(), Some(Component::Normal(part)) if part == name)
        || components.next().is_some()
    {
        return Err(unsupported("expected one ordinary directory component"));
    }
    let wide: Vec<_> = name.encode_wide().collect();
    let forbidden: Vec<_> = r#"/\<>:"|?*"#.encode_utf16().collect();
    if wide.is_empty()
        || wide.len() > 255
        || wide
            .iter()
            .any(|unit| *unit < 32 || forbidden.contains(unit))
        || matches!(wide.last(), Some(32 | 46))
    {
        return Err(unsupported("expected one ordinary directory component"));
    }
    Ok(wide)
}

fn open_relative_existing(parent: &HeldDirectory, name: &OsStr) -> io::Result<HeldDirectory> {
    let mut wide = single_component(name)?;
    let bytes = (wide.len() * size_of::<u16>()) as u16;
    let name = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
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
    let mut opened = null_mut();
    let mut io_status = IO_STATUS_BLOCK::default();
    // SAFETY: parent owns the live directory handle; input name is a bounded,
    // counted UTF-16 component, and outputs are live writable objects. OPEN
    // is the noncreating disposition and no modification access is requested.
    let status = unsafe {
        NtCreateFile(
            &mut opened,
            FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            &attributes,
            &mut io_status,
            null(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_OPEN,
            FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            null(),
            0,
        )
    };
    if status < 0 {
        // SAFETY: this is a value-only NTSTATUS translation.
        return Err(io::Error::from_raw_os_error(unsafe {
            RtlNtStatusToDosError(status) as i32
        }));
    }
    if opened.is_null() || opened == INVALID_HANDLE_VALUE {
        return Err(io::Error::other("relative open returned no handle"));
    }
    // SAFETY: a nonnegative result with a live handle transfers it here.
    let opened = unsafe { File::from_raw_handle(opened) };
    if status != STATUS_SUCCESS || io_status.Information != FILE_OPENED as usize {
        return Err(io::Error::other("unverified relative open result"));
    }
    ordinary_ntfs_directory_handle(opened)
}

fn fixed_volume_guid(dir: &HeldDirectory) -> io::Result<Vec<u16>> {
    let mut name = vec![0u16; 32_768];
    // SAFETY: the caller retains the live handle; the output buffer is
    // writable for the stated capacity in UTF-16 units.
    let len = unsafe {
        GetFinalPathNameByHandleW(
            dir.handle.as_raw_handle(),
            name.as_mut_ptr(),
            name.len() as u32,
            VOLUME_NAME_GUID | FILE_NAME_OPENED,
        )
    } as usize;
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    if len >= name.len() {
        return Err(unsupported("unverified volume name"));
    }
    let prefix: Vec<_> = r"\\?\Volume{".encode_utf16().collect();
    let Some(suffix) = name[..len].strip_prefix(prefix.as_slice()) else {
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
    name.truncate(prefix.len() + 38);
    name.push(0);
    // SAFETY: this is only the validated NUL-terminated volume root.
    if unsafe { GetDriveTypeW(name.as_ptr()) } != DRIVE_FIXED {
        return Err(unsupported("fixture volume must be local and fixed"));
    }
    Ok(name)
}

#[test]
fn native_relative_open_matches_existing_owned_ntfs_child() -> io::Result<()> {
    let (path, anchor) = runner_temp_anchor()?;
    let anchor_volume = fixed_volume_guid(&anchor)?;
    let root = (0..64)
        .find_map(|index| {
            match FixtureDir::create(path.join(format!(
                "vmcrate-relative-directory-{}-{index}",
                std::process::id()
            ))) {
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => None,
                result => Some(result),
            }
        })
        .ok_or_else(|| io::Error::new(io::ErrorKind::AlreadyExists, "fixture names exhausted"))??;
    let parent = open_checked_directory_with_access(
        &root.0,
        false,
        FILE_READ_ATTRIBUTES | FILE_TRAVERSE | SYNCHRONIZE,
    )?;
    assert!(
        fixed_volume_guid(&parent)? == anchor_volume,
        "the fixture parent is not on the anchor volume"
    );
    let child = FixtureDir::create(root.0.join("ordinary-child"))?;
    let expected = open_checked_directory(&child.0, false)?;
    let actual = open_relative_existing(&parent, OsStr::new("ordinary-child"))?;
    assert!(
        fixed_volume_guid(&actual)? == anchor_volume,
        "the relative child is not on the anchor volume"
    );
    assert!(actual.identity.file_id != [0; 16], "missing child identity");
    assert!(
        actual.identity == expected.identity
            && actual.identity != parent.identity
            && actual.identity.volume_serial == parent.identity.volume_serial,
        "relative handle did not identify the same existing child on the same volume"
    );
    Ok(())
}
