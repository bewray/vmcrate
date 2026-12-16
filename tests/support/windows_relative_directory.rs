//! Test-only SDK ABI probe. Only freshly created ordinary directories below a
//! trusted CI fixture anchor and the NTFS volume root independently identified
//! from its held handle are inspected. This is not an arbitrary-path walk.

use super::{
    FixtureDir, HeldDirectory, checked_dos_drive, open_checked_directory,
    open_checked_directory_with_access, ordinary_ntfs_directory_handle, runner_temp_anchor,
    unsupported,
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
    FILE_ADD_SUBDIRECTORY, FILE_NAME_OPENED, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE, GETFINALPATHNAMEBYHANDLE_FLAGS,
    GetDriveTypeW, GetFinalPathNameByHandleW, QueryDosDeviceW, READ_CONTROL, SYNCHRONIZE,
    VOLUME_NAME_GUID, VOLUME_NAME_NT,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::WindowsProgramming::{DRIVE_FIXED, FILE_OPENED};

pub(super) fn single_component(name: &OsStr) -> io::Result<Vec<u16>> {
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

pub(super) fn open_relative_existing(
    parent: &HeldDirectory,
    name: &OsStr,
) -> io::Result<HeldDirectory> {
    open_directory(DirectoryName::Child { parent, name })
}

pub(super) fn open_fixture_creation_parent(
    anchor: &HeldDirectory,
    name: &OsStr,
) -> io::Result<HeldDirectory> {
    open_directory(DirectoryName::FixtureCreationParent { anchor, name })
}

enum DirectoryName<'a> {
    Child {
        parent: &'a HeldDirectory,
        name: &'a OsStr,
    },
    FixtureCreationParent {
        anchor: &'a HeldDirectory,
        name: &'a OsStr,
    },
    DirectVolumeRoot(&'a DirectVolumeDevice),
}

fn open_directory(target: DirectoryName<'_>) -> io::Result<HeldDirectory> {
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE;
    let (root, mut wide, access, share) = match target {
        DirectoryName::Child { parent, name } => (
            parent.handle.as_raw_handle(),
            single_component(name)?,
            FILE_READ_ATTRIBUTES,
            share | FILE_SHARE_DELETE,
        ),
        DirectoryName::FixtureCreationParent { anchor, name } => (
            anchor.handle.as_raw_handle(),
            single_component(name)?,
            FILE_READ_ATTRIBUTES | FILE_TRAVERSE | FILE_ADD_SUBDIRECTORY | READ_CONTROL,
            share,
        ),
        DirectoryName::DirectVolumeRoot(device) => (
            null_mut(),
            device.root_name(),
            FILE_READ_ATTRIBUTES | FILE_TRAVERSE,
            share | FILE_SHARE_DELETE,
        ),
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
    // OPEN is noncreating; only the separately typed owned fixture parent receives create-child rights.
    let status = unsafe {
        NtCreateFile(
            &mut opened,
            access | SYNCHRONIZE,
            &attributes,
            &mut io_status,
            null(),
            0,
            share,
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
        return Err(io::Error::other("native directory open returned no handle"));
    }
    // SAFETY: a nonnegative result with a live handle transfers it here.
    let opened = unsafe { File::from_raw_handle(opened) };
    if status != STATUS_SUCCESS || io_status.Information != FILE_OPENED as usize {
        return Err(io::Error::other("unverified native directory open result"));
    }
    ordinary_ntfs_directory_handle(opened)
}

fn held_name(dir: &HeldDirectory, volume: GETFINALPATHNAMEBYHANDLE_FLAGS) -> io::Result<Vec<u16>> {
    let mut name = vec![0u16; 32_768];
    // SAFETY: the caller retains the live handle; the output buffer is
    // writable for the stated capacity in UTF-16 units.
    let len = unsafe {
        GetFinalPathNameByHandleW(
            dir.handle.as_raw_handle(),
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

pub(super) fn fixed_volume_guid(dir: &HeldDirectory) -> io::Result<Vec<u16>> {
    let name = held_name(dir, VOLUME_NAME_GUID)?;
    let mut name = volume_guid_prefix(&name)?.to_vec();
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

struct HeldVolumeRoot(HeldDirectory);

impl HeldVolumeRoot {
    fn verify_owned_fixture_volume(drive: u8, anchor: &HeldDirectory) -> io::Result<Self> {
        let device = DirectVolumeDevice::for_dos_drive(drive)?;
        let nt_root = device.root_name();
        let anchor_nt = held_name(anchor, VOLUME_NAME_NT)?;
        if !anchor_nt.starts_with(&nt_root) {
            return Err(unsupported(
                "fixture anchor is not on the mapped disk volume",
            ));
        }
        let anchor_guid = held_name(anchor, VOLUME_NAME_GUID)?;
        let anchor_guid = volume_guid_prefix(&anchor_guid)?;

        // Resolve only the validated NT device root. No filesystem open via
        // the DOS alias, no arbitrary components, and no fallback.
        let root = open_directory(DirectoryName::DirectVolumeRoot(&device))?;
        let root_nt = held_name(&root, VOLUME_NAME_NT)?;
        let root_guid = held_name(&root, VOLUME_NAME_GUID)?;
        if root_nt != nt_root
            || root_guid != anchor_guid
            || root.identity.volume_serial != anchor.identity.volume_serial
            || root.identity.file_id == [0; 16]
            || DirectVolumeDevice::for_dos_drive(drive)? != device
        {
            return Err(unsupported("unverified direct volume root"));
        }
        Ok(Self(root))
    }
}

#[test]
fn direct_volume_mapping_requires_one_exact_device_root() {
    let encode = |text: &str| text.encode_utf16().chain([0, 0]).collect::<Vec<_>>();
    // These are only text specimens. No device mapping is installed or opened.
    assert!(DirectVolumeDevice::from_mapping(&encode(r"\Device\HarddiskVolume8")).is_ok());
    assert!(DirectVolumeDevice::from_mapping(&encode(r"\Device\HarddiskVolume8\folder")).is_err());
    assert!(DirectVolumeDevice::from_mapping(&encode(r"\Device\HarddiskVolume")).is_err());
    assert!(
        DirectVolumeDevice::from_mapping(&encode(
            "\\Device\\HarddiskVolume8\0\\Device\\HarddiskVolume9"
        ))
        .is_err()
    );
}

#[test]
fn native_direct_ntfs_volume_root_matches_owned_fixture_volume() -> io::Result<()> {
    let (path, anchor) = runner_temp_anchor()?;
    let drive = checked_dos_drive(&path, false)?;
    let root = HeldVolumeRoot::verify_owned_fixture_volume(drive, &anchor)?;
    assert!(
        root.0.identity.volume_serial == anchor.identity.volume_serial
            && root.0.identity != anchor.identity,
        "expected the distinct root directory on the same owned fixture volume"
    );
    Ok(())
}
