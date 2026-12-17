//! Native identity evidence for disposable, ordinary test directories only.
//! This is not a mount admission check. It does not establish safety of path
//! traversal, renamed objects, or reparse points in ancestors. CI uses its
//! configured RUNNER_TEMP. A manual native run must set RUNNER_TEMP explicitly
//! to an existing, owned ordinary directory on local NTFS; unsupported anchors
//! fail the test without creating any fixture directories.

#![cfg(windows)]

#[path = "support/windows_mount_evidence.rs"]
mod mount_evidence;
#[path = "support/windows_private_state_acl.rs"]
mod private_state_acl;
#[path = "support/windows_relative_directory.rs"]
mod relative_directory;

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr::null_mut;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO, FILE_READ_ATTRIBUTES, FileIdInfo, GetDriveTypeW,
    GetFileInformationByHandleEx, GetVolumeInformationByHandleW,
};
use windows_sys::Win32::System::WindowsProgramming::DRIVE_FIXED;

#[derive(Debug, PartialEq, Eq)]
struct DirectoryIdentity {
    volume_serial: u64,
    file_id: [u8; 16],
}

struct HeldDirectory {
    handle: File,
    identity: DirectoryIdentity,
}

fn open_read_only(path: &Path, access: u32) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(access)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

fn unsupported(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, reason)
}

fn checked_dos_drive(path: &Path, allow_verbatim: bool) -> io::Result<u8> {
    let mut components = path.components();
    let drive = match components.next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(drive) => drive,
            Prefix::VerbatimDisk(drive) if allow_verbatim => drive,
            _ => return Err(unsupported("fixture must be on a DOS drive")),
        },
        _ => return Err(unsupported("fixture must be on a DOS drive")),
    };
    if components.next() != Some(Component::RootDir)
        || !components.all(|part| matches!(part, Component::Normal(_)))
    {
        return Err(unsupported(
            "fixture needs an ordinary absolute directory path",
        ));
    }
    Ok(drive)
}

fn open_checked_directory(path: &Path, allow_verbatim: bool) -> io::Result<HeldDirectory> {
    open_checked_directory_with_access(path, allow_verbatim, FILE_READ_ATTRIBUTES)
}

fn open_checked_directory_with_access(
    path: &Path,
    allow_verbatim: bool,
    access: u32,
) -> io::Result<HeldDirectory> {
    // Reject unsupported device, remote and relative spellings before opening.
    let drive = checked_dos_drive(path, allow_verbatim)?;
    let drive_root = [u16::from(drive), u16::from(b':'), u16::from(b'\\'), 0];
    // SAFETY: this is a live, NUL-terminated UTF-16 drive root.
    if unsafe { GetDriveTypeW(drive_root.as_ptr()) } != DRIVE_FIXED {
        return Err(unsupported("fixture drive must be local and fixed"));
    }

    // Open the exact spelling being tested.
    ordinary_ntfs_directory_handle(open_read_only(path, access)?)
}

fn ordinary_ntfs_directory_handle(file: File) -> io::Result<HeldDirectory> {
    let attributes = file.metadata()?.file_attributes();
    if attributes & FILE_ATTRIBUTE_DIRECTORY == 0 || attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(unsupported("fixture must be an ordinary directory"));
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
        return Err(unsupported("fixture handle must refer to NTFS"));
    }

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
    Ok(HeldDirectory {
        handle: file,
        identity: DirectoryIdentity {
            volume_serial: info.VolumeSerialNumber,
            file_id: info.FileId.Identifier,
        },
    })
}

fn runner_temp_anchor() -> io::Result<(PathBuf, HeldDirectory)> {
    let path = std::env::var_os("RUNNER_TEMP")
        .map(PathBuf::from)
        .ok_or_else(|| {
            unsupported("set RUNNER_TEMP to an existing, owned directory on a local NTFS drive")
        })?;
    // No fallback to ambient TEMP or another path. Keep read-only typed
    // evidence for the anchor alive throughout the fixture. The hosted
    // runner owns this anchor; this does not prove custody of its ancestors.
    let held = open_checked_directory(&path, false).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("RUNNER_TEMP anchor rejected: {error}"),
        )
    })?;
    Ok((path, held))
}

struct FixtureDir(PathBuf);

impl FixtureDir {
    fn create(path: PathBuf) -> io::Result<Self> {
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for FixtureDir {
    fn drop(&mut self) {
        // Never enumerate or recursively remove anything, even on failure.
        let _ = fs::remove_dir(&self.0);
    }
}

#[test]
fn native_ntfs_directory_identity_matches_canonical_spelling_and_distinguishes_directories()
-> Result<(), Box<dyn std::error::Error>> {
    let (anchor_path, anchor) = runner_temp_anchor()?;
    let root = (0..64)
        .find_map(|index| {
            let result = FixtureDir::create(anchor_path.join(format!(
                "vmcrate-windows-directory-identity-{}-{index}",
                std::process::id()
            )));
            match result {
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => None,
                other => Some(other),
            }
        })
        .ok_or_else(|| io::Error::new(io::ErrorKind::AlreadyExists, "fixture names exhausted"))??;
    let parent = FixtureDir::create(root.0.join("workspace"))?;
    let project = FixtureDir::create(parent.0.join("project"))?;
    let sibling = FixtureDir::create(parent.0.join("project-neighbor"))?;
    assert!(
        matches!(
            project.0.components().next(),
            Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_))
        ),
        "fixture temp directory must have an ordinary DOS drive path"
    );
    let canonical = project.0.canonicalize()?;
    assert!(
        matches!(
            canonical.components().next(),
            Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::VerbatimDisk(_))
        ),
        "canonical NTFS spelling should use the extended DOS prefix"
    );

    let project_handle = open_checked_directory(&project.0, false)?;
    let canonical_handle = open_checked_directory(&canonical, true)?;
    let parent_handle = open_checked_directory(&parent.0, false)?;
    let sibling_handle = open_checked_directory(&sibling.0, false)?;
    let project_id = &project_handle.identity;
    let parent_id = &parent_handle.identity;
    let sibling_id = &sibling_handle.identity;
    assert_ne!(project_id.file_id, [0; 16], "fixture ID must be populated");
    assert_eq!(project_id, &canonical_handle.identity);
    assert_eq!(project_id.volume_serial, anchor.identity.volume_serial);
    assert_eq!(project_id.volume_serial, parent_id.volume_serial);
    assert_eq!(project_id.volume_serial, sibling_id.volume_serial);
    assert_ne!(project_id, parent_id);
    assert_ne!(project_id, sibling_id);
    assert_ne!(parent_id, sibling_id);
    Ok(())
}
