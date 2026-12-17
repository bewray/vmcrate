//! Native fixture only: a same-handle owner/DACL snapshot for an empty state
//! root. This is not authorization to access any files, existing ACLs or writes.

use super::relative_directory::{
    fixed_volume_guid, open_fixture_creation_parent, open_relative_existing, single_component,
};
use super::{
    FixtureDir, HeldDirectory, open_checked_directory_with_access, ordinary_ntfs_directory_handle,
    runner_temp_anchor,
};
use std::ffi::{OsStr, c_void};
use std::fs::File;
use std::io::{self, Read, Write};
use std::mem::offset_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_DIRECTORY_FILE, FILE_SYNCHRONOUS_IO_NONALERT, NtCreateFile,
};
use windows_sys::Win32::Foundation::{
    INVALID_HANDLE_VALUE, LocalFree, OBJ_DONT_REPARSE, STATUS_OBJECT_NAME_COLLISION,
    STATUS_SUCCESS, UNICODE_STRING,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, EqualSid, GetAce,
    GetSecurityDescriptorControl, GetSecurityDescriptorLength, GetTokenInformation, IsValidAcl,
    IsValidSecurityDescriptor, IsValidSid, OWNER_SECURITY_INFORMATION, PSID, SE_DACL_PRESENT,
    SE_DACL_PROTECTED, SE_SELF_RELATIVE, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR_RELATIVE,
    TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, FILE_ALL_ACCESS, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_WRITE,
    FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL, SYNCHRONIZE,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::System::WindowsProgramming::FILE_CREATED;

struct LocalAllocation(*mut c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        // SAFETY: all instances are non-null allocations returned by Win32
        // functions that transfer ownership with a LocalFree contract.
        unsafe { LocalFree(self.0) };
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

fn owner_text(user: &ProcessUser) -> io::Result<String> {
    let mut output = null_mut();
    // SAFETY: user retains a validated SID and Win32 writes a LocalAlloc buffer.
    if unsafe { ConvertSidToStringSidW(user.sid, &mut output) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if output.is_null() {
        return Err(io::Error::other("missing process owner encoding"));
    }
    let _allocation = LocalAllocation(output.cast());
    let mut words = Vec::new();
    for index in 0..184 {
        // SAFETY: successful conversion provides a NUL-terminated string;
        // this loop reads only through its first terminator, with a hard cap.
        let word = unsafe { *output.add(index) };
        if word == 0 {
            return String::from_utf16(&words)
                .map_err(|_| io::Error::other("invalid process owner encoding"));
        }
        words.push(word);
    }
    Err(io::Error::other("overlong process owner encoding"))
}

fn fixture_descriptor(user: &ProcessUser, shared: bool) -> io::Result<LocalAllocation> {
    let owner = owner_text(user)?;
    // FA is FILE_ALL_ACCESS for the exact owner. The negative control grants
    // directory-listing only to Builtin Users on this empty disposable object.
    // Neither descriptor is applied to an existing path.
    let extra = if shared { "(A;;0x00000001;;;BU)" } else { "" };
    let descriptor_code: Vec<_> = format!("O:{owner}D:P(A;;FA;;;{owner}){extra}")
        .encode_utf16()
        .chain([0])
        .collect();
    let mut descriptor = null_mut();
    let mut bytes = 0;
    // SAFETY: input and both output slots live across the call.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            descriptor_code.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            &mut bytes,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if descriptor.is_null() {
        return Err(io::Error::other("missing fixture security descriptor"));
    }
    let allocation = LocalAllocation(descriptor);
    if !(size_of::<SECURITY_DESCRIPTOR_RELATIVE>()..=4096).contains(&(bytes as usize)) {
        return Err(io::Error::other("invalid fixture security descriptor size"));
    }
    Ok(allocation)
}

fn create_fixture_directory(
    path: PathBuf,
    user: &ProcessUser,
    shared: bool,
) -> io::Result<FixtureDir> {
    let descriptor = fixture_descriptor(user, shared)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let mut name: Vec<_> = path.as_os_str().encode_wide().collect();
    if name.contains(&0) {
        return Err(io::Error::other("invalid fixture path"));
    }
    name.push(0);
    // SAFETY: the NUL-terminated name, attributes and descriptor all stay
    // allocated through exclusive CreateDirectoryW. Existing paths fail.
    if unsafe { CreateDirectoryW(name.as_ptr(), &attributes) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(FixtureDir(path))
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

fn private_snapshot(dir: &HeldDirectory, user: &ProcessUser) -> Result<(), SnapshotError> {
    private_file_snapshot(&dir.handle, user)
}

fn private_file_snapshot(file: &File, user: &ProcessUser) -> Result<(), SnapshotError> {
    let mut descriptor = null_mut();
    let mut owner = null_mut();
    let mut acl = null_mut();
    // SAFETY: this live object handle is also used to obtain FILE_ID_INFO; all
    // requested output pointers are writable. Owner/DACL are descriptor slices.
    if unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut acl,
            null_mut(),
            &mut descriptor,
        )
    } != 0
        || descriptor.is_null()
    {
        return Err(SnapshotError::DescriptorUnavailable);
    }
    let _allocation = LocalAllocation(descriptor);
    let mut control = 0;
    let mut revision = 0;
    // SAFETY: successful GetSecurityInfo returned a live descriptor buffer.
    let bytes = unsafe {
        if IsValidSecurityDescriptor(descriptor) == 0
            || GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) == 0
            || control & SE_SELF_RELATIVE == 0
        {
            return Err(SnapshotError::DescriptorInvalid);
        }
        GetSecurityDescriptorLength(descriptor) as usize
    };
    if !(size_of::<SECURITY_DESCRIPTOR_RELATIVE>()..=4096).contains(&bytes)
        || sid_width(descriptor, bytes, owner).is_none()
    {
        return Err(SnapshotError::DescriptorInvalid);
    }
    // SAFETY: both SIDs were validated, bounded and remain alive.
    if unsafe { EqualSid(owner, user.sid) } == 0 {
        return Err(SnapshotError::OwnerNotProcessUser);
    }
    if control & (SE_DACL_PRESENT | SE_DACL_PROTECTED) != SE_DACL_PRESENT | SE_DACL_PROTECTED
        || acl.is_null()
    {
        return Err(SnapshotError::NotProtected);
    }
    if !acl.is_aligned() || !covers(descriptor, bytes, acl.cast(), size_of::<ACL>()) {
        return Err(SnapshotError::DescriptorInvalid);
    }
    // SAFETY: the aligned ACL header was bounded before dereference.
    let (acl_bytes, ace_count) = unsafe { ((*acl).AclSize as usize, (*acl).AceCount) };
    if acl_bytes < size_of::<ACL>() || !covers(descriptor, bytes, acl.cast(), acl_bytes) {
        return Err(SnapshotError::DescriptorInvalid);
    }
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

#[test]
fn private_empty_state_root_proves_process_owner_and_exact_protected_dacl()
-> Result<(), Box<dyn std::error::Error>> {
    let (path, anchor) = runner_temp_anchor()?;
    let root = (0..64)
        .find_map(|index| {
            match FixtureDir::create(path.join(format!(
                "vmcrate-windows-private-state-{}-{index}",
                std::process::id()
            ))) {
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => None,
                result => Some(result),
            }
        })
        .ok_or_else(|| io::Error::new(io::ErrorKind::AlreadyExists, "fixture names exhausted"))??;
    let user = process_user()?;
    let private = create_fixture_directory(root.0.join("private"), &user, false)?;
    let shared = create_fixture_directory(root.0.join("not-private"), &user, true)?;
    let forbidden_startup = root.0.join("state-must-not-be-initialized");
    let version = std::process::Command::new(env!("CARGO_BIN_EXE_vmcrate"))
        .arg("--version")
        .env("VMCRATE_STATE_DIR", &forbidden_startup)
        .output()?;
    assert_eq!(
        version.status.code(),
        Some(0),
        "ordinary CLI startup failed"
    );
    assert!(
        String::from_utf8(version.stdout)?.trim_end()
            == concat!("vmcrate ", env!("CARGO_PKG_VERSION")),
        "ordinary CLI version output changed",
    );
    assert!(
        version.stderr.is_empty(),
        "version must not emit startup output"
    );
    assert!(!forbidden_startup.exists(), "version must not create state");
    let no_absolute_scope = PathBuf::from("not-an-absolute-state-root");
    for (path, code, status) in [
        (&no_absolute_scope, 2, "unsupported"),
        (&private.0, 0, "verified_private_snapshot"),
        (&shared.0, 1, "not_private_under_owner_only_policy"),
        (&forbidden_startup, 1, "unavailable_or_unverified"),
    ] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_vmcrate"))
            .args(["doctor", "--state-root"])
            .arg(path)
            .env("VMCRATE_STATE_DIR", &forbidden_startup)
            .output()?;
        assert_eq!(
            output.status.code(),
            Some(code),
            "unexpected doctor exit status"
        );
        let expected = format!(
            "state_root: {status}\nscope: root metadata only; no state writes or downstream access authorized\n"
        );
        let actual = String::from_utf8(output.stdout)?;
        assert!(
            actual.lines().eq(expected.lines()),
            "unexpected or non-redacted doctor stdout"
        );
        assert!(
            output.stderr.is_empty(),
            "doctor must not emit startup output"
        );
        assert!(!forbidden_startup.exists(), "doctor must not create state");
    }
    let prepare = |path: &Path, code: i32, status: &str, record: Option<&str>| -> io::Result<()> {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_vmcrate"));
        command
            .args(["state", "prepare", "--state-root"])
            .arg(path)
            .env("VMCRATE_STATE_DIR", &forbidden_startup);
        if record.is_some() {
            command.arg("--record");
        }
        let output = command.output()?;
        assert_eq!(output.status.code(), Some(code));
        let stdout = String::from_utf8_lossy(&output.stdout);
        let mut expected = vec![format!("state_prepare_logs: {status}")];
        if let Some(record) = record {
            expected.push(format!("state_prepare_record: {record}"));
            expected.push("scope: only explicit root, logs, and fixed receipt; no application state or directory durability claim".into());
        } else {
            expected.push("scope: explicit existing root and logs only; no application state or durability claim".into());
        }
        assert!(stdout.lines().eq(expected.iter().map(String::as_str)));
        assert!(
            output.stderr.is_empty(),
            "prepare must bypass normal startup"
        );
        assert!(!forbidden_startup.try_exists()?);
        Ok(())
    };
    prepare(&shared.0, 1, "refused", None)?;
    prepare(&forbidden_startup, 1, "refused", None)?;
    prepare(&no_absolute_scope, 1, "refused", None)?;
    for invalid in [&shared.0, &forbidden_startup, &no_absolute_scope] {
        prepare(invalid, 1, "refused", Some("not_attempted"))?;
    }
    assert!(!shared.0.join("logs").try_exists()?);
    let logs = private.0.join("logs");
    assert!(!logs.try_exists()?);
    prepare(&private.0, 0, "created_private", None)?;
    let first =
        open_checked_directory_with_access(&logs, false, FILE_READ_ATTRIBUTES | READ_CONTROL)?;
    assert_eq!(private_snapshot(&first, &user), Ok(()));
    prepare(&private.0, 0, "existing_private", None)?;
    let second =
        open_checked_directory_with_access(&logs, false, FILE_READ_ATTRIBUTES | READ_CONTROL)?;
    assert_eq!(first.identity, second.identity);
    assert_eq!(private_snapshot(&second, &user), Ok(()));
    assert_eq!(std::fs::read_dir(&logs)?.count(), 0);

    const RECORD: &[u8] = b"{\"schema\":1,\"event\":\"private_logs_prepared\"}\n";
    const LEAF: &str = "state-prepare.v1.jsonl";
    let inspect = |parent: &HeldDirectory, expected: &[u8]| -> io::Result<[u8; 16]> {
        let mut file = open_owned_fixture_file(parent, &user, LEAF, FixtureOpen::ReadRecord)?;
        let mut bytes = Vec::new();
        (&mut file)
            .take(expected.len() as u64 + 1)
            .read_to_end(&mut bytes)?;
        assert_eq!(bytes, expected);
        fixture_file_identity(parent, &file)
    };

    prepare(
        &private.0,
        0,
        "existing_private",
        Some("created_flushed_and_readback"),
    )?;
    let record_id = inspect(&second, RECORD)?;
    prepare(
        &private.0,
        1,
        "existing_private",
        Some("collision_no_retry"),
    )?;
    assert_eq!(inspect(&second, RECORD)?, record_id);
    prepare(&private.0, 0, "existing_private", None)?;
    assert_eq!(inspect(&second, RECORD)?, record_id);
    let still =
        open_checked_directory_with_access(&logs, false, FILE_READ_ATTRIBUTES | READ_CONTROL)?;
    assert_eq!(still.identity, second.identity);
    assert_eq!(std::fs::read_dir(&logs)?.count(), 1);

    let new_root = create_fixture_directory(root.0.join("record-new-root"), &user, false)?;
    prepare(
        &new_root.0,
        0,
        "created_private",
        Some("created_flushed_and_readback"),
    )?;
    let new_logs = open_checked_directory_with_access(
        &new_root.0.join("logs"),
        false,
        FILE_READ_ATTRIBUTES | READ_CONTROL,
    )?;
    assert_ne!(inspect(&new_logs, RECORD)?, record_id);

    let empty_root = create_fixture_directory(root.0.join("record-empty-collision"), &user, false)?;
    prepare(&empty_root.0, 0, "created_private", None)?;
    let empty_logs = open_checked_directory_with_access(
        &empty_root.0.join("logs"),
        false,
        FILE_GENERIC_WRITE | READ_CONTROL,
    )?;
    let empty_leaf = open_owned_fixture_file(&empty_logs, &user, LEAF, FixtureOpen::CreateLock)?;
    let empty_id = fixture_file_identity(&empty_logs, &empty_leaf)?;
    drop(empty_leaf);
    prepare(
        &empty_root.0,
        1,
        "existing_private",
        Some("collision_no_retry"),
    )?;
    assert_eq!(inspect(&empty_logs, b"")?, empty_id);
    // Leave only the owned synthetic files on the disposable runner. The
    // test, like the command, does not remove a record to obtain a retry.

    let read_access = FILE_READ_ATTRIBUTES | READ_CONTROL;
    let private = open_checked_directory_with_access(&private.0, false, read_access)?;
    let shared = open_checked_directory_with_access(&shared.0, false, read_access)?;
    assert_eq!(
        private.identity.volume_serial,
        anchor.identity.volume_serial
    );
    assert_eq!(shared.identity.volume_serial, anchor.identity.volume_serial);
    assert!(
        private.identity.file_id != [0; 16]
            && shared.identity.file_id != [0; 16]
            && private.identity != shared.identity,
        "the fixture directories must have populated distinct identities"
    );
    assert_eq!(private_snapshot(&private, &user), Ok(()));
    assert_eq!(
        private_snapshot(&shared, &user),
        Err(SnapshotError::AdditionalAccess),
        "the controlled directory-listing ACE must prevent a verified-private result"
    );
    Ok(())
}

/// A separately opened and inspected test parent used only for an exclusive
/// new directory: either one the probe created or the fixed CI RUNNER_TEMP
/// namespace. This is not authority to adopt or write to an existing app root.
struct HeldPrivateFixtureParent(HeldDirectory);

fn create_one_private_leaf(
    parent: &HeldPrivateFixtureParent,
    user: &ProcessUser,
    name: &OsStr,
) -> io::Result<HeldDirectory> {
    create_private_directory(parent, user, name, FILE_READ_ATTRIBUTES | READ_CONTROL)
}

fn create_private_directory(
    parent: &HeldPrivateFixtureParent,
    user: &ProcessUser,
    name: &OsStr,
    access: u32,
) -> io::Result<HeldDirectory> {
    let mut wide = single_component(name)?;
    let size = (wide.len() * size_of::<u16>()) as u16;
    let name = UNICODE_STRING {
        Length: size,
        MaximumLength: size,
        Buffer: wide.as_mut_ptr(),
    };
    let descriptor = fixture_descriptor(user, false)?;
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent.0.handle.as_raw_handle(),
        ObjectName: &name,
        Attributes: OBJ_DONT_REPARSE,
        SecurityDescriptor: descriptor.0.cast(),
        SecurityQualityOfService: null(),
    };
    let mut raw = null_mut();
    let mut info = IO_STATUS_BLOCK::default();
    // SAFETY: the held parent owns the live handle, with create-child access
    // only in this disposable fixture. The counted single component, owned
    // descriptor and writable outputs remain alive across the synchronous call.
    // FILE_CREATE disallows opening or replacing an existing name.
    let status = unsafe {
        NtCreateFile(
            &mut raw,
            access | SYNCHRONIZE,
            &attributes,
            &mut info,
            null(),
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_CREATE,
            FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            null(),
            0,
        )
    };
    if status == STATUS_OBJECT_NAME_COLLISION {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "leaf already exists",
        ));
    }
    if status < 0 || raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::other("private leaf create not confirmed"));
    }
    // SAFETY: a nonnegative native status with a valid handle transfers it to
    // this File even if we must reject an unexpected disposition below.
    let created = unsafe { File::from_raw_handle(raw) };
    if status != STATUS_SUCCESS || info.Information != FILE_CREATED as usize {
        return Err(io::Error::other("missing exclusive new-leaf receipt"));
    }
    ordinary_ntfs_directory_handle(created)
}

struct OwnedEmptyLeaf {
    // Field order closes the non-delete-sharing handle before known empty cleanup.
    directory: HeldDirectory,
    _cleanup: FixtureDir,
}

#[test]
fn native_private_leaf_is_created_atomically_below_held_parent_without_replacement()
-> io::Result<()> {
    let (path, anchor) = runner_temp_anchor()?;
    let volume = fixed_volume_guid(&anchor)?;
    let user = process_user()?;
    let parent_path = (0..64)
        .find_map(|index| {
            match create_fixture_directory(
                path.join(format!(
                    "vmcrate-held-private-parent-{}-{index}",
                    std::process::id()
                )),
                &user,
                false,
            ) {
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => None,
                result => Some(result),
            }
        })
        .ok_or_else(|| io::Error::new(io::ErrorKind::AlreadyExists, "fixture names exhausted"))??;
    let name = parent_path
        .0
        .file_name()
        .ok_or_else(|| io::Error::other("fixture parent name unavailable"))?;
    let parent = open_fixture_creation_parent(&anchor, name)?;
    assert!(
        fixed_volume_guid(&parent)? == volume
            && parent.identity.file_id != [0; 16]
            && parent.identity != anchor.identity,
        "fixture parent identity not verified"
    );
    assert_eq!(private_snapshot(&parent, &user), Ok(()));
    let parent = HeldPrivateFixtureParent(parent);

    let leaf_name = OsStr::new("new-private-leaf");
    let directory = create_one_private_leaf(&parent, &user, leaf_name)?;
    let owned = OwnedEmptyLeaf {
        directory,
        _cleanup: FixtureDir(parent_path.0.join(leaf_name)),
    };
    assert!(
        fixed_volume_guid(&owned.directory)? == volume
            && owned.directory.identity.file_id != [0; 16]
            && owned.directory.identity != parent.0.identity,
        "created leaf identity not verified"
    );
    assert_eq!(private_snapshot(&owned.directory, &user), Ok(()));
    assert!(
        matches!(create_one_private_leaf(&parent, &user, leaf_name),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists),
        "exclusive create must refuse exactly the previously created name"
    );
    let existing = open_relative_existing(&parent.0, leaf_name)?;
    assert!(
        existing.identity == owned.directory.identity,
        "original fixture leaf identity changed after attempted exclusive create"
    );
    assert_eq!(private_snapshot(&owned.directory, &user), Ok(()));
    Ok(())
}

// No cleanup: only the ephemeral runner reclaims this fixture.
fn create_owned_test_parent(prefix: &str, user: &ProcessUser) -> io::Result<HeldDirectory> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_ADD_SUBDIRECTORY, FILE_TRAVERSE};

    let (anchor_path, anchor) = runner_temp_anchor()?;
    let volume = fixed_volume_guid(&anchor)?;
    let anchor_write = open_checked_directory_with_access(
        &anchor_path,
        false,
        FILE_READ_ATTRIBUTES | FILE_ADD_SUBDIRECTORY | FILE_TRAVERSE,
    )?;
    if anchor_write.identity != anchor.identity
        || anchor_write.identity.file_id == [0; 16]
        || fixed_volume_guid(&anchor_write)? != volume
    {
        return Err(io::Error::other("RUNNER_TEMP identity unverified"));
    }
    // The runner can provision RUNNER_TEMP under a different SID. It is only
    // a namespace for FILE_CREATE; no existing child is opened or adopted
    // there. The first file write is below our new, proven private child.
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_nanos();
    let fixture_name = format!("vmcrate-{prefix}-{}-{nonce}", std::process::id());
    let parent = create_private_directory(
        &HeldPrivateFixtureParent(anchor_write),
        user,
        OsStr::new(&fixture_name),
        FILE_GENERIC_WRITE | FILE_READ_ATTRIBUTES | FILE_TRAVERSE | READ_CONTROL,
    )?;
    assert_eq!(fixed_volume_guid(&parent)?, volume);
    assert_ne!(parent.identity.file_id, [0; 16]);
    assert_ne!(parent.identity, anchor.identity);
    assert_eq!(private_snapshot(&parent, user), Ok(()));
    Ok(parent)
}

// Exercise native identity evidence only. No mount policy or allow verdict is
// wired to this fixture. Its exclusively created objects are left to the runner.
#[test]
fn native_private_mount_relationships_distinguish_ancestor_from_sibling() -> io::Result<()> {
    let user = process_user()?;
    let parent = HeldPrivateFixtureParent(create_owned_test_parent("relationship", &user)?);
    let volume = fixed_volume_guid(&parent.0)?;
    let checked_child = |name| -> io::Result<HeldDirectory> {
        let created = create_one_private_leaf(&parent, &user, name)?;
        assert_eq!(private_snapshot(&created, &user), Ok(()));
        let reopened = open_relative_existing(&parent.0, name)?;
        assert_eq!(reopened.identity, created.identity);
        assert_eq!(
            reopened.identity.volume_serial,
            parent.0.identity.volume_serial
        );
        assert_eq!(fixed_volume_guid(&reopened)?, volume);
        assert_eq!(fixed_volume_guid(&created)?, volume);
        assert_ne!(reopened.identity.file_id, [0; 16]);
        assert_ne!(reopened.identity, parent.0.identity);
        // Keep the creator's non-delete-sharing handle held through assertions.
        Ok(created)
    };
    let protected = checked_child(OsStr::new("protected-fixture"))?;
    let sibling = checked_child(OsStr::new("sibling-fixture"))?;
    assert_ne!(protected.identity, sibling.identity);
    use super::mount_evidence::{DirectoryId, Relationship, compare};

    let parse_id = |held: &HeldDirectory| -> io::Result<DirectoryId> {
        DirectoryId::from_fixed_volume(
            &fixed_volume_guid(held)?,
            held.identity.volume_serial,
            held.identity.file_id,
        )
        .ok_or_else(|| io::Error::other("incomplete directory identity evidence"))
    };
    let anchor = parse_id(&parent.0)?;
    let parent_chain = [anchor];
    let protected_chain = [anchor, parse_id(&protected)?];
    let sibling_chain = [anchor, parse_id(&sibling)?];

    // These chains were made by relative open from the same held parent.
    // Sibling disjointness is not permission to mount.
    assert_eq!(
        compare(anchor, &protected_chain, &protected_chain),
        Relationship::Same
    );
    assert_eq!(
        compare(anchor, &parent_chain, &protected_chain),
        Relationship::CandidateAncestor
    );
    assert_eq!(
        compare(anchor, &protected_chain, &parent_chain),
        Relationship::CandidateDescendant
    );
    assert_eq!(
        compare(anchor, &sibling_chain, &protected_chain),
        Relationship::Disjoint
    );
    assert_eq!(
        compare(protected_chain[1], &sibling_chain, &protected_chain),
        Relationship::Indeterminate
    );
    Ok(())
}

enum FixtureOpen {
    CreateReplacementStage,
    ReadReplacement,
    ReadRecord,
    CreateLock,
    OpenLock,
}

fn open_owned_fixture_file(
    parent: &HeldDirectory,
    user: &ProcessUser,
    name: &str,
    mode: FixtureOpen,
) -> io::Result<File> {
    use windows_sys::Wdk::Storage::FileSystem::{FILE_NON_DIRECTORY_FILE, FILE_OPEN};
    use windows_sys::Win32::Foundation::RtlNtStatusToDosError;
    use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_GENERIC_READ, FILE_SHARE_DELETE};
    use windows_sys::Win32::System::WindowsProgramming::FILE_OPENED;

    let create = matches!(
        mode,
        FixtureOpen::CreateReplacementStage | FixtureOpen::CreateLock
    );
    let replacement_stage = matches!(mode, FixtureOpen::CreateReplacementStage);
    let replacement_read = matches!(mode, FixtureOpen::ReadReplacement);
    let owner_descriptor = create
        .then(|| fixture_descriptor(user, false))
        .transpose()?;
    let mut wide = single_component(OsStr::new(name))?;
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
        SecurityDescriptor: owner_descriptor
            .as_ref()
            .map_or(null(), |item| item.0.cast()),
        SecurityQualityOfService: null(),
    };
    let delete = if replacement_stage { DELETE } else { 0 };
    let (access, disposition, expected) = if create {
        (
            FILE_GENERIC_READ | FILE_GENERIC_WRITE | delete,
            FILE_CREATE,
            FILE_CREATED,
        )
    } else {
        (FILE_GENERIC_READ, FILE_OPEN, FILE_OPENED)
    };
    let mut handle = null_mut();
    let mut receipt = IO_STATUS_BLOCK::default();
    // SAFETY: this ordinary parent, counted name, optional explicit
    // descriptor and writable outputs live across the synchronous call.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            access | READ_CONTROL | SYNCHRONIZE,
            &attributes,
            &mut receipt,
            null(),
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_READ
                | FILE_SHARE_WRITE
                | if replacement_read {
                    FILE_SHARE_DELETE
                } else {
                    0
                },
            disposition,
            FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            null(),
            0,
        )
    };
    if status < 0 {
        // SAFETY: value-only NTSTATUS conversion.
        return Err(io::Error::from_raw_os_error(unsafe {
            RtlNtStatusToDosError(status) as i32
        }));
    }
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::other("fixture file has no handle"));
    }
    // SAFETY: the native call transferred this live handle.
    let file = unsafe { File::from_raw_handle(handle) };
    if status != STATUS_SUCCESS || receipt.Information != expected as usize {
        return Err(io::Error::other("fixture file disposition unverified"));
    }
    use std::os::windows::fs::MetadataExt as _;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    };
    if file.metadata()?.file_attributes()
        & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)
        != 0
    {
        return Err(io::Error::other("fixture file is not ordinary"));
    }
    assert_eq!(private_file_snapshot(&file, user), Ok(()));
    Ok(file)
}

fn fixture_file_identity(parent: &HeldDirectory, file: &File) -> io::Result<[u8; 16]> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ID_INFO, FileIdInfo, GetFileInformationByHandleEx,
    };

    let mut info = FILE_ID_INFO::default();
    // SAFETY: live handle and correctly aligned, sized output.
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileIdInfo,
            (&mut info as *mut FILE_ID_INFO).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    assert_eq!(info.VolumeSerialNumber, parent.identity.volume_serial);
    assert_ne!(info.FileId.Identifier, [0; 16]);
    Ok(info.FileId.Identifier)
}

// Diagnostic fixture only: fixed relative leaf names, no production path,
// retries, enumeration or cleanup. The CI runner owns artifact reclamation.
#[test]
fn native_private_state_replace_reports_visibility_not_crash_durability() -> io::Result<()> {
    use std::ffi::c_void;
    use windows_sys::Wdk::Storage::FileSystem::{
        FILE_RENAME_INFORMATION, FileRenameInformation, NtSetInformationFile,
    };
    use windows_sys::Win32::Foundation::{HANDLE, NTSTATUS, STATUS_UNSUCCESSFUL};

    let user = process_user()?;
    let parent = create_owned_test_parent("state-replace", &user)?;
    // Acknowledgement of a preflight flush is not evidence of crash recovery.
    parent.handle.sync_all().inspect_err(|_| {
        println!("VMCRATE_PRIVATE_STATE_REPLACE directory_flush_preflight=failed power_loss=unproven production=disabled");
    })?;

    let open = |name: &str, create| {
        open_owned_fixture_file(
            &parent,
            &user,
            name,
            if create {
                FixtureOpen::CreateReplacementStage
            } else {
                FixtureOpen::ReadReplacement
            },
        )
    };
    let create = |name: &str, payload: &[u8]| -> io::Result<File> {
        let mut file = open(name, true)?;
        file.write_all(payload)?;
        file.sync_all()?;
        Ok(file)
    };
    let identity = |file: &File| fixture_file_identity(&parent, file);

    let old_file = create("published-state", b"old")?;
    let old_id = identity(&old_file)?;
    drop(old_file);
    let staged = create("staged-state", b"new")?;
    let staged_id = identity(&staged)?;
    assert_ne!(staged_id, old_id);

    // Native FileRenameInformation permits a single basename with a null
    // RootDirectory: same parent as this held source, not process cwd.
    // Microsoft ntifs.h FILE_RENAME_INFORMATION and NtSetInformationFile.
    #[repr(C)]
    struct FixtureRename {
        replace: u32,
        root: HANDLE,
        name_bytes: u32,
        name: [u16; 32],
    }
    const {
        assert!(align_of::<FixtureRename>() == align_of::<FILE_RENAME_INFORMATION>());
        assert!(
            offset_of!(FixtureRename, replace) == offset_of!(FILE_RENAME_INFORMATION, Anonymous)
        );
        assert!(offset_of!(FixtureRename, name) == offset_of!(FILE_RENAME_INFORMATION, FileName));
        assert!(
            offset_of!(FixtureRename, root) == offset_of!(FILE_RENAME_INFORMATION, RootDirectory)
        );
        assert!(
            offset_of!(FixtureRename, name_bytes)
                == offset_of!(FILE_RENAME_INFORMATION, FileNameLength)
        );
    }
    let rename = |replace: bool| -> io::Result<NTSTATUS> {
        let mut info = FixtureRename {
            // This is the legacy BOOLEAN and zero padding on Windows LE,
            // not the FileRenameInformationEx flags interface.
            replace: u32::from(replace),
            root: null_mut(),
            name_bytes: 0,
            name: [0; 32],
        };
        let name = single_component(OsStr::new("published-state"))?;
        if name.len() >= info.name.len() {
            return Err(io::Error::other("fixture rename basename is overlong"));
        }
        info.name[..name.len()].copy_from_slice(&name);
        // Counted UTF-16 without NUL; backing storage includes a trailing
        // zero and at least sizeof(FILE_RENAME_INFORMATION) + name bytes.
        info.name_bytes = (name.len() * size_of::<u16>()) as u32;
        let size = size_of::<FILE_RENAME_INFORMATION>() + info.name_bytes as usize;
        if size > size_of::<FixtureRename>() {
            return Err(io::Error::other("fixture rename buffer is undersized"));
        }
        let mut completion = IO_STATUS_BLOCK::default();
        completion.Anonymous.Status = STATUS_UNSUCCESSFUL;
        // SAFETY: the file was opened with DELETE and SYNCHRONIZE plus
        // FILE_SYNCHRONOUS_IO_NONALERT, so completion is synchronous. Both
        // aligned buffers outlive the call; the named entry is a fixed
        // validated single component of the held source's private parent.
        let status = unsafe {
            NtSetInformationFile(
                staged.as_raw_handle(),
                &mut completion,
                (&info as *const FixtureRename).cast::<c_void>(),
                size as u32,
                FileRenameInformation,
            )
        };
        if status == STATUS_SUCCESS {
            // SAFETY: synchronous completion of this syscall initializes
            // the Status field; this is not a completion-port pointer.
            let completed_status = unsafe { completion.Anonymous.Status };
            if completed_status != STATUS_SUCCESS {
                return Err(io::Error::other(format!(
                    "fixture rename returned success with completion 0x{:08X}",
                    completed_status as u32
                )));
            }
        }
        Ok(status)
    };
    let read_state = |name: &str| -> io::Result<([u8; 16], [u8; 3])> {
        let mut file = open(name, false)?;
        let mut data = [0; 3];
        file.read_exact(&mut data)?;
        assert_eq!(file.read(&mut [0])?, 0);
        Ok((identity(&file)?, data))
    };
    // Only a definitive collision plus independent evidence that *both*
    // names still resolve to the expected objects permits the one replace.
    let status = rename(false)?;
    if status != STATUS_OBJECT_NAME_COLLISION {
        return Err(io::Error::other(format!(
            "fixture no-replace did not report NT name collision: 0x{:08X}",
            status as u32
        )));
    }
    assert_eq!(read_state("published-state")?, (old_id, *b"old"));
    assert_eq!(read_state("staged-state")?, (staged_id, *b"new"));
    assert_eq!(identity(&staged)?, staged_id);
    let status = rename(true)?;
    if status != STATUS_SUCCESS {
        return Err(io::Error::other(format!(
            "fixture deliberate replace not confirmed: 0x{:08X}",
            status as u32
        )));
    }
    staged.sync_all()?;
    parent.handle.sync_all()?;
    drop(staged);
    assert_eq!(read_state("published-state")?, (staged_id, *b"new"));
    assert!(matches!(open("staged-state", false),
        Err(error) if error.kind() == io::ErrorKind::NotFound));

    println!(
        "VMCRATE_PRIVATE_STATE_REPLACE owner_dacl=ok file_sync=ok replacement_visibility=ok directory_flush=acknowledged power_loss=unproven production=disabled"
    );
    Ok(())
}

/// Diagnostic-only: independently opened handles, one fixed byte range, no
/// writes, maps, waiting retries, credential paths or recovery claims.
#[test]
fn native_private_lock_reports_conflict_and_explicit_handoff() -> io::Result<()> {
    use windows_sys::Win32::Foundation::ERROR_LOCK_VIOLATION;
    use windows_sys::Win32::Storage::FileSystem::{
        LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx, UnlockFileEx,
    };
    use windows_sys::Win32::System::IO::OVERLAPPED;

    let user = process_user()?;
    let parent = create_owned_test_parent("state-lock", &user)?;
    let first = open_owned_fixture_file(&parent, &user, "one-lock", FixtureOpen::CreateLock)?;
    let second = open_owned_fixture_file(&parent, &user, "one-lock", FixtureOpen::OpenLock)?;
    let expected = fixture_file_identity(&parent, &first)?;
    let recheck = || -> io::Result<()> {
        assert_eq!(private_snapshot(&parent, &user), Ok(()));
        assert_eq!(fixture_file_identity(&parent, &first)?, expected);
        assert_eq!(fixture_file_identity(&parent, &second)?, expected);
        assert_eq!(private_file_snapshot(&first, &user), Ok(()));
        assert_eq!(private_file_snapshot(&second, &user), Ok(()));
        Ok(())
    };
    let acquire = |file: &File| -> io::Result<()> {
        let mut range = OVERLAPPED::default(); // offset zero, no event
        // SAFETY: file is the checked held synchronous NTFS handle, and
        // FAIL_IMMEDIATELY forbids waiting for a conflicting lock. The
        // call uses one byte at offset zero; Win32 permits locking past EOF.
        let result = unsafe {
            LockFileEx(
                file.as_raw_handle(),
                LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                0,
                1,
                0,
                &mut range,
            )
        };
        if result == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    };
    let release = |file: &File| -> io::Result<()> {
        let mut range = OVERLAPPED::default();
        // SAFETY: held synchronous handle; same exact offset and length as
        // the successful lock on this handle, zero reserved field.
        let result = unsafe { UnlockFileEx(file.as_raw_handle(), 0, 1, 0, &mut range) };
        if result == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    };

    recheck()?;
    acquire(&first)?;
    match acquire(&second) {
        Err(error) if error.raw_os_error() == Some(ERROR_LOCK_VIOLATION as i32) => {}
        Err(error) => {
            return Err(io::Error::other(format!(
                "private fixture conflict not confirmed: {error}"
            )));
        }
        Ok(()) => {
            return Err(io::Error::other(
                "independent fixture handle overlapped exclusive lock",
            ));
        }
    }
    recheck()?;
    release(&first)?;
    recheck()?;
    acquire(&second)?;
    recheck()?;
    release(&second)?;
    println!(
        "VMCRATE_PRIVATE_LOCK owner_dacl=ok same_file_id=ok conflict=ERROR_LOCK_VIOLATION handoff=ok crash_recovery=unproven production=disabled"
    );
    Ok(())
}
