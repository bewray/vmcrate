//! Native fixture only: a same-handle owner/DACL snapshot for an empty state
//! root. This is not authorization to access any files, existing ACLs or writes.

use super::{FixtureDir, HeldDirectory, open_checked_directory_with_access, runner_temp_anchor};
use std::ffi::c_void;
use std::io;
use std::mem::offset_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::PathBuf;
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::LocalFree;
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
    CreateDirectoryW, FILE_ALL_ACCESS, FILE_READ_ATTRIBUTES, READ_CONTROL,
};
use windows_sys::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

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

fn create_fixture_directory(
    path: PathBuf,
    user: &ProcessUser,
    shared: bool,
) -> io::Result<FixtureDir> {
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
    let _allocation = LocalAllocation(descriptor);
    if !(size_of::<SECURITY_DESCRIPTOR_RELATIVE>()..=4096).contains(&(bytes as usize)) {
        return Err(io::Error::other("invalid fixture security descriptor size"));
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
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
    let mut descriptor = null_mut();
    let mut owner = null_mut();
    let mut acl = null_mut();
    // SAFETY: same open directory handle used to obtain FILE_ID_INFO; all
    // requested output pointers are writable. Owner/DACL are descriptor slices.
    if unsafe {
        GetSecurityInfo(
            dir.handle.as_raw_handle(),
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
