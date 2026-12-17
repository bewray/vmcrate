//! Explicit verified logs-only child preparation. No ordinary state startup.

use super::*;

#[path = "file_evidence.rs"]
pub(super) mod file_evidence;
#[path = "prepare_record.rs"]
mod prepare_record;

#[cfg(test)]
#[path = "private_append.rs"]
mod private_append;
#[cfg(test)]
#[path = "private_file.rs"]
mod private_file;
#[cfg(test)]
#[path = "vault_dpapi.rs"]
mod vault_dpapi;
use std::ffi::c_void;
use windows_sys::Wdk::Storage::FileSystem::FILE_CREATE;
use windows_sys::Win32::Foundation::{LocalFree, STATUS_OBJECT_NAME_COLLISION};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_ATTRIBUTE_NORMAL,
};
use windows_sys::Win32::System::WindowsProgramming::FILE_CREATED;

struct ChildName(OrdinaryChild);

impl ChildName {
    fn parse(name: &str) -> io::Result<Self> {
        let bytes = name.as_bytes();
        let ordinal_device =
            bytes.len() == 4 && matches!(&bytes[..3], b"com" | b"lpt") && bytes[3].is_ascii_digit();
        if !(1..=64).contains(&bytes.len())
            || !bytes[0].is_ascii_alphanumeric()
            || !bytes
                .iter()
                .all(|&b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
            || matches!(name, "con" | "aux" | "nul" | "prn")
            || ordinal_device
        {
            return Err(unsupported("expected one fixed private child name"));
        }
        Ok(Self(OrdinaryChild(name.encode_utf16().collect())))
    }
}

struct LocalAllocation(*mut c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        // SAFETY: all instances own LocalAlloc outputs transferred by Win32.
        unsafe { LocalFree(self.0) };
    }
}

fn owner_text(user: &ProcessUser) -> io::Result<String> {
    let mut raw = null_mut();
    // SAFETY: the process token SID has validated bounds, and raw is writable.
    if unsafe { ConvertSidToStringSidW(user.sid, &mut raw) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if raw.is_null() {
        return Err(io::Error::other("missing process SID encoding"));
    }
    let _allocation = LocalAllocation(raw.cast());
    if !raw.is_aligned() {
        return Err(io::Error::other("unaligned process SID encoding"));
    }
    let mut encoded = String::new();
    for index in 0..184 {
        // SAFETY: success returns an aligned, NUL-terminated allocation.
        // Successive reads stop at the first terminator and have a fixed cap.
        let unit = unsafe { *raw.add(index) };
        if unit == 0 {
            return if encoded.starts_with("S-1-") {
                Ok(encoded)
            } else {
                Err(io::Error::other("invalid process SID prefix"))
            };
        }
        let byte =
            u8::try_from(unit).map_err(|_| io::Error::other("invalid process SID encoding"))?;
        if !matches!(byte, b'S' | b'-' | b'0'..=b'9') {
            return Err(io::Error::other("invalid process SID encoding"));
        }
        encoded.push(char::from(byte));
    }
    Err(io::Error::other("overlong process SID encoding"))
}

struct SecurityDescriptor {
    allocation: LocalAllocation,
    len: usize,
}

impl SecurityDescriptor {
    fn from_sddl(sddl: &str) -> io::Result<Self> {
        let input: Vec<_> = sddl.encode_utf16().chain([0]).collect();
        let mut raw = null_mut();
        let mut bytes = 0;
        // SAFETY: input and output slots are live and writable as required.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                input.as_ptr(),
                SDDL_REVISION_1,
                &mut raw,
                &mut bytes,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if raw.is_null() {
            return Err(io::Error::other("missing new child descriptor"));
        }
        let allocation = LocalAllocation(raw);
        let len = bytes as usize;
        if !(size_of::<SECURITY_DESCRIPTOR_RELATIVE>()..=DESCRIPTOR_LIMIT).contains(&len) {
            return Err(io::Error::other("invalid new child descriptor size"));
        }
        Ok(Self { allocation, len })
    }

    fn bytes(&self) -> &[u8] {
        // SAFETY: the successful converter returned len bytes in this live allocation.
        unsafe { std::slice::from_raw_parts(self.allocation.0.cast(), self.len) }
    }
}

fn owner_only_descriptor(user: &ProcessUser) -> io::Result<SecurityDescriptor> {
    let owner = owner_text(user)?;
    let descriptor = SecurityDescriptor::from_sddl(&format!("O:{owner}D:P(A;;FA;;;{owner})"))?;
    verify_private_descriptor(descriptor.bytes(), user)
        .map_err(|_| unsupported("refusing unverified new child descriptor"))?;
    Ok(descriptor)
}

#[derive(Debug)]
enum CreateRefusal {
    BeforeRequest(io::Error),
    AlreadyExists,
    UnverifiedAfterRequest(io::Error),
}

impl std::fmt::Display for CreateRefusal {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BeforeRequest(error) => write!(out, "no child create issued: {error}"),
            Self::AlreadyExists => out.write_str("directory collision; no reopen"),
            Self::UnverifiedAfterRequest(error) => write!(
                out,
                "child create outcome unverified; preserve any artifact for reconciliation: {error}"
            ),
        }
    }
}

impl std::error::Error for CreateRefusal {}

struct PrivateParentForCreate {
    checked: VerifiedPrivateDirectory,
}

struct HeldPrivateChild<'parent> {
    directory: HeldDirectory,
    _parent: &'parent PrivateParentForCreate,
}

#[derive(Debug, PartialEq, Eq)]
enum LogOrigin {
    Existing,
    Created,
}

struct PrivateLogsDirectory<'state> {
    child: HeldPrivateChild<'state>,
    origin: LogOrigin,
}

/// A denied lookup or an unverified existing target is not an invitation
/// to write. The create closure runs only on exact absence of the leaf.
fn open_or_create<T>(
    open: impl FnOnce() -> io::Result<Option<T>>,
    create: impl FnOnce() -> Result<T, CreateRefusal>,
) -> Result<(T, LogOrigin), CreateRefusal> {
    match open().map_err(CreateRefusal::BeforeRequest)? {
        Some(verified) => Ok((verified, LogOrigin::Existing)),
        None => create().map(|directory| (directory, LogOrigin::Created)),
    }
}

#[derive(Clone, Copy)]
enum LogsAccess {
    Evidence,
    CreateRecord,
}

impl LogsAccess {
    fn extra(self) -> u32 {
        match self {
            Self::Evidence => 0,
            Self::CreateRecord => FILE_ADD_FILE,
        }
    }
}

pub(super) fn prepare_logs(path: &Path, record: bool) -> StatePreparation {
    let Ok(parent) = PrivateParentForCreate::open(path) else {
        return StatePreparation::Refused;
    };
    let access = if record {
        LogsAccess::CreateRecord
    } else {
        LogsAccess::Evidence
    };
    match parent.open_or_create_logs_with(access) {
        Ok(prepared) if record => StatePreparation::Record {
            logs_created: prepared.origin == LogOrigin::Created,
            outcome: prepare_record::create(&prepared),
        },
        Ok(prepared) => {
            // Keep the checked child borrowed from the held root throughout
            // this result. Do not hand either handle to a caller.
            let _held_directory = &prepared.child.directory;
            match prepared.origin {
                LogOrigin::Existing => StatePreparation::Existing,
                LogOrigin::Created => StatePreparation::Created,
            }
        }
        Err(CreateRefusal::BeforeRequest(_)) => StatePreparation::Refused,
        Err(CreateRefusal::AlreadyExists) => StatePreparation::Collision,
        Err(CreateRefusal::UnverifiedAfterRequest(_)) => StatePreparation::Unverified,
    }
}

impl PrivateParentForCreate {
    fn open(path: &Path) -> io::Result<Self> {
        let path = parse_explicit_dos(path)?;
        if path.children.is_empty() {
            return Err(unsupported("the volume itself cannot be a create parent"));
        }
        let walk = HeldWalk::open_with_leaf_access(path, READ_CONTROL | FILE_ADD_SUBDIRECTORY)?;
        let checked = VerifiedPrivateDirectory::verify(walk).map_err(|_| {
            unsupported("create parent is not an exact protected owner-only directory")
        })?;
        Ok(Self { checked })
    }

    fn parent_still_private(&self, user: &ProcessUser) -> io::Result<&HeldDirectory> {
        verify_private_parent(&self.checked, user)
    }

    /// Fixed application log child of an already private state root.
    /// The returned evidence borrows that root, not its path spelling.
    #[cfg(test)]
    fn open_or_create_logs(&self) -> Result<PrivateLogsDirectory<'_>, CreateRefusal> {
        self.open_or_create_logs_with(LogsAccess::Evidence)
    }

    fn open_or_create_logs_with(
        &self,
        access: LogsAccess,
    ) -> Result<PrivateLogsDirectory<'_>, CreateRefusal> {
        let name = ChildName::parse("logs").map_err(CreateRefusal::BeforeRequest)?;
        let (child, origin) = self.open_private_child_or_create(&name, access)?;
        Ok(PrivateLogsDirectory { child, origin })
    }

    fn open_private_child_or_create(
        &self,
        name: &ChildName,
        access: LogsAccess,
    ) -> Result<(HeldPrivateChild<'_>, LogOrigin), CreateRefusal> {
        let user = process_user().map_err(CreateRefusal::BeforeRequest)?;
        open_or_create(
            || {
                let parent = self.parent_still_private(&user)?;
                let existing = open_directory_observed(
                    DirectoryName::Child {
                        parent,
                        name: &name.0,
                    },
                    READ_CONTROL | access.extra(),
                )?;
                existing
                    .map(|child| self.prove_child(name, child, &user))
                    .transpose()
            },
            || self.create_child(name, access),
        )
    }

    fn create_child(
        &self,
        name: &ChildName,
        access: LogsAccess,
    ) -> Result<HeldPrivateChild<'_>, CreateRefusal> {
        let user = process_user().map_err(CreateRefusal::BeforeRequest)?;
        let descriptor = owner_only_descriptor(&user).map_err(CreateRefusal::BeforeRequest)?;
        let parent = self
            .parent_still_private(&user)
            .map_err(CreateRefusal::BeforeRequest)?;
        let child = create_relative(parent, name, &descriptor, access)?;
        self.prove_child(name, child, &user)
            .map_err(CreateRefusal::UnverifiedAfterRequest)
    }

    fn prove_child(
        &self,
        name: &ChildName,
        directory: HeldDirectory,
        user: &ProcessUser,
    ) -> io::Result<HeldPrivateChild<'_>> {
        self.check_child(name, &directory, user)?;
        Ok(HeldPrivateChild {
            directory,
            _parent: self,
        })
    }

    fn check_child(
        &self,
        name: &ChildName,
        directory: &HeldDirectory,
        user: &ProcessUser,
    ) -> io::Result<()> {
        let parent = self.parent_still_private(user)?;
        let walk = &self.checked.walk;
        let root_guid = held_name(&walk.directories[0], VOLUME_NAME_GUID)?;
        let mut expected = held_name(parent, VOLUME_NAME_NT)?;
        expected.push(u16::from(b'\\'));
        expected.extend_from_slice(&name.0.0);
        if directory.identity.volume_serial != parent.identity.volume_serial
            || walk
                .directories
                .iter()
                .any(|dir| dir.identity == directory.identity)
            || held_name(directory, VOLUME_NAME_NT)? != expected
            || volume_guid_prefix(&held_name(directory, VOLUME_NAME_GUID)?)? != root_guid
            || private_snapshot(directory, user).is_err()
            || !is_ordinary_directory(&directory.handle)?
            || directory_identity(&directory.handle)? != directory.identity
        {
            return Err(unsupported(
                "child's exact owner, location or identity was not proved",
            ));
        }
        self.parent_still_private(user)?;
        Ok(())
    }
}

pub(super) fn verify_private_parent<'state>(
    checked: &'state VerifiedPrivateDirectory,
    user: &ProcessUser,
) -> io::Result<&'state HeldDirectory> {
    let walk = &checked.walk;
    let parent = walk
        .directories
        .last()
        .ok_or_else(|| unsupported("missing held parent"))?;
    if !walk.still_direct()
        || !walk.directories.iter().all(|dir| {
            is_ordinary_directory(&dir.handle).unwrap_or(false)
                && directory_identity(&dir.handle).is_ok_and(|id| id == dir.identity)
        })
        || private_snapshot(parent, user).is_err()
    {
        return Err(unsupported("unverified held private parent"));
    }
    Ok(parent)
}

/// No delete, overwrite, path fallback or OPEN_IF. The caller must not
/// assume a failed proof means no artifact was created.
fn create_relative(
    parent: &HeldDirectory,
    name: &ChildName,
    descriptor: &SecurityDescriptor,
    access: LogsAccess,
) -> Result<HeldDirectory, CreateRefusal> {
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
    // SAFETY: the counted name and owner/DACL descriptor remain allocated.
    // The returned handle and I/O status have writable slots. This is an
    // exclusive relative create; only this fixed logs leaf can request file creation access.
    let status = unsafe {
        NtCreateFile(
            &mut raw,
            FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE | access.extra(),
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
            "no child handle",
        )));
    }
    // SAFETY: a nonnegative status returned a live handle to close, even if
    // proof must refuse the outcome below.
    let created = unsafe { File::from_raw_handle(raw) };
    if status != STATUS_SUCCESS || info.Information != FILE_CREATED as usize {
        return Err(CreateRefusal::UnverifiedAfterRequest(io::Error::other(
            "no exact FILE_CREATED receipt",
        )));
    }
    ordinary_ntfs_directory_handle(created).map_err(CreateRefusal::UnverifiedAfterRequest)
}

#[test]
fn log_create_is_only_selected_on_exact_absence_and_never_retries() {
    use std::cell::Cell;

    let calls = Cell::new(0);
    let no_create = || {
        calls.set(calls.get() + 1);
        Ok(9)
    };
    assert_eq!(
        open_or_create(|| Ok(Some(7)), no_create).unwrap(),
        (7, LogOrigin::Existing)
    );
    assert!(matches!(
        open_or_create(
            || Err(io::Error::new(io::ErrorKind::PermissionDenied, "denied")),
            no_create
        ),
        Err(CreateRefusal::BeforeRequest(_))
    ));
    // Even a later metadata query reporting NotFound is not exact absence.
    assert!(matches!(
        open_or_create(
            || Err(io::Error::new(
                io::ErrorKind::NotFound,
                "metadata unavailable"
            )),
            no_create
        ),
        Err(CreateRefusal::BeforeRequest(_))
    ));
    assert_eq!(calls.get(), 0);
    assert_eq!(
        open_or_create(|| Ok(None), no_create).unwrap(),
        (9, LogOrigin::Created)
    );
    assert!(matches!(
        open_or_create::<()>(
            || Ok(None),
            || {
                calls.set(calls.get() + 1);
                Err(CreateRefusal::AlreadyExists)
            }
        ),
        Err(CreateRefusal::AlreadyExists)
    ));
    assert_eq!(calls.get(), 2);
}

#[test]
fn private_child_names_reject_aliases_before_io() {
    assert!(ChildName::parse("leaf-01_new").is_ok());
    for name in [
        "", "NUL", "con", "com0", "lpt9", "aux", ".", "..", "p.", "p ", "p:alt", "-p", "p/q",
        r"p\q",
    ] {
        assert!(ChildName::parse(name).is_err(), "{name:?}");
    }
    assert!(ChildName::parse(&"a".repeat(65)).is_err());
}

#[test]
fn native_private_child_creation_is_exclusive_and_never_adopts_unknown_evidence()
-> Result<(), Box<dyn std::error::Error>> {
    if private_append::process_fixture::is_child() {
        return private_append::process_fixture::run_child().map_err(Into::into);
    }
    // Opt in through the existing disposable Windows diagnostics runner
    // namespace. No app state, user paths, recursion or automatic cleanup.
    let scratch =
        std::env::var_os("RUNNER_TEMP").ok_or_else(|| unsupported("runner scratch required"))?;
    let scratch = Path::new(&scratch);
    let path = parse_explicit_dos(scratch)?;
    if path.children.is_empty() {
        return Err(unsupported("runner scratch cannot be a volume root").into());
    }
    let anchor = HeldWalk::open_with_leaf_access(path, READ_CONTROL | FILE_ADD_SUBDIRECTORY)?;
    let anchor_dir = anchor
        .directories
        .last()
        .ok_or_else(|| unsupported("missing runner scratch handle"))?;
    let user = process_user()?;
    let run = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let parent_name = format!("vmcrate-private-child-{}-{run}", std::process::id());
    let owned_descriptor = owner_only_descriptor(&user)?;
    let fixture = create_relative(
        anchor_dir,
        &ChildName::parse(&parent_name)?,
        &owned_descriptor,
        LogsAccess::Evidence,
    )?;
    let fixture_path = scratch.join(parent_name);
    let parent = PrivateParentForCreate::open(&fixture_path)?;
    assert_eq!(
        parent.parent_still_private(&user)?.identity,
        fixture.identity
    );
    verify_recorded_run_fixture(&fixture_path, &parent)?;

    let first = parent.open_or_create_logs()?;
    assert_eq!(first.origin, LogOrigin::Created);
    let reopened = parent.open_or_create_logs()?;
    assert_eq!(reopened.origin, LogOrigin::Existing);
    assert_eq!(
        reopened.child.directory.identity,
        first.child.directory.identity
    );
    private_file::verify_native_file_fixture(
        &fixture_path.join("logs"),
        &first.child.directory.identity,
        &first,
    )?;
    private_append::process_fixture::verify_parent(&fixture_path, &first)?;

    let child_name = ChildName::parse("created-child")?;
    let child = parent.create_child(&child_name, LogsAccess::Evidence)?;
    assert!(matches!(
        parent.create_child(&child_name, LogsAccess::Evidence),
        Err(CreateRefusal::AlreadyExists)
    ));
    let same = open_directory(
        DirectoryName::Child {
            parent: &fixture,
            name: &child_name.0,
        },
        READ_CONTROL,
    )?;
    assert_eq!(same.identity, child.directory.identity);

    let shared_name = ChildName::parse("shared-parent")?;
    let owner = owner_text(&user)?;
    let shared_acl = SecurityDescriptor::from_sddl(&format!(
        "O:{owner}D:P(A;;FA;;;{owner})(A;;0x00000001;;;BU)"
    ))?;
    let shared = create_relative(
        parent.parent_still_private(&user)?,
        &shared_name,
        &shared_acl,
        LogsAccess::Evidence,
    )?;
    assert_eq!(
        private_snapshot(&shared, &user),
        Err(SnapshotError::AdditionalAccess)
    );
    assert!(PrivateParentForCreate::open(&fixture_path.join("shared-parent")).is_err());
    assert!(matches!(
        parent.open_private_child_or_create(&shared_name, LogsAccess::Evidence),
        Err(CreateRefusal::BeforeRequest(_))
    ));
    let shared_after = open_directory(
        DirectoryName::Child {
            parent: &fixture,
            name: &shared_name.0,
        },
        READ_CONTROL,
    )?;
    assert_eq!(shared_after.identity, shared.identity);
    assert_eq!(
        private_snapshot(&shared_after, &user),
        Err(SnapshotError::AdditionalAccess)
    );

    assert!(
        !fixture_path
            .join("shared-parent/created-child")
            .try_exists()
            .unwrap()
    );

    // Deliberately refuse the proof for an owned fresh scratch directory.
    // The primitive must not clean up or replace the resulting artifact.
    let proof_gap = ChildName::parse("unverified-child")?;
    let fresh = create_relative(
        parent.parent_still_private(&user)?,
        &proof_gap,
        &owned_descriptor,
        LogsAccess::Evidence,
    )?;
    let expected_volume = fresh.identity.volume_serial;
    let expected_file_id = fresh.identity.file_id;
    assert!(parent.prove_child(&child_name, fresh, &user).is_err());
    let preserved = open_directory(
        DirectoryName::Child {
            parent: &fixture,
            name: &proof_gap.0,
        },
        READ_CONTROL,
    )?;
    assert_eq!(preserved.identity.file_id, expected_file_id);
    assert_eq!(preserved.identity.volume_serial, expected_volume);
    assert!(matches!(
        parent.create_child(&proof_gap, LogsAccess::Evidence),
        Err(CreateRefusal::AlreadyExists)
    ));
    Ok(())
}

#[cfg(test)]
fn verify_recorded_run_fixture(
    root: &Path,
    parent: &PrivateParentForCreate,
) -> Result<(), Box<dyn std::error::Error>> {
    use crate::windows_private_journal::{SLOT_BYTES, encode};
    use crate::windows_run_record::{DIRECTORY, TEST_NONCE, fixture_payload, leaf_name};
    use sha2::{Digest, Sha256};

    let owner = process_user()?;
    let root_dir = parent.parent_still_private(&owner)?;
    let dir = parent.create_child(&ChildName::parse(DIRECTORY)?, LogsAccess::Evidence)?;
    let file_parent = private_file::PrivateFileParent::open(&root.join(DIRECTORY))?;
    let leaf_text = leaf_name("demo")?;
    let leaf = ChildName(OrdinaryChild(leaf_text.encode_utf16().collect()));
    let payload = fixture_payload();
    let mut bytes = encode(1, &payload).map_err(|error| io::Error::other(format!("{error:?}")))?;
    bytes.resize(2 * SLOT_BYTES, 0);
    let file = file_parent.create_and_flush(&leaf, 0o600, &bytes)?;
    let fid = file.identity.file_id;
    drop(file);
    let guid: String = String::from_utf16(&held_name(root_dir, VOLUME_NAME_GUID)?)?;
    let guid = guid
        .split_once('{')
        .and_then(|(_, tail)| tail.split_once('}'))
        .map(|(guid, _)| guid.to_ascii_lowercase())
        .ok_or_else(|| unsupported("fixture volume GUID unavailable"))?;
    let hex = |bytes: [u8; 16]| bytes.map(|b| format!("{b:02x}")).join("");
    let serial = root_dir.identity.volume_serial;
    let root_id = hex(root_dir.identity.file_id);
    let dir_id = hex(dir.directory.identity.file_id);
    let file_id = hex(fid);
    let nonce = hex(TEST_NONCE);
    let hash = Sha256::digest(&payload);
    let retained =
        format!("v1:{guid}:{serial:016x}:{root_id}:{dir_id}:{file_id}:{nonce}:1:{hash:x}");
    let project = |name, token| {
        let receipt = crate::windows_run_record::RecordedRunReceipt::parse(token)?;
        let record = recorded_run::read(root, name, &receipt)?;
        crate::commands::runs::recorded_view(&record)
    };
    let view = project("demo", &retained)?;
    assert_eq!(view["name"], "demo");
    assert_eq!(view["phase"], "stopped");
    assert!(view.get("provider_config_fingerprint").is_none());
    assert!(view.get("profile_manifest_path").is_none());
    let stale = format!("v1:{guid}:{serial:016x}:{root_id}:{dir_id}:{file_id}:{nonce}:2:{hash:x}");
    let error = project("demo", &stale).unwrap_err();
    assert!(error.to_string().contains("sequence or slot"));
    assert!(project("other", &retained).is_err());
    assert!(project("Demo", &retained).is_err());
    let mismatch = format!(
        "v1:{guid}:{serial:016x}:{root_id}:{dir_id}:{}:{nonce}:1:{hash:x}",
        "ab".repeat(16)
    );
    let err = project("demo", &mismatch).unwrap_err();
    assert!(
        err.to_string()
            .contains("does not match the retained receipt")
    );
    let held_again = open_directory(
        DirectoryName::Child {
            parent: root_dir,
            name: &OrdinaryChild(DIRECTORY.encode_utf16().collect()),
        },
        READ_CONTROL,
    )?;
    recorded_run::assert_fixture_unchanged_under_lock_test(&held_again, &leaf.0, &bytes)?;
    Ok(())
}

#[test]
fn windows_ssh_preview_reads_private_snapshots_without_writes()
-> Result<(), Box<dyn std::error::Error>> {
    // The same existing disposable native diagnostics namespace as the other
    // protected NTFS fixtures. No user profile, keys, config or guest is used.
    let scratch =
        std::env::var_os("RUNNER_TEMP").ok_or_else(|| unsupported("runner scratch required"))?;
    let scratch = Path::new(&scratch);
    let path = parse_explicit_dos(scratch)?;
    if path.children.is_empty() {
        return Err(unsupported("runner scratch cannot be a volume root").into());
    }
    let anchor = HeldWalk::open_with_leaf_access(path, READ_CONTROL | FILE_ADD_SUBDIRECTORY)?;
    let root = anchor
        .directories
        .last()
        .ok_or_else(|| unsupported("missing runner scratch handle"))?;
    let run = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let leaf = format!("vmcrate-ssh-preview-{}-{run}", std::process::id());
    let user = process_user()?;
    let descriptor = owner_only_descriptor(&user)?;
    let _fixture = create_relative(
        root,
        &ChildName::parse(&leaf)?,
        &descriptor,
        LogsAccess::Evidence,
    )?;
    let fixture_path = scratch.join(leaf);
    let fixture = PrivateParentForCreate::open(&fixture_path)?;
    let home = ChildName::parse("home")?;
    let state = ChildName::parse("state")?;
    fixture.create_child(&home, LogsAccess::Evidence)?;
    fixture.create_child(&state, LogsAccess::Evidence)?;
    let home_path = fixture_path.join("home");
    let state_path = fixture_path.join("state");
    let home = PrivateParentForCreate::open(&home_path)?;
    // Allow this single fixed fixture name without widening production generic names.
    let dot_ssh = ChildName(OrdinaryChild(".ssh".encode_utf16().collect()));
    home.create_child(&dot_ssh, LogsAccess::Evidence)?;
    let ssh_path = home_path.join(".ssh");
    let ssh_files = private_file::PrivateFileParent::open(&ssh_path)?;
    let state_files = private_file::PrivateFileParent::open(&state_path)?;

    let config_text = b"Host outside\r\n    ProxyCommand keep-private";
    let record_text = b"IP=192.0.2.2\r\nSSH_USER=operator\r\nPASSWORD=keep-record-private\r\n";
    drop(ssh_files.create_and_flush(&ChildName::parse("config")?, 0o600, config_text)?);
    let record = ChildName(OrdinaryChild("target.conf".encode_utf16().collect()));
    drop(state_files.create_and_flush(&record, 0o600, record_text)?);

    let preview = preview_ssh_config(&home_path, &state_path, "target")?;
    assert!(preview.contains("Host target\n    HostName 192.0.2.2\n    User operator"));
    assert!(preview.contains("StrictHostKeyChecking yes"));
    assert!(!preview.contains("keep-private"));
    assert!(!preview.contains("keep-record-private"));
    assert!(preview_ssh_config(&home_path, &state_path, "missing").is_err());
    assert!(preview_ssh_config(&state_path, &state_path, "target").is_err());
    assert_eq!(std::fs::read(ssh_path.join("config"))?, config_text);
    assert_eq!(std::fs::read(state_path.join("target.conf"))?, record_text);
    assert_eq!(std::fs::read_dir(&ssh_path)?.count(), 1);
    assert_eq!(std::fs::read_dir(&state_path)?.count(), 1);
    Ok(())
}
