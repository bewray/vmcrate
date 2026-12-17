//! Test-gated first immutable encrypted entry on a held, private NTFS vault.
//! The provisional enrollment and publication receipt are in-memory evidence,
//! not durable enrollment, rollback protection or directory-entry durability.

use super::super::file_evidence::{flush_file, regular_single_link_identity};
use super::*;
use crate::windows_vault_envelope::{bounded_envelope_size, check_payload_size};
use std::io::{Read, Seek, SeekFrom, Write};
use windows_sys::Wdk::Storage::FileSystem::FILE_NON_DIRECTORY_FILE;
use windows_sys::Win32::Foundation::STATUS_OBJECT_NAME_NOT_FOUND;
use windows_sys::Win32::Storage::FileSystem::{FILE_APPEND_DATA, FILE_GENERIC_READ};

const NAME: &str = "secret-entry.v1.bin";

#[derive(Clone, Copy, PartialEq, Eq)]
struct Generation([u8; 16]);

#[derive(Debug, Eq, PartialEq)]
enum AfterCreate {
    Disposition,
    VerifyEmpty,
    Seal,
    Write,
    Flush,
    VerifyWritten,
    ReadBack,
}

#[derive(Debug, Eq, PartialEq)]
enum EntryError {
    RefusedBeforeCreate,
    AlreadyExists,
    Unverified(AfterCreate),
    Missing,
    ReopenUnverified,
}

impl std::fmt::Display for EntryError {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Only closed diagnostics; never an OS error, path, ID or payload.
        write!(out, "private encrypted entry: {self:?}")
    }
}

impl std::error::Error for EntryError {}

struct Enrollment<'root> {
    vault: HeldVaultContext<'root>,
    generation: Generation,
    directory: DirectoryIdentity,
}

struct Receipt {
    generation: Generation,
    directory: DirectoryIdentity,
    slot: [u8; 16],
    file: DirectoryIdentity,
    bytes: u64,
}

fn copy_id(id: &DirectoryIdentity) -> DirectoryIdentity {
    DirectoryIdentity {
        file_id: id.file_id,
        volume_serial: id.volume_serial,
    }
}

impl<'root> Enrollment<'root> {
    fn pinned_for_native_fixture(
        root: &'root VerifiedPrivateDirectory,
        generation: Generation,
        slot: [u8; 16],
    ) -> Result<Self, EntryError> {
        if generation.0 == [0; 16] || slot == [0; 16] {
            return Err(EntryError::RefusedBeforeCreate);
        }
        let owner = process_user().map_err(|_| EntryError::RefusedBeforeCreate)?;
        let directory =
            verify_private_parent(root, &owner).map_err(|_| EntryError::RefusedBeforeCreate)?;
        let vault = HeldVaultContext { root, slot };
        vault
            .binding(SealDomain::Primitive)
            .map_err(|_| EntryError::RefusedBeforeCreate)?;
        Ok(Self {
            vault,
            generation,
            directory: copy_id(&directory.identity),
        })
    }

    fn parent(&self, owner: &ProcessUser) -> io::Result<&HeldDirectory> {
        let directory = verify_private_parent(self.vault.root, owner)?;
        if directory.identity != self.directory {
            return Err(unsupported("vault directory identity changed"));
        }
        Ok(directory)
    }

    fn domain(&self, file: &DirectoryIdentity) -> SealDomain {
        SealDomain::ImmutableEntry {
            generation: self.generation.0,
            file_id: file.file_id,
        }
    }

    /// The caller explicitly names the expected pinned generation, and
    /// FILE_CREATE establishes the only allowed preimage: a missing leaf.
    fn publish(&self, expected: Generation, plaintext: &[u8]) -> Result<Receipt, EntryError> {
        if expected != self.generation || check_payload_size(plaintext.len()).is_err() {
            return Err(EntryError::RefusedBeforeCreate);
        }
        let owner = process_user().map_err(|_| EntryError::RefusedBeforeCreate)?;
        self.vault
            .binding(SealDomain::Primitive)
            .map_err(|_| EntryError::RefusedBeforeCreate)?;
        let acl = owner_only_descriptor(&owner).map_err(|_| EntryError::RefusedBeforeCreate)?;
        let directory = self
            .parent(&owner)
            .map_err(|_| EntryError::RefusedBeforeCreate)?;
        let mut file = acquire_entry(directory, Acquisition::Create(&acl))?;
        let file_id = self
            .prove(&file, &owner, 0)
            .map_err(|_| EntryError::Unverified(AfterCreate::VerifyEmpty))?;

        // Exact returned FileId is part of both encrypted framing and the
        // DPAPI additional entropy. Only ciphertext goes to the held file.
        let sealed = self
            .vault
            .seal_for(plaintext, self.domain(&file_id))
            .map_err(|_| EntryError::Unverified(AfterCreate::Seal))?;
        if !self.prove(&file, &owner, 0).is_ok_and(|id| id == file_id) {
            return Err(EntryError::Unverified(AfterCreate::VerifyEmpty));
        }
        if !file.write(&sealed).is_ok_and(|n| n == sealed.len()) {
            return Err(EntryError::Unverified(AfterCreate::Write));
        }
        flush_file(&file).map_err(|_| EntryError::Unverified(AfterCreate::Flush))?;
        let length = sealed.len() as u64;
        if !self
            .prove(&file, &owner, length)
            .is_ok_and(|id| id == file_id)
        {
            return Err(EntryError::Unverified(AfterCreate::VerifyWritten));
        }
        let reread = read_envelope(&mut file, length)
            .map_err(|_| EntryError::Unverified(AfterCreate::ReadBack))?;
        if reread != sealed {
            return Err(EntryError::Unverified(AfterCreate::ReadBack));
        }
        if !self
            .prove(&file, &owner, length)
            .is_ok_and(|id| id == file_id)
        {
            return Err(EntryError::Unverified(AfterCreate::VerifyWritten));
        }
        Ok(Receipt {
            generation: expected,
            directory: copy_id(&self.directory),
            slot: self.vault.slot,
            file: file_id,
            bytes: length,
        })
    }

    /// Read only a previously identified immutable entry, never adopt a
    /// file by name just because its ciphertext parses or decrypts.
    fn reopen(&self, expected: Generation, receipt: &Receipt) -> Result<WipedBytes, EntryError> {
        if expected != self.generation
            || receipt.generation != expected
            || receipt.directory != self.directory
            || receipt.slot != self.vault.slot
            || !bounded_envelope_size(receipt.bytes)
        {
            return Err(EntryError::ReopenUnverified);
        }
        let owner = process_user().map_err(|_| EntryError::ReopenUnverified)?;
        self.vault
            .binding(self.domain(&receipt.file))
            .map_err(|_| EntryError::ReopenUnverified)?;
        let directory = self
            .parent(&owner)
            .map_err(|_| EntryError::ReopenUnverified)?;
        let mut file = acquire_entry(directory, Acquisition::Read)?;
        if !self
            .prove(&file, &owner, receipt.bytes)
            .is_ok_and(|id| id == receipt.file)
        {
            return Err(EntryError::ReopenUnverified);
        }
        let envelope =
            read_envelope(&mut file, receipt.bytes).map_err(|_| EntryError::ReopenUnverified)?;
        let plain = self
            .vault
            .unseal_for(&envelope, self.domain(&receipt.file))
            .map_err(|_| EntryError::ReopenUnverified)?;
        if !self
            .prove(&file, &owner, receipt.bytes)
            .is_ok_and(|id| id == receipt.file)
        {
            return Err(EntryError::ReopenUnverified);
        }
        Ok(plain)
    }

    fn prove(
        &self,
        file: &File,
        owner: &ProcessUser,
        length: u64,
    ) -> io::Result<DirectoryIdentity> {
        let root = self.parent(owner)?;
        let mut name = held_name(root, VOLUME_NAME_NT)?;
        name.push(u16::from(b'\\'));
        name.extend(NAME.encode_utf16());
        let id = regular_single_link_identity(file, length)?;
        if id.volume_serial != root.identity.volume_serial
            || self
                .vault
                .root
                .walk
                .directories
                .iter()
                .any(|ancestor| ancestor.identity == id)
            || held_file_name(file, VOLUME_NAME_NT)? != name
            || volume_guid_prefix(&held_file_name(file, VOLUME_NAME_GUID)?)?
                != volume_guid_prefix(&held_name(root, VOLUME_NAME_GUID)?)?
            || private_file_snapshot(file, owner).is_err()
            || regular_single_link_identity(file, length)? != id
        {
            return Err(unsupported(
                "encrypted entry identity or privacy unverified",
            ));
        }
        self.parent(owner)?;
        Ok(id)
    }
}

fn read_envelope(file: &mut File, bytes: u64) -> io::Result<Vec<u8>> {
    if !bounded_envelope_size(bytes) {
        return Err(unsupported("encrypted entry exceeds framing limits"));
    }
    let mut buffer = vec![0; bytes as usize];
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut buffer)?;
    let mut end = [0];
    if file.read(&mut end)? != 0 || ciphertext(&buffer).is_err() {
        return Err(unsupported("encrypted entry framing not exact"));
    }
    Ok(buffer)
}

#[derive(Clone, Copy)]
enum Acquisition<'descriptor> {
    Create(&'descriptor SecurityDescriptor),
    Read,
}

fn acquire_entry(root: &HeldDirectory, operation: Acquisition<'_>) -> Result<File, EntryError> {
    let (access, create, disposition, expected, descriptor, failure) = match operation {
        Acquisition::Create(acl) => (
            FILE_APPEND_DATA | FILE_GENERIC_READ,
            true,
            FILE_CREATE,
            FILE_CREATED,
            acl.allocation.0.cast_const().cast(),
            EntryError::Unverified(AfterCreate::Disposition),
        ),
        Acquisition::Read => (
            FILE_GENERIC_READ,
            false,
            FILE_OPEN,
            FILE_OPENED,
            null(),
            EntryError::ReopenUnverified,
        ),
    };
    let mut wide: Vec<_> = NAME.encode_utf16().collect();
    let len = (wide.len() * size_of::<u16>()) as u16;
    let name = UNICODE_STRING {
        Length: len,
        MaximumLength: len,
        Buffer: wide.as_mut_ptr(),
    };
    let attrs = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: root.handle.as_raw_handle(),
        ObjectName: &name,
        Attributes: OBJ_DONT_REPARSE,
        SecurityDescriptor: descriptor,
        SecurityQualityOfService: null(),
    };
    let mut raw = null_mut();
    let mut io = IO_STATUS_BLOCK::default();
    // SAFETY: held verified directory, fixed one-component name, optional
    // owned ACL, and aligned output slots remain live through the call.
    // ShareAccess=0 excludes others for both same-handle evidence sequences.
    // FILE_CREATE and FILE_OPEN are separate; neither mode falls back.
    let status = unsafe {
        NtCreateFile(
            &mut raw,
            access | SYNCHRONIZE,
            &attrs,
            &mut io,
            null(),
            FILE_ATTRIBUTE_NORMAL,
            0,
            disposition,
            FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            null(),
            0,
        )
    };
    if raw.is_null() && create && status == STATUS_OBJECT_NAME_COLLISION {
        return Err(EntryError::AlreadyExists);
    }
    if raw.is_null() && !create && status == STATUS_OBJECT_NAME_NOT_FOUND {
        return Err(EntryError::Missing);
    }
    if status < 0 || raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(failure);
    }
    // SAFETY: documented nonnegative result transferred the owned handle.
    let file = unsafe { File::from_raw_handle(raw) };
    if status != STATUS_SUCCESS || io.Information != expected as usize {
        return Err(failure);
    }
    Ok(file)
}

#[test]
fn native_immutable_encrypted_publication_is_generation_and_file_bound()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch =
        std::env::var_os("RUNNER_TEMP").ok_or_else(|| unsupported("runner scratch required"))?;
    let scratch = Path::new(&scratch);
    let parsed = parse_explicit_dos(scratch)?;
    if parsed.children.is_empty() {
        return Err(unsupported("runner scratch cannot be a volume root").into());
    }
    let anchor = HeldWalk::open_with_leaf_access(parsed, READ_CONTROL | FILE_ADD_SUBDIRECTORY)?;
    let parent = anchor
        .directories
        .last()
        .ok_or_else(|| unsupported("runner scratch required"))?;
    let owner = process_user()?;
    let acl = owner_only_descriptor(&owner)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let fresh = |label: &str| -> Result<VerifiedPrivateDirectory, Box<dyn std::error::Error>> {
        let component = format!("vmcrate-vault-entry-{label}-{}-{now}", std::process::id());
        let created = create_relative(
            parent,
            &ChildName::parse(&component)?,
            &acl,
            LogsAccess::Evidence,
        )?;
        let path = parse_explicit_dos(&scratch.join(component))?;
        let walk = HeldWalk::open_with_leaf_access(path, READ_CONTROL | FILE_ADD_FILE)?;
        let enrolled = VerifiedPrivateDirectory::verify(walk).map_err(|_| VaultError::Binding)?;
        assert_eq!(
            verify_private_parent(&enrolled, &owner)?.identity,
            created.identity
        );
        Ok(enrolled)
    };
    let generation = Generation([7; 16]);
    let stale = Generation([8; 16]);
    let root = fresh("target")?;
    let wrong = fresh("wrong")?;
    let pinned = Enrollment::pinned_for_native_fixture(&root, generation, [5; 16])?;
    let different_root = Enrollment::pinned_for_native_fixture(&wrong, generation, [5; 16])?;
    let different_slot = Enrollment::pinned_for_native_fixture(&root, generation, [6; 16])?;
    let different_generation = Enrollment::pinned_for_native_fixture(&root, stale, [5; 16])?;
    let value = b"\0bewray native synthetic immutable entry; never on disk\xff";
    assert!(matches!(
        pinned.publish(stale, value),
        Err(EntryError::RefusedBeforeCreate)
    ));
    assert!(matches!(
        pinned.publish(generation, b""),
        Err(EntryError::RefusedBeforeCreate)
    ));
    assert!(matches!(
        acquire_entry(pinned.parent(&owner)?, Acquisition::Read),
        Err(EntryError::Missing)
    ));

    let receipt = pinned.publish(generation, value)?;
    let read = || -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut file = acquire_entry(pinned.parent(&owner)?, Acquisition::Read)?;
        assert_eq!(pinned.prove(&file, &owner, receipt.bytes)?, receipt.file);
        Ok(read_envelope(&mut file, receipt.bytes)?)
    };
    let on_disk = read()?;
    assert!(!on_disk.windows(value.len()).any(|bytes| bytes == value));
    assert!(pinned.reopen(generation, &receipt)?.bytes() == value);
    let foreign_file = Receipt {
        generation: receipt.generation,
        directory: copy_id(&receipt.directory),
        slot: receipt.slot,
        file: copy_id(&different_root.directory),
        bytes: receipt.bytes,
    };
    assert!(matches!(
        pinned.reopen(generation, &foreign_file),
        Err(EntryError::ReopenUnverified)
    ));

    assert!(matches!(
        pinned.reopen(stale, &receipt),
        Err(EntryError::ReopenUnverified)
    ));
    assert!(matches!(
        different_root.reopen(generation, &receipt),
        Err(EntryError::ReopenUnverified)
    ));
    assert!(matches!(
        different_slot.reopen(generation, &receipt),
        Err(EntryError::ReopenUnverified)
    ));
    assert!(matches!(
        different_generation.reopen(stale, &receipt),
        Err(EntryError::ReopenUnverified)
    ));
    assert!(matches!(
        pinned.publish(generation, b"cannot replace published entry"),
        Err(EntryError::AlreadyExists)
    ));
    assert!(on_disk == read()?);

    let empty_root = fresh("empty")?;
    let empty_scope = Enrollment::pinned_for_native_fixture(&empty_root, generation, [5; 16])?;
    let file = acquire_entry(empty_scope.parent(&owner)?, Acquisition::Create(&acl))?;
    let empty_id = empty_scope.prove(&file, &owner, 0)?;
    drop(file);
    assert!(matches!(
        empty_scope.publish(generation, value),
        Err(EntryError::AlreadyExists)
    ));
    let unchanged = acquire_entry(empty_scope.parent(&owner)?, Acquisition::Read)?;
    assert_eq!(empty_scope.prove(&unchanged, &owner, 0)?, empty_id);
    Ok(())
}
