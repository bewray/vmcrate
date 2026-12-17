//! Test-only integration of fixed on-file slots with one verified native lock.
//! No application route, persistent enrollment store, or crash-durability claim.

use super::*;
use crate::windows_private_journal::{self as model, Confirmation, JournalEffects, SLOT_BYTES};
use std::io::{Read, Seek, SeekFrom};
use windows_sys::Win32::Foundation::ERROR_LOCK_VIOLATION;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_GENERIC_READ, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx, UnlockFileEx,
};
use windows_sys::Win32::System::IO::OVERLAPPED;

const JOURNAL_LEN: usize = 2 * SLOT_BYTES;
const SHARE: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE;

struct LockedJournal<'parent> {
    file: File,
    identity: DirectoryIdentity,
    confirmed_seq: Option<u64>,
    name: &'parent ChildName,
    parent: &'parent PrivateFileParent,
}

impl Drop for LockedJournal<'_> {
    fn drop(&mut self) {
        let mut range = OVERLAPPED::default(); // exactly the locked offset zero
        // SAFETY: File still owns the locked synchronous handle. This guard
        // is private; nothing keeps the handle open after it is dropped.
        unsafe {
            UnlockFileEx(
                self.file.as_raw_handle(),
                0,
                JOURNAL_LEN as u32,
                0,
                &mut range,
            )
        };
    }
}

impl<'parent> LockedJournal<'parent> {
    fn take(
        parent: &'parent PrivateFileParent,
        name: &'parent ChildName,
        file: File,
        identity: DirectoryIdentity,
    ) -> io::Result<Self> {
        let mut range = OVERLAPPED::default();
        // SAFETY: file is a synchronous owned ordinary NTFS handle already
        // checked by the caller. FAIL_IMMEDIATELY avoids queued conflict.
        // Lock exactly the two future slots from offset zero, even when new.
        if unsafe {
            LockFileEx(
                file.as_raw_handle(),
                LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                0,
                JOURNAL_LEN as u32,
                0,
                &mut range,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            file,
            identity,
            confirmed_seq: None,
            name,
            parent,
        })
    }

    fn assert_same(&self, len: u64) -> io::Result<()> {
        let user = process_user()?;
        let observed = self.parent.prove_file(self.name, &self.file, &user, len)?;
        if observed != self.identity {
            return Err(unsupported("journal does not match enrolled identity"));
        }
        Ok(())
    }

    fn snapshots(&mut self) -> io::Result<(Vec<u8>, Vec<u8>)> {
        self.assert_same(JOURNAL_LEN as u64)?;
        let mut a = vec![0; SLOT_BYTES];
        let mut b = vec![0; SLOT_BYTES];
        self.read_slot(0, &mut a)?;
        self.read_slot(SLOT_BYTES as u64, &mut b)?;
        self.assert_same(JOURNAL_LEN as u64)?;
        Ok((a, b))
    }

    fn append(&mut self, payload: &[u8]) -> io::Result<Confirmation> {
        let prior = self
            .confirmed_seq
            .ok_or_else(|| unsupported("prior journal write remains unconfirmed"))?;
        let (a, b) = self.snapshots()?;
        require_exact_sequence(&a, &b, prior)?;
        let plan = model::prepare(&a, &b, payload).map_err(model_error)?;
        self.confirmed_seq = None; // don't admit another append after an ambiguous effect
        let receipt = model::apply_plan(&plan, self)?;
        self.assert_same(JOURNAL_LEN as u64)?;
        if let Confirmation::ExactReadbackAfterFlush { seq } = receipt {
            self.confirmed_seq = Some(seq);
        }
        Ok(receipt)
    }
}

/// This diagnostic receives the expected sequence from an earlier confirmed
/// operation, not from disk observation alone. No durable enrollment exists.
fn require_exact_sequence(a: &[u8], b: &[u8], expected: u64) -> io::Result<()> {
    match model::select(a, b) {
        Ok(model::Selection::Verified {
            side,
            record,
            peer_invalid: false,
        }) if record.seq == expected && (side == model::Side::A) == (expected % 2 == 1) => Ok(()),
        _ => Err(unsupported(
            "existing journal sequence or slot parity is unconfirmed",
        )),
    }
}

fn model_error(error: model::JournalError) -> io::Error {
    io::Error::other(format!("journal decision refused: {error:?}"))
}

impl JournalEffects for LockedJournal<'_> {
    fn write_slot(&mut self, offset: u64, bytes: &[u8]) -> io::Result<()> {
        check_slot(offset, bytes.len())?;
        self.assert_same(JOURNAL_LEN as u64)?;
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.write_all(bytes)
    }

    fn flush_file(&mut self) -> io::Result<()> {
        self.assert_same(JOURNAL_LEN as u64)?;
        flush_file(&self.file)
    }

    fn read_slot(&mut self, offset: u64, bytes: &mut [u8]) -> io::Result<()> {
        check_slot(offset, bytes.len())?;
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read_exact(bytes)
    }
}

fn check_slot(offset: u64, len: usize) -> io::Result<()> {
    if len == SLOT_BYTES && (offset == 0 || offset == SLOT_BYTES as u64) {
        Ok(())
    } else {
        Err(unsupported("journal slot outside the fixed locked range"))
    }
}

fn provision_new<'parent>(
    parent: &'parent PrivateFileParent,
    name: &'parent ChildName,
    initial: &[u8],
) -> Result<LockedJournal<'parent>, CreateRefusal> {
    let empty = vec![0; SLOT_BYTES];
    // Validate the initial bounds and plan before issuing even FILE_CREATE.
    let plan = model::prepare(&empty, &empty, initial)
        .map_err(|error| CreateRefusal::BeforeRequest(model_error(error)))?;
    let user = process_user().map_err(CreateRefusal::BeforeRequest)?;
    let acl = owner_only_descriptor(&user).map_err(CreateRefusal::BeforeRequest)?;
    let directory =
        verify_private_parent(&parent.checked, &user).map_err(CreateRefusal::BeforeRequest)?;
    let file = create_file_relative_with(directory, name, &acl, FILE_GENERIC_READ, SHARE)?;
    (|| -> io::Result<LockedJournal<'parent>> {
        let identity = parent.prove_file(name, &file, &user, 0)?;
        let mut locked = LockedJournal::take(parent, name, file, identity)?;
        locked.assert_same(0)?;
        // A crash before the initial record may leave a zero journal; the
        // existing-file route below may never initialize that artifact.
        locked.file.write_all(&empty)?;
        locked.file.write_all(&empty)?;
        let acknowledgement = model::apply_plan(&plan, &mut locked)?;
        locked.assert_same(JOURNAL_LEN as u64)?;
        if acknowledgement != (Confirmation::ExactReadbackAfterFlush { seq: 1 }) {
            return Err(unsupported("new journal readback is unconfirmed"));
        }
        locked.confirmed_seq = Some(1);
        Ok(locked)
    })()
    .map_err(CreateRefusal::UnverifiedAfterRequest)
}

fn reopen_existing<'parent>(
    parent: &'parent PrivateFileParent,
    name: &'parent ChildName,
    enrolled: &DirectoryIdentity,
    expected_seq: u64,
) -> io::Result<LockedJournal<'parent>> {
    let user = process_user()?;
    let directory = verify_private_parent(&parent.checked, &user)?;
    let file = open_file_relative(directory, name)?;
    let identity = parent.prove_file(name, &file, &user, JOURNAL_LEN as u64)?;
    if &identity != enrolled {
        return Err(unsupported("journal does not match enrolled identity"));
    }
    let mut locked = LockedJournal::take(parent, name, file, identity)?;
    let (a, b) = locked.snapshots()?;
    require_exact_sequence(&a, &b, expected_seq)?;
    locked.confirmed_seq = Some(expected_seq);
    Ok(locked)
}

fn open_file_relative(parent: &HeldDirectory, name: &ChildName) -> io::Result<File> {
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
        SecurityDescriptor: null(),
        SecurityQualityOfService: null(),
    };
    let mut raw = null_mut();
    let mut info = IO_STATUS_BLOCK::default();
    // SAFETY: a private caller retains the held parent and bounded name.
    // The aligned outputs stay valid for this synchronous OPEN-only call.
    let status = unsafe {
        NtCreateFile(
            &mut raw,
            FILE_GENERIC_READ | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
            &attributes,
            &mut info,
            null(),
            0,
            SHARE,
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
        return Err(unsupported("native journal open returned no handle"));
    }
    // SAFETY: a nonnegative status returned a valid owned handle.
    let file = unsafe { File::from_raw_handle(raw) };
    if status != STATUS_SUCCESS || info.Information != FILE_OPENED as usize {
        return Err(unsupported(
            "native journal open has no exact FILE_OPENED receipt",
        ));
    }
    Ok(file)
}

pub(super) fn verify_native_journal(
    parent: &PrivateFileParent,
) -> Result<(), Box<dyn std::error::Error>> {
    let name = ChildName::parse("native-journal")?;
    let mut locked = provision_new(parent, &name, b"generation-one")?;
    let identity = directory_identity(&locked.file)?;
    let other = reopen_existing(parent, &name, &identity, 1);
    assert!(
        matches!(other, Err(error) if error.raw_os_error() == Some(ERROR_LOCK_VIOLATION as i32))
    );
    assert_eq!(
        locked.append(b"generation-two")?,
        Confirmation::ExactReadbackAfterFlush { seq: 2 }
    );
    drop(locked);
    assert!(reopen_existing(parent, &name, &identity, 1).is_err());
    let mut reopened = reopen_existing(parent, &name, &identity, 2)?;
    assert_eq!(
        reopened.append(b"generation-three")?,
        Confirmation::ExactReadbackAfterFlush { seq: 3 }
    );

    drop(reopened);
    let other_name = ChildName::parse("vacant-journal")?;
    let vacant = parent.create_and_flush(&other_name, 0o600, &vec![0; JOURNAL_LEN])?;
    let other_id = directory_identity(&vacant._handle)?;
    drop(vacant);
    assert!(reopen_existing(parent, &name, &other_id, 3).is_err());
    assert!(reopen_existing(parent, &other_name, &other_id, 1).is_err());
    Ok(())
}
