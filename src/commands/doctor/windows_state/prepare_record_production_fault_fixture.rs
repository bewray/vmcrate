//! Native fault tests of the exact production create + post-create path.
//! Only known synthetic entries under this runner's new private fixtures.

use super::super::super::super::prepare_record_flow::{RECORD, RecordStage};
use super::*;

const PREFIX_BYTES: usize = 4;

#[derive(Clone, Copy)]
enum Fault {
    EmptyProof,
    ShortWrite,
    WriteError,
    FlushError,
    WrittenProof,
    ReadError,
    ReadMismatch,
    FinalProof,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Effect {
    Proof(u64),
    Write,
    Flush,
    Read,
}

struct InjectedReceipt<'logs, 'root> {
    native: NativeReceipt<'logs, 'root>,
    fault: Fault,
    steps: Vec<Effect>,
}

impl ReceiptIo for InjectedReceipt<'_, '_> {
    type Identity = DirectoryIdentity;

    fn prove(&mut self, length: u64) -> io::Result<DirectoryIdentity> {
        let after_read = self.steps.contains(&Effect::Read);
        self.steps.push(Effect::Proof(length));
        if (length == 0 && matches!(self.fault, Fault::EmptyProof))
            || (length != 0 && matches!(self.fault, Fault::WrittenProof))
            || (after_read && matches!(self.fault, Fault::FinalProof))
        {
            return Err(io::Error::other("synthetic post-create proof failure"));
        }
        self.native.prove(length)
    }

    fn write_once(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.steps.push(Effect::Write);
        if matches!(self.fault, Fault::ShortWrite | Fault::WriteError) {
            assert_eq!(
                self.native.write_once(&bytes[..PREFIX_BYTES])?,
                PREFIX_BYTES
            );
            if matches!(self.fault, Fault::WriteError) {
                return Err(io::Error::other(
                    "synthetic failure after native prefix write",
                ));
            }
            return Ok(PREFIX_BYTES);
        }
        self.native.write_once(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.steps.push(Effect::Flush);
        if matches!(self.fault, Fault::FlushError) {
            return Err(io::Error::other("synthetic unconfirmed native flush"));
        }
        self.native.flush()
    }

    fn read_back(&mut self, bytes: &mut [u8]) -> io::Result<()> {
        self.steps.push(Effect::Read);
        if matches!(self.fault, Fault::ReadError) {
            return Err(io::Error::other("synthetic native read failure"));
        }
        self.native.read_back(bytes)?;
        if matches!(self.fault, Fault::ReadMismatch) {
            bytes[0] = b'x';
        }
        Ok(())
    }
}

fn read_only_observation(
    logs: &PrivateLogsDirectory<'_>,
    bytes: &[u8],
    owner: &ProcessUser,
) -> io::Result<DirectoryIdentity> {
    let dir = &logs.child.directory;
    let log_name = ChildName(OrdinaryChild("logs".encode_utf16().collect()));
    logs.child._parent.check_child(&log_name, dir, owner)?;
    let mut wide: Vec<_> = NAME.encode_utf16().collect();
    let len = (wide.len() * size_of::<u16>()) as u16;
    let name = UNICODE_STRING {
        Length: len,
        MaximumLength: len,
        Buffer: wide.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: dir.handle.as_raw_handle(),
        ObjectName: &name,
        Attributes: OBJ_DONT_REPARSE,
        SecurityDescriptor: null(),
        SecurityQualityOfService: null(),
    };
    let mut raw = null_mut();
    let mut info = IO_STATUS_BLOCK::default();
    // SAFETY: held ordinary private fixture directory and fixed name.
    // This diagnostic observation asks for no writes, create or removal.
    let status = unsafe {
        NtCreateFile(
            &mut raw,
            FILE_GENERIC_READ | SYNCHRONIZE,
            &attributes,
            &mut info,
            null(),
            0,
            FILE_SHARE_READ,
            FILE_OPEN,
            FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            null(),
            0,
        )
    };
    if status < 0 || raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(unsupported(
            "fixture record preserved read-only handle not obtained",
        ));
    }
    // SAFETY: nonnegative result transferred the owned file handle.
    let mut file = unsafe { File::from_raw_handle(raw) };
    if status != STATUS_SUCCESS || info.Information != FILE_OPENED as usize {
        return Err(unsupported("fixture record preserved open not exact"));
    }
    let id = prove(&file, logs, &log_name, owner, bytes.len() as u64)?;
    let mut actual = Vec::new();
    (&mut file)
        .take(bytes.len() as u64 + 1)
        .read_to_end(&mut actual)?;
    assert_eq!(actual, bytes);
    Ok(id)
}

#[test]
fn native_production_receipt_faults_preserve_created_identity_and_never_adopt()
-> Result<(), Box<dyn std::error::Error>> {
    use Effect::*;
    use RecordStage::{ReadBack, VerifyEmpty, VerifyWritten};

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
    let owner = process_user()?;
    let descriptor = owner_only_descriptor(&owner)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let len = RECORD.len();
    let ordered = [
        Proof(0),
        Write,
        Flush,
        Proof(len as u64),
        Read,
        Proof(len as u64),
    ];
    for (index, (fault, stage, steps, resulting_len)) in [
        (Fault::EmptyProof, VerifyEmpty, 1, 0),
        (Fault::ShortWrite, RecordStage::Write, 2, PREFIX_BYTES),
        (Fault::WriteError, RecordStage::Write, 2, PREFIX_BYTES),
        (Fault::FlushError, RecordStage::Flush, 3, len),
        (Fault::WrittenProof, VerifyWritten, 4, len),
        (Fault::ReadError, ReadBack, 5, len),
        (Fault::ReadMismatch, ReadBack, 5, len),
        (Fault::FinalProof, VerifyWritten, 6, len),
    ]
    .into_iter()
    .enumerate()
    {
        let component = format!("vmcrate-record-fault-{}-{now}-{index}", std::process::id());
        let created = create_relative(
            anchor_dir,
            &ChildName::parse(&component)?,
            &descriptor,
            LogsAccess::Evidence,
        )?;
        let root = PrivateParentForCreate::open(&scratch.join(&component))?;
        assert_eq!(
            root.parent_still_private(&owner)?.identity,
            created.identity
        );
        let logs = root.open_or_create_logs_with(LogsAccess::CreateRecord)?;
        assert_eq!(logs.origin, LogOrigin::Created);
        let mut initial_id = None;
        let outcome = create_and_finish(&logs, |native| {
            assert!(initial_id.is_none());
            initial_id = Some(regular_single_link_identity(&native.file, 0).unwrap());
            let mut collaborator = InjectedReceipt {
                native,
                fault,
                steps: Vec::new(),
            };
            let result = finish(&mut collaborator);
            assert_eq!(collaborator.steps, ordered[..steps]);
            result
        });
        assert!(matches!(
            outcome,
            StateRecord::Created(RecordOutcome::Unverified(actual)) if actual == stage,
        ));
        let expected = &RECORD[..resulting_len];
        let first = read_only_observation(&logs, expected, &owner)?;
        assert_eq!(Some(&first), initial_id.as_ref());
        assert!(matches!(create(&logs), StateRecord::Collision));
        assert_eq!(read_only_observation(&logs, expected, &owner)?, first);
        // No cleanup, rename, release retry or reuse of even an empty file.
    }
    Ok(())
}
