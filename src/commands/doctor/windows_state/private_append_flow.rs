//! Test-only private log append ordering and redacted diagnostic contract.

use std::{fmt, io};

pub(super) const MAX_LOG_BYTES: u64 = 8 * 1024 * 1024;
const MAX_LINE_BYTES: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum LogLeaf {
    Audit,
    Events,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum AppendStage {
    ValidateRecord,
    VerifyProcessOwner,
    VerifyDirectory,
    OpenExisting,
    ReadInitialLength,
    VerifyOpenedFile,
    LockFile,
    ReadLockedLength,
    CheckGrowth,
    VerifyLockedFile,
    ReadExistingTail,
    AppendOnce,
    FlushFile,
    VerifyWrittenFile,
    ReadAppendedBytes,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum AppendStatus {
    RefusedBeforeWrite,
    UnverifiedAfterWrite,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum AppendReason {
    Io(io::ErrorKind),
    InvalidRecord,
    LimitReached,
    IdentityChanged,
    IncompleteTail,
    ShortWrite,
    ReadbackMismatch,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct AppendError {
    pub(super) leaf: LogLeaf,
    pub(super) stage: AppendStage,
    pub(super) status: AppendStatus,
    pub(super) reason: AppendReason,
}

impl AppendError {
    pub(super) fn refused(leaf: LogLeaf, stage: AppendStage, reason: AppendReason) -> Self {
        Self {
            leaf,
            stage,
            status: AppendStatus::RefusedBeforeWrite,
            reason,
        }
    }

    pub(super) fn refused_io(leaf: LogLeaf, stage: AppendStage, error: &io::Error) -> Self {
        Self::refused(leaf, stage, AppendReason::Io(error.kind()))
    }

    fn unverified(leaf: LogLeaf, stage: AppendStage, reason: AppendReason) -> Self {
        Self {
            leaf,
            stage,
            status: AppendStatus::UnverifiedAfterWrite,
            reason,
        }
    }
}

impl fmt::Display for AppendError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Format only closed enums; never retain an underlying I/O message,
        // full path, identity, record length or bytes.
        write!(
            out,
            "private_log leaf={:?} status={:?} stage={:?} reason={:?}",
            self.leaf, self.status, self.stage, self.reason,
        )
    }
}

impl std::error::Error for AppendError {}

pub(super) struct CompleteLine<'line>(&'line [u8]);

impl<'line> CompleteLine<'line> {
    pub(super) fn check(leaf: LogLeaf, bytes: &'line [u8]) -> Result<Self, AppendError> {
        if !(2..=MAX_LINE_BYTES).contains(&bytes.len())
            || bytes.last() != Some(&b'\n')
            || bytes[..bytes.len() - 1]
                .iter()
                .any(|b| matches!(b, b'\0' | b'\r' | b'\n'))
            || std::str::from_utf8(bytes).is_err()
        {
            return Err(AppendError::refused(
                leaf,
                AppendStage::ValidateRecord,
                AppendReason::InvalidRecord,
            ));
        }
        Ok(Self(bytes))
    }

    fn expected_len(&self, leaf: LogLeaf, before: u64) -> Result<u64, AppendError> {
        before
            .checked_add(self.0.len() as u64)
            .filter(|&len| len <= MAX_LOG_BYTES)
            .ok_or_else(|| {
                AppendError::refused(leaf, AppendStage::CheckGrowth, AppendReason::LimitReached)
            })
    }
}

/// All effects refer to one already-opened, exclusively locked file.
pub(super) trait AppendIo {
    fn prove_same_file(&mut self, length: u64) -> io::Result<bool>;
    fn read_exact_at(&mut self, offset: u64, bytes: &mut [u8]) -> io::Result<()>;
    fn append_once(&mut self, bytes: &[u8]) -> io::Result<usize>;
    fn flush_file(&mut self) -> io::Result<()>;
}

pub(super) fn append_locked(
    leaf: LogLeaf,
    file: &mut impl AppendIo,
    before: u64,
    line: CompleteLine<'_>,
) -> Result<(), AppendError> {
    let expected = line.expected_len(leaf, before)?;
    if !file
        .prove_same_file(before)
        .map_err(|error| AppendError::refused_io(leaf, AppendStage::VerifyLockedFile, &error))?
    {
        return Err(AppendError::refused(
            leaf,
            AppendStage::VerifyLockedFile,
            AppendReason::IdentityChanged,
        ));
    }
    if before != 0 {
        let mut last = [0];
        file.read_exact_at(before - 1, &mut last).map_err(|error| {
            AppendError::refused_io(leaf, AppendStage::ReadExistingTail, &error)
        })?;
        if last[0] != b'\n' {
            return Err(AppendError::refused(
                leaf,
                AppendStage::ReadExistingTail,
                AppendReason::IncompleteTail,
            ));
        }
    }
    let lost = |stage, error: io::Error| {
        AppendError::unverified(leaf, stage, AppendReason::Io(error.kind()))
    };
    if file
        .append_once(line.0)
        .map_err(|error| lost(AppendStage::AppendOnce, error))?
        != line.0.len()
    {
        return Err(AppendError::unverified(
            leaf,
            AppendStage::AppendOnce,
            AppendReason::ShortWrite,
        ));
    }
    file.flush_file()
        .map_err(|error| lost(AppendStage::FlushFile, error))?;
    if !file
        .prove_same_file(expected)
        .map_err(|error| lost(AppendStage::VerifyWrittenFile, error))?
    {
        return Err(AppendError::unverified(
            leaf,
            AppendStage::VerifyWrittenFile,
            AppendReason::IdentityChanged,
        ));
    }
    let mut tail = vec![0; line.0.len()];
    file.read_exact_at(before, &mut tail)
        .map_err(|error| lost(AppendStage::ReadAppendedBytes, error))?;
    if tail != line.0 {
        return Err(AppendError::unverified(
            leaf,
            AppendStage::ReadAppendedBytes,
            AppendReason::ReadbackMismatch,
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const RECORD: &[u8] = b"private-record\n";
    const VALID_PREFIX: &[u8] = b"before\n";

    #[derive(Clone, Copy)]
    enum Fault {
        None,
        ShortWrite,
        WriteError,
        FlushError,
        IdentityChangedAfterWrite,
        ReadbackMismatch,
    }

    #[derive(Debug, Eq, PartialEq)]
    enum Effect {
        Proof(u64),
        Read(u64),
        Append,
        Flush,
    }

    struct Fake {
        bytes: Vec<u8>,
        fault: Fault,
        effects: Vec<Effect>,
    }

    impl Fake {
        fn run(&mut self) -> Result<(), AppendError> {
            append_locked(
                LogLeaf::Audit,
                self,
                self.bytes.len() as u64,
                CompleteLine::check(LogLeaf::Audit, RECORD).unwrap(),
            )
        }

        fn secret_io_error() -> io::Error {
            io::Error::other("C:\\private-state\\arbitrary-user-path: private-record")
        }
    }

    impl AppendIo for Fake {
        fn prove_same_file(&mut self, length: u64) -> io::Result<bool> {
            let post_write = self.effects.contains(&Effect::Append);
            self.effects.push(Effect::Proof(length));
            Ok(length == self.bytes.len() as u64
                && !(post_write && matches!(self.fault, Fault::IdentityChangedAfterWrite)))
        }

        fn read_exact_at(&mut self, offset: u64, bytes: &mut [u8]) -> io::Result<()> {
            self.effects.push(Effect::Read(offset));
            let offset = offset as usize;
            bytes.copy_from_slice(&self.bytes[offset..offset + bytes.len()]);
            if matches!(self.fault, Fault::ReadbackMismatch) && offset == VALID_PREFIX.len() {
                bytes[0] = b'X';
            }
            Ok(())
        }

        fn append_once(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.effects.push(Effect::Append);
            let accepted = if matches!(self.fault, Fault::ShortWrite | Fault::WriteError) {
                2
            } else {
                bytes.len()
            };
            self.bytes.extend_from_slice(&bytes[..accepted]);
            if matches!(self.fault, Fault::WriteError) {
                return Err(Self::secret_io_error());
            }
            Ok(accepted)
        }

        fn flush_file(&mut self) -> io::Result<()> {
            self.effects.push(Effect::Flush);
            if matches!(self.fault, Fault::FlushError) {
                return Err(Self::secret_io_error());
            }
            Ok(())
        }
    }

    fn fake(prefix: &[u8], fault: Fault) -> Fake {
        Fake {
            bytes: prefix.to_vec(),
            fault,
            effects: Vec::new(),
        }
    }

    #[test]
    fn private_log_line_and_growth_bounds_are_exact() {
        let leaf = LogLeaf::Events;
        for invalid in [
            b"".as_slice(),
            b"\n",
            b"a",
            b"a\nb\n",
            b"a\r\n",
            b"\0\n",
            b"\xff\n",
        ] {
            let error = CompleteLine::check(leaf, invalid).err().unwrap();
            assert_eq!(error.stage, AppendStage::ValidateRecord);
            assert_eq!(error.reason, AppendReason::InvalidRecord);
        }
        assert!(CompleteLine::check(leaf, &vec![b'a'; MAX_LINE_BYTES + 1]).is_err());
        let line = CompleteLine::check(leaf, b"value\n").unwrap();
        assert_eq!(
            line.expected_len(leaf, MAX_LOG_BYTES - 6).unwrap(),
            MAX_LOG_BYTES,
        );
        let mut file = fake(VALID_PREFIX, Fault::None);
        for before in [MAX_LOG_BYTES - 5, u64::MAX] {
            let line = CompleteLine::check(leaf, b"value\n").unwrap();
            let error = append_locked(leaf, &mut file, before, line).unwrap_err();
            assert_eq!(error.stage, AppendStage::CheckGrowth);
            assert_eq!(error.reason, AppendReason::LimitReached);
            assert!(file.effects.is_empty());
        }
    }

    #[test]
    fn incomplete_existing_tail_refuses_without_write_or_repair() {
        let prefix = b"complete\npartial";
        let mut file = fake(prefix, Fault::None);
        let error = file.run().unwrap_err();
        assert_eq!(error.status, AppendStatus::RefusedBeforeWrite);
        assert_eq!(error.stage, AppendStage::ReadExistingTail);
        assert_eq!(error.reason, AppendReason::IncompleteTail);
        assert_eq!(file.bytes, prefix);
        assert_eq!(
            file.effects,
            [
                Effect::Proof(prefix.len() as u64),
                Effect::Read(prefix.len() as u64 - 1),
            ],
        );
    }

    #[test]
    fn failures_after_effect_are_redacted_and_preserve_every_byte_without_retry() {
        use AppendStage::*;
        use Effect::*;
        let initial = VALID_PREFIX.len() as u64;
        let final_len = initial + RECORD.len() as u64;
        for (fault, stage, reason, accepted, effects) in [
            (
                Fault::ShortWrite,
                AppendOnce,
                AppendReason::ShortWrite,
                2,
                vec![],
            ),
            (
                Fault::WriteError,
                AppendOnce,
                AppendReason::Io(io::ErrorKind::Other),
                2,
                vec![],
            ),
            (
                Fault::FlushError,
                FlushFile,
                AppendReason::Io(io::ErrorKind::Other),
                RECORD.len(),
                vec![Flush],
            ),
            (
                Fault::IdentityChangedAfterWrite,
                VerifyWrittenFile,
                AppendReason::IdentityChanged,
                RECORD.len(),
                vec![Flush, Proof(final_len)],
            ),
            (
                Fault::ReadbackMismatch,
                ReadAppendedBytes,
                AppendReason::ReadbackMismatch,
                RECORD.len(),
                vec![Flush, Proof(final_len), Read(initial)],
            ),
        ] {
            let mut file = fake(VALID_PREFIX, fault);
            let error = file.run().unwrap_err();
            assert_eq!(error.status, AppendStatus::UnverifiedAfterWrite);
            assert_eq!(error.stage, stage);
            assert_eq!(error.reason, reason);
            assert_eq!(error.leaf, LogLeaf::Audit);
            let mut expected_effects = vec![Proof(initial), Read(initial - 1), Append];
            expected_effects.extend(effects);
            assert_eq!(file.effects, expected_effects);
            assert_eq!(file.bytes, [VALID_PREFIX, &RECORD[..accepted]].concat());
            for rendered in [error.to_string(), format!("{error:?}")] {
                assert!(rendered.contains("Audit"));
                assert!(rendered.contains("UnverifiedAfterWrite"));
                assert!(!rendered.contains("arbitrary-user-path"));
                assert!(!rendered.contains("private-record"));
            }
            assert!(std::error::Error::source(&error).is_none());
        }
    }

    #[test]
    fn success_requires_flush_same_identity_and_exact_readback() {
        use Effect::*;
        let mut file = fake(VALID_PREFIX, Fault::None);
        file.run().unwrap();
        let initial = VALID_PREFIX.len() as u64;
        assert_eq!(
            file.effects,
            [
                Proof(initial),
                Read(initial - 1),
                Append,
                Flush,
                Proof(initial + RECORD.len() as u64),
                Read(initial),
            ],
        );
        assert_eq!(file.bytes, [VALID_PREFIX, RECORD].concat());
    }
}
