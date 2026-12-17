//! Canonical post-create sequence for the one-shot private-state receipt.
//! This type has no namespace authority; failures do not remove or retry.

use std::io;

pub(super) const RECORD: &[u8] = b"{\"schema\":1,\"event\":\"private_logs_prepared\"}\n";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RecordStage {
    VerifyEmpty,
    Write,
    Flush,
    VerifyWritten,
    ReadBack,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RecordOutcome {
    Confirmed,
    Unverified(RecordStage),
}

pub(super) trait ReceiptIo {
    type Identity: Eq;
    fn prove(&mut self, expected_len: u64) -> io::Result<Self::Identity>;
    fn write_once(&mut self, bytes: &[u8]) -> io::Result<usize>;
    fn flush(&mut self) -> io::Result<()>;
    fn read_back(&mut self, bytes: &mut [u8]) -> io::Result<()>;
}

/// Called only after exclusive create has returned a native handle. All
/// failure stages are therefore uncertain about the future of that artifact.
pub(super) fn finish(file: &mut impl ReceiptIo) -> RecordOutcome {
    use RecordOutcome::*;
    use RecordStage::*;

    let id = match file.prove(0) {
        Ok(id) => id,
        Err(_) => return Unverified(VerifyEmpty),
    };
    if !file
        .write_once(RECORD)
        .is_ok_and(|written| written == RECORD.len())
    {
        return Unverified(Write);
    }
    if file.flush().is_err() {
        return Unverified(Flush);
    }
    let len = RECORD.len() as u64;
    if !file.prove(len).is_ok_and(|current| current == id) {
        return Unverified(VerifyWritten);
    }
    let mut readback = [0; RECORD.len()];
    if file.read_back(&mut readback).is_err() || readback != RECORD {
        return Unverified(ReadBack);
    }
    if !file.prove(len).is_ok_and(|current| current == id) {
        return Unverified(VerifyWritten);
    }
    Confirmed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Copy)]
    enum Fault {
        None,
        Empty,
        Short,
        WriteError,
        Flush,
        Proof,
        ReadError,
        ReadMismatch,
        FinalIdentity,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Effect {
        Proof(u64),
        Write,
        Flush,
        Read,
    }

    struct Fake {
        fault: Fault,
        effects: Vec<Effect>,
        bytes: Vec<u8>,
    }

    impl ReceiptIo for Fake {
        type Identity = u8;
        fn prove(&mut self, len: u64) -> io::Result<u8> {
            let after_read = self.effects.contains(&Effect::Read);
            self.effects.push(Effect::Proof(len));
            if len != self.bytes.len() as u64
                || matches!((len, self.fault), (0, Fault::Empty))
                || (len != 0 && matches!(self.fault, Fault::Proof))
            {
                return Err(io::Error::other("fixture-private-proof-detail"));
            }
            Ok(
                if after_read && matches!(self.fault, Fault::FinalIdentity) {
                    2
                } else {
                    1
                },
            )
        }

        fn write_once(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.effects.push(Effect::Write);
            let accepted = if matches!(self.fault, Fault::Short | Fault::WriteError) {
                4
            } else {
                bytes.len()
            };
            self.bytes.extend_from_slice(&bytes[..accepted]);
            if matches!(self.fault, Fault::WriteError) {
                return Err(io::Error::other("fixture-private-write-detail"));
            }
            Ok(accepted)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.effects.push(Effect::Flush);
            if matches!(self.fault, Fault::Flush) {
                return Err(io::Error::other("fixture-private-flush-detail"));
            }
            Ok(())
        }

        fn read_back(&mut self, bytes: &mut [u8]) -> io::Result<()> {
            self.effects.push(Effect::Read);
            if matches!(self.fault, Fault::ReadError) {
                return Err(io::Error::other("fixture-private-read-detail"));
            }
            bytes.copy_from_slice(&self.bytes);
            if matches!(self.fault, Fault::ReadMismatch) {
                bytes[0] = b'x';
            }
            Ok(())
        }
    }

    #[test]
    fn preparation_receipt_is_one_closed_fixed_json_line() {
        assert_eq!(RECORD.iter().filter(|&&byte| byte == b'\n').count(), 1);
        assert_eq!(RECORD.last(), Some(&b'\n'));
        let value = serde_json::from_slice::<serde_json::Value>(RECORD).unwrap();
        assert_eq!(
            value,
            serde_json::json!({"schema": 1, "event": "private_logs_prepared"})
        );
    }

    #[test]
    fn production_receipt_sequence_stops_at_exact_failure_and_preserves_every_byte() {
        use Effect::*;
        use RecordOutcome::*;
        let length = RECORD.len();
        let ordered = [
            Proof(0),
            Write,
            Flush,
            Proof(length as u64),
            Read,
            Proof(length as u64),
        ];
        for (fault, outcome, effect_count, expected_bytes) in [
            (Fault::Empty, Unverified(RecordStage::VerifyEmpty), 1, 0),
            (Fault::Short, Unverified(RecordStage::Write), 2, 4),
            (Fault::WriteError, Unverified(RecordStage::Write), 2, 4),
            (Fault::Flush, Unverified(RecordStage::Flush), 3, length),
            (
                Fault::Proof,
                Unverified(RecordStage::VerifyWritten),
                4,
                length,
            ),
            (
                Fault::ReadError,
                Unverified(RecordStage::ReadBack),
                5,
                length,
            ),
            (
                Fault::ReadMismatch,
                Unverified(RecordStage::ReadBack),
                5,
                length,
            ),
            (
                Fault::FinalIdentity,
                Unverified(RecordStage::VerifyWritten),
                6,
                length,
            ),
            (Fault::None, Confirmed, 6, length),
        ] {
            let mut file = Fake {
                fault,
                effects: Vec::new(),
                bytes: Vec::new(),
            };
            assert_eq!(finish(&mut file), outcome);
            assert_eq!(file.effects, ordered[..effect_count]);
            assert_eq!(file.bytes, RECORD[..expected_bytes]);
            assert!(!format!("{outcome:?}").contains("fixture-private"));
        }
    }
}
