//! Pure candidate format for a future pre-provisioned NTFS state journal.
//!
//! No filesystem integration, durability claim, or authorization. The future
//! caller must hold a validated private file and exclusive cross-process
//! lease continuously through selection, write, flush and readback. The hash
//! detects torn/corrupt records, not malicious writers or disk rollback.

use sha2::{Digest, Sha256};

const SLOT_BYTES: usize = 64 * 1024;
const MAGIC: &[u8; 8] = b"BWRAYJ01";
const META_BYTES: usize = 20;
const HEADER_BYTES: usize = META_BYTES + 32;
const MAX_PAYLOAD: usize = SLOT_BYTES - HEADER_BYTES;

#[derive(Debug, PartialEq, Eq)]
enum JournalError {
    BadLength,
    TooLarge,
    ZeroSequence,
    NoCompleteRecord,
    RecoveryRequired,
    DuplicateOrConflictingSequence,
    NonAdjacentSequences,
    SequenceExhausted,
}

#[derive(Debug, PartialEq, Eq)]
struct Record<'a> {
    seq: u64,
    payload: &'a [u8],
}

#[derive(Debug, PartialEq, Eq)]
enum Slot<'a> {
    Vacant,
    Invalid,
    Complete(Record<'a>),
}

fn checksum(meta: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"bewray/windows-private-state-slot/v1\0");
    hash.update(meta);
    hash.update(payload);
    hash.finalize().into()
}

// Exact byte envelope; unused bytes are canonical zero. No parser-sized
// allocation or unbounded copy from on-disk input.
fn decode(bytes: &[u8]) -> Slot<'_> {
    if bytes.len() != SLOT_BYTES {
        return Slot::Invalid;
    }
    if bytes.iter().all(|&b| b == 0) {
        return Slot::Vacant;
    }
    if &bytes[..8] != MAGIC {
        return Slot::Invalid;
    }
    let seq = u64::from_le_bytes(bytes[8..16].try_into().expect("fixed sequence"));
    let len = u32::from_le_bytes(bytes[16..20].try_into().expect("fixed length")) as usize;
    if seq == 0 || len > MAX_PAYLOAD {
        return Slot::Invalid;
    }
    let payload = &bytes[HEADER_BYTES..HEADER_BYTES + len];
    if bytes[META_BYTES..HEADER_BYTES] != checksum(&bytes[..META_BYTES], payload)
        || bytes[HEADER_BYTES + len..].iter().any(|&b| b != 0)
    {
        return Slot::Invalid;
    }
    Slot::Complete(Record { seq, payload })
}

fn encode(seq: u64, payload: &[u8]) -> Result<Vec<u8>, JournalError> {
    if seq == 0 {
        return Err(JournalError::ZeroSequence);
    }
    if payload.len() > MAX_PAYLOAD {
        return Err(JournalError::TooLarge);
    }
    let mut bytes = vec![0; SLOT_BYTES];
    bytes[..8].copy_from_slice(MAGIC);
    bytes[8..16].copy_from_slice(&seq.to_le_bytes());
    bytes[16..20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    let hash = checksum(&bytes[..META_BYTES], payload);
    bytes[META_BYTES..HEADER_BYTES].copy_from_slice(&hash);
    bytes[HEADER_BYTES..HEADER_BYTES + payload.len()].copy_from_slice(payload);
    Ok(bytes)
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum Side {
    A,
    B,
}

impl Side {
    fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Selection<'a> {
    Uninitialized,
    Verified {
        side: Side,
        record: Record<'a>,
        peer_invalid: bool,
    },
}

/// Return the only defensible complete record. An invalid peer is surfaced
/// explicitly; this does not prove that the selected record was last ACKed.
/// No valid record plus any invalid slot is never considered a fresh journal.
fn select<'a>(a: &'a [u8], b: &'a [u8]) -> Result<Selection<'a>, JournalError> {
    use Selection::{Uninitialized, Verified};
    use Slot::{Complete, Invalid, Vacant};
    match (decode(a), decode(b)) {
        (Vacant, Vacant) => Ok(Uninitialized),
        (Complete(left), Complete(right)) => {
            if left.seq == right.seq {
                return Err(JournalError::DuplicateOrConflictingSequence);
            }
            let (side, record, previous) = if left.seq > right.seq {
                (Side::A, left, right)
            } else {
                (Side::B, right, left)
            };
            if previous.seq.checked_add(1) != Some(record.seq) {
                return Err(JournalError::NonAdjacentSequences);
            }
            Ok(Verified {
                side,
                record,
                peer_invalid: false,
            })
        }
        (Complete(record), other @ (Vacant | Invalid)) => Ok(Verified {
            side: Side::A,
            peer_invalid: other == Invalid || record.seq != 1,
            record,
        }),
        (other @ (Vacant | Invalid), Complete(record)) => Ok(Verified {
            side: Side::B,
            peer_invalid: other == Invalid || record.seq != 1,
            record,
        }),
        _ => Err(JournalError::NoCompleteRecord),
    }
}

struct WritePlan {
    side: Side,
    seq: u64,
    bytes: Vec<u8>,
}

/// Plan an exact inactive-slot overwrite. Both physical slots must have
/// their full configured length before this planner will allocate a record.
/// A durable holder/recovery policy must explicitly resolve an invalid peer
/// before permitting more writes; select() alone only reports read evidence.
fn prepare(a: &[u8], b: &[u8], payload: &[u8]) -> Result<WritePlan, JournalError> {
    if a.len() != SLOT_BYTES || b.len() != SLOT_BYTES {
        return Err(JournalError::BadLength);
    }
    let (side, seq) = match select(a, b)? {
        Selection::Uninitialized => (Side::A, 1),
        Selection::Verified {
            peer_invalid: true, ..
        } => return Err(JournalError::RecoveryRequired),
        Selection::Verified { side, record, .. } => (
            side.other(),
            record
                .seq
                .checked_add(1)
                .ok_or(JournalError::SequenceExhausted)?,
        ),
    };
    Ok(WritePlan {
        side,
        seq,
        bytes: encode(seq, payload)?,
    })
}

#[derive(Debug, PartialEq, Eq)]
enum ObservedWrite {
    NoFlushEvidence,
    FlushAcknowledged,
}

#[derive(Debug, PartialEq, Eq)]
enum Confirmation {
    Unconfirmed,
    ExactReadbackAfterFlush { seq: u64 },
}

/// Separate protocol evidence: reconstruction/visibility is not a write ACK.
/// A future I/O adapter must obtain both observations on the same held file.
fn confirm(plan: &WritePlan, side: Side, readback: &[u8], observed: ObservedWrite) -> Confirmation {
    if observed == ObservedWrite::FlushAcknowledged && side == plan.side && readback == plan.bytes {
        Confirmation::ExactReadbackAfterFlush { seq: plan.seq }
    } else {
        Confirmation::Unconfirmed
    }
}

#[test]
fn plans_advance_one_sequence_and_write_only_the_inactive_slot() {
    let vacant = vec![0; SLOT_BYTES];
    let first = prepare(&vacant, &vacant, b"one").unwrap();
    assert_eq!((first.side, first.seq), (Side::A, 1));
    let second = prepare(&first.bytes, &vacant, b"two").unwrap();
    assert_eq!((second.side, second.seq), (Side::B, 2));
    let third = prepare(&first.bytes, &second.bytes, b"three").unwrap();
    assert_eq!((third.side, third.seq), (Side::A, 3));
    assert_eq!(
        select(&third.bytes, &second.bytes).unwrap(),
        Selection::Verified {
            side: Side::A,
            record: Record {
                seq: 3,
                payload: b"three"
            },
            peer_invalid: false
        },
    );
}

#[test]
fn torn_or_truncated_inactive_slot_preserves_the_intact_record_without_authorizing_writes() {
    let old = encode(2, b"stable").unwrap();
    let older = encode(1, b"previous").unwrap();
    let planned = prepare(&old, &older, b"replacement").unwrap();
    for cut in [1, 15, META_BYTES, HEADER_BYTES, HEADER_BYTES + 2] {
        let mut torn = older.clone();
        torn[..cut].copy_from_slice(&planned.bytes[..cut]);
        // A prefix that does not change any original byte still represents
        // the complete older slot, not a new successful record.
        if torn == older {
            continue;
        }
        assert_eq!(
            select(&old, &torn).unwrap(),
            Selection::Verified {
                side: Side::A,
                record: Record {
                    seq: 2,
                    payload: b"stable"
                },
                peer_invalid: true
            },
        );
        assert!(matches!(
            prepare(&old, &torn, b"must not advance"),
            Err(JournalError::RecoveryRequired)
        ));
    }
    assert!(matches!(
        select(&old, &planned.bytes[..100]).unwrap(),
        Selection::Verified {
            peer_invalid: true,
            ..
        }
    ));
    assert!(matches!(
        prepare(&old, &planned.bytes[..100], b"x"),
        Err(JournalError::BadLength)
    ));
}

#[test]
fn malformed_envelopes_and_ambiguous_histories_fail_closed() {
    let vacant = vec![0; SLOT_BYTES];
    let record = encode(7, b"body").unwrap();
    let mut damage = record.clone();
    damage[HEADER_BYTES] ^= 1;
    assert_eq!(
        select(&vacant, &damage),
        Err(JournalError::NoCompleteRecord)
    );
    damage = record.clone();
    damage[SLOT_BYTES - 1] = 1;
    assert_eq!(decode(&damage), Slot::Invalid);
    assert!(matches!(
        prepare(&record, &vacant, b"wrong history"),
        Err(JournalError::RecoveryRequired)
    ));
    damage = record.clone();
    damage[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(decode(&damage), Slot::Invalid);
    assert_eq!(
        select(&record, &encode(7, b"different").unwrap()),
        Err(JournalError::DuplicateOrConflictingSequence)
    );
    assert_eq!(
        select(&record, &record),
        Err(JournalError::DuplicateOrConflictingSequence)
    );
    assert_eq!(
        select(&record, &encode(9, b"skipped").unwrap()),
        Err(JournalError::NonAdjacentSequences)
    );
    assert!(matches!(encode(0, b""), Err(JournalError::ZeroSequence)));
    assert!(matches!(
        encode(1, &vec![0; MAX_PAYLOAD + 1]),
        Err(JournalError::TooLarge)
    ));
    assert_eq!(encode(1, &vec![0; MAX_PAYLOAD]).unwrap().len(), SLOT_BYTES);
    assert!(matches!(
        prepare(
            &encode(u64::MAX, b"").unwrap(),
            &encode(u64::MAX - 1, b"").unwrap(),
            b"x"
        ),
        Err(JournalError::SequenceExhausted)
    ));
}

#[test]
fn complete_visibility_is_unconfirmed_without_exact_post_flush_readback() {
    let vacant = vec![0; SLOT_BYTES];
    let plan = prepare(&vacant, &vacant, b"not yet confirmed").unwrap();
    assert!(matches!(
        select(&plan.bytes, &vacant),
        Ok(Selection::Verified { .. })
    ));
    assert_eq!(
        confirm(&plan, Side::A, &plan.bytes, ObservedWrite::NoFlushEvidence),
        Confirmation::Unconfirmed
    );
    assert_eq!(
        confirm(
            &plan,
            Side::B,
            &plan.bytes,
            ObservedWrite::FlushAcknowledged
        ),
        Confirmation::Unconfirmed
    );
    assert_eq!(
        confirm(
            &plan,
            Side::A,
            &plan.bytes[..HEADER_BYTES],
            ObservedWrite::FlushAcknowledged
        ),
        Confirmation::Unconfirmed
    );
    assert_eq!(
        confirm(
            &plan,
            Side::A,
            &plan.bytes,
            ObservedWrite::FlushAcknowledged
        ),
        Confirmation::ExactReadbackAfterFlush { seq: 1 }
    );
}
