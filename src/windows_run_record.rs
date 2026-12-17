//! Scope and recognition for one externally enrolled, recorded-only Windows run.
//!
//! The receipt is supplied by the caller from an independently trusted source.
//! A readable file, matching layout, or a root-preparation receipt cannot enroll it.

use crate::commands::run::{RunRecord, decode_run_record};
use crate::windows_private_journal::{self as journal, SLOT_BYTES, Selection, Side};
use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};

pub(crate) const DIRECTORY: &str = "run-records-v1";
const DOMAIN: &[u8] = b"bewray/windows/run-record/name/v1\0";
const MAGIC: &[u8; 8] = b"BWRRUN01";

pub(crate) struct RecordedRunReceipt {
    pub(crate) volume_guid: String,
    pub(crate) volume_serial: u64,
    pub(crate) root_id: [u8; 16],
    pub(crate) directory_id: [u8; 16],
    pub(crate) file_id: [u8; 16],
    nonce: [u8; 16],
    sequence: u64,
    payload_hash: [u8; 32],
}

fn lower_hex<const N: usize>(raw: &str) -> Result<[u8; N]> {
    fn nibble(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            _ => None,
        }
    }

    if raw.len() != 2 * N {
        bail!("invalid recorded-run receipt");
    }
    let mut output = [0; N];
    for (pair, out) in raw.as_bytes().as_chunks::<2>().0.iter().zip(&mut output) {
        *out = nibble(pair[0])
            .zip(nibble(pair[1]))
            .map(|(high, low)| high * 16 + low)
            .context("invalid recorded-run receipt")?;
    }
    Ok(output)
}

fn parse_guid(guid: &str) -> Result<String> {
    if guid.len() != 36 {
        bail!("invalid recorded-run volume GUID");
    }
    for (i, byte) in guid.bytes().enumerate() {
        let valid = if matches!(i, 8 | 13 | 18 | 23) {
            byte == b'-'
        } else {
            matches!(byte, b'a'..=b'f' | b'0'..=b'9')
        };
        if !valid {
            bail!("invalid recorded-run volume GUID");
        }
    }
    if guid.bytes().all(|b| matches!(b, b'0' | b'-')) {
        bail!("invalid recorded-run volume GUID");
    }
    Ok(guid.into())
}

impl RecordedRunReceipt {
    pub(crate) fn parse(text: &str) -> Result<Self> {
        if text.len() > 280 {
            bail!("invalid recorded-run receipt");
        }
        let mut fields = text.split(':');
        let mut next = || fields.next().context("incomplete recorded-run receipt");
        if next()? != "v1" {
            bail!("unsupported recorded-run receipt version");
        }
        let volume_guid = parse_guid(next()?)?;
        let volume_serial = u64::from_be_bytes(lower_hex(next()?)?);
        let root_id = lower_hex(next()?)?;
        let directory_id = lower_hex(next()?)?;
        let file_id = lower_hex(next()?)?;
        let nonce = lower_hex(next()?)?;
        let raw_sequence = next()?;
        let sequence: u64 = raw_sequence
            .parse()
            .context("invalid recorded-run sequence")?;
        let payload_hash = lower_hex(next()?)?;
        if fields.next().is_some()
            || sequence == 0
            || raw_sequence != sequence.to_string()
            || volume_serial == 0
            || [root_id, directory_id, file_id, nonce].contains(&[0; 16])
            || root_id == directory_id
            || root_id == file_id
            || directory_id == file_id
        {
            bail!("invalid recorded-run receipt scope");
        }
        Ok(Self {
            volume_guid,
            volume_serial,
            root_id,
            directory_id,
            file_id,
            nonce,
            sequence,
            payload_hash,
        })
    }

    /// The caller performs I/O and identity checks under one held read lease.
    pub(crate) fn decode(&self, name: &str, a: &[u8], b: &[u8]) -> Result<RunRecord> {
        if a.len() != SLOT_BYTES || b.len() != SLOT_BYTES {
            bail!("recorded-run journal length is unverified");
        }
        let payload = match journal::select(a, b) {
            Ok(Selection::Verified {
                side,
                record,
                peer_invalid: false,
            }) if record.seq == self.sequence && (side == Side::A) == (self.sequence % 2 == 1) => {
                record.payload()
            }
            _ => bail!("recorded-run journal sequence or slot is unconfirmed"),
        };
        let observed: [u8; 32] = Sha256::digest(payload).into();
        if self.payload_hash != observed {
            bail!("recorded-run payload does not match the retained receipt");
        }
        let scope = payload
            .strip_prefix(MAGIC)
            .and_then(|bytes| bytes.strip_prefix(self.nonce.as_slice()))
            .context("recorded-run enrollment scope is unverified")?;
        let source = std::str::from_utf8(scope).context("recorded-run payload is not UTF-8")?;
        decode_run_record(source, name)
    }
}

/// No caller-provided Windows path component, profile name, or case alias.
pub(crate) fn leaf_name(name: &str) -> Result<String> {
    crate::security::check_vm_name(name)?;
    if name.ends_with('.') || name.bytes().any(|b| b.is_ascii_uppercase()) {
        bail!("expected a canonical lower-case run name");
    }
    let mut hash = Sha256::new();
    hash.update(DOMAIN);
    hash.update(name.as_bytes());
    Ok(format!("run.{:x}.ab", hash.finalize()))
}

#[cfg(test)]
pub(crate) const TEST_NONCE: [u8; 16] = [4; 16];

#[cfg(test)]
pub(crate) fn fixture_payload() -> Vec<u8> {
    let source = r#"schema = 2
phase = "stopped"
[identity]
name = "demo"
run_id = "0123456789abcdef0123456789abcdef"
agent = "codex"
agent_version = "1.0"
provider_id = "fixture"
provider_config_fingerprint = "private-fingerprint-fixture"
workspace = 'C:\owned\project'
workspace_commit = "commit"
workspace_tree = "tree"
workspace_snapshot_sha256 = "snapshot"
workspace_tracked_file_count = 1
workspace_untracked_file_count = 0
workspace_ignored_file_count = 0
profile_manifest_path = "private-profile-fixture"
profile_id = "profile"
profile_fingerprint = "profile-hash"
image_digest = "image-hash"
backend = "fixture"
guest = "linux"
trust_mode = "fixture"
policy_profile_id = "policy"
"#;
    let mut payload = MAGIC.to_vec();
    payload.extend(TEST_NONCE);
    payload.extend(source.as_bytes());
    payload
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_receipt(sequence: &str, payload: &[u8]) -> String {
        format!(
            "v1:01234567-89ab-cdef-0123-456789abcdef:0000000000000001:{}:{}:{}:{}:{sequence}:{:x}",
            "01".repeat(16),
            "02".repeat(16),
            "03".repeat(16),
            "04".repeat(16),
            Sha256::digest(payload)
        )
    }

    #[test]
    fn retained_receipt_is_bounded_canonical_and_has_distinct_identities() {
        let text = fixture_receipt("1", b"fixture");
        let receipt = RecordedRunReceipt::parse(&text).unwrap();
        assert_eq!(receipt.volume_guid, "01234567-89ab-cdef-0123-456789abcdef");
        assert_eq!(receipt.volume_serial, 1);
        assert_eq!(receipt.root_id, [1; 16]);
        assert_eq!(receipt.directory_id, [2; 16]);
        assert_eq!(receipt.file_id, [3; 16]);
        for bad in [
            fixture_receipt("+1", b"fixture"),
            fixture_receipt("01", b"fixture"),
            fixture_receipt("0", b"fixture"),
            text.replace("v1:", "v2:"),
            text.replace(&"03".repeat(16), &"01".repeat(16)),
            text.replace(&"04".repeat(16), &"00".repeat(16)),
            format!("{text}:extra"),
            "x".repeat(281),
        ] {
            assert!(RecordedRunReceipt::parse(&bad).is_err());
        }
    }

    #[test]
    fn record_scope_domain_is_not_a_raw_run_name() {
        let leaf = leaf_name("workstation.v2").unwrap();
        assert_eq!(leaf.len(), 71);
        assert!(leaf.starts_with("run.") && leaf.ends_with(".ab"));
        assert!(!leaf.contains("workstation"));
        assert_eq!(leaf_name("workstation.v2").unwrap(), leaf);
        assert_ne!(leaf_name("workstation-v2").unwrap(), leaf);
        for bad in ["../inner", "Demo", "demo.", "a:b", "a\\b"] {
            assert!(leaf_name(bad).is_err());
        }
        assert_eq!(DIRECTORY, "run-records-v1");
    }

    #[test]
    fn exact_enrollment_decodes_a_real_record_with_no_live_claim() {
        let payload = fixture_payload();
        let receipt = RecordedRunReceipt::parse(&fixture_receipt("1", &payload)).unwrap();
        let a = journal::encode(1, &payload).unwrap();
        let vacant = vec![0; SLOT_BYTES];
        let record = receipt.decode("demo", &a, &vacant).unwrap();
        assert_eq!(record.identity.name, "demo");
        assert_eq!(record.phase.as_str(), "stopped");
        assert!(receipt.decode("another", &a, &vacant).is_err());
    }

    #[test]
    fn read_requires_expected_intact_slot_hash_and_enrollment_nonce() {
        // The persisted parser is reached only once all enrollment evidence matches.
        let mut payload = MAGIC.to_vec();
        payload.extend([4; 16]);
        payload.extend(b"fixture-invalid");
        let mut bad_scope = payload.clone();
        bad_scope[MAGIC.len()] = 3;
        let vacant = vec![0; SLOT_BYTES];
        let exact = journal::encode(1, &payload).unwrap();
        let same_text_newer = journal::encode(2, &payload).unwrap();
        let other_nonce = journal::encode(1, &bad_scope).unwrap();
        let other_hash = journal::encode(1, b"other payload").unwrap();
        let receipt = RecordedRunReceipt::parse(&fixture_receipt("1", &payload)).unwrap();
        let wrong_nonce = RecordedRunReceipt::parse(&fixture_receipt("1", &bad_scope)).unwrap();
        let message =
            |receipt: &RecordedRunReceipt, a: &[u8], b: &[u8]| match receipt.decode("demo", a, b) {
                Ok(_) => panic!("fixture must not decode"),
                Err(error) => error.to_string(),
            };
        assert_eq!(
            message(&receipt, &exact, &vacant),
            "invalid run identity record"
        );
        assert!(message(&receipt, &exact, &same_text_newer).contains("sequence or slot"));
        assert!(message(&receipt, &vacant, &exact).contains("sequence or slot"));
        assert!(message(&receipt, &exact, &vacant[..1]).contains("length"));
        assert!(message(&receipt, &other_hash, &vacant).contains("retained receipt"));
        assert!(message(&wrong_nonce, &other_nonce, &vacant).contains("enrollment scope"));
    }
}
