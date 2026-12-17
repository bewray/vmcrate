//! Bounded framing for an inactive, future Windows secret vault primitive.
//! The fixed hashes are consistency checks, not a vault authorization token,
//! and do not authenticate same-user replacement or prevent rollback.

use sha2::{Digest, Sha256};
use std::fmt;

const OUTER_MAGIC: &[u8; 8] = b"BVLTDP\0\x01";
const INNER_MAGIC: &[u8; 8] = b"BVLTSK\0\x01";
const BINDING_DOMAIN: &[u8] = b"bewray.vmcrate/windows-vault/secret-record/v1\0";
const HASH_LEN: usize = 32;
const MAX_SECRET: usize = 64 * 1024;
pub(crate) const MAX_CIPHERTEXT: usize = 128 * 1024;
const OUTER_HEADER: usize = OUTER_MAGIC.len() + 4;
const INNER_HEADER: usize = INNER_MAGIC.len() + HASH_LEN + 4;
pub(crate) const MAX_PROTECTED_FRAME: usize = INNER_HEADER + MAX_SECRET + HASH_LEN;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum VaultError {
    Binding,
    Payload,
    Envelope,
    Integrity,
    #[cfg(windows)]
    Protect,
    #[cfg(windows)]
    Unprotect,
}

impl fmt::Display for VaultError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::Binding => "vault binding unverified",
            Self::Payload => "vault payload outside allowed bounds",
            Self::Envelope => "vault envelope framing unverified",
            Self::Integrity => "vault contents unverified",
            #[cfg(windows)]
            Self::Protect => "current-user vault protection unavailable",
            #[cfg(windows)]
            Self::Unprotect => "current-user vault unprotection unavailable",
        })
    }
}

impl std::error::Error for VaultError {}

#[derive(PartialEq, Eq)]
pub(crate) struct Binding([u8; HASH_LEN]);

impl Binding {
    /// This codec does not verify identities; the Windows caller obtains
    /// volume, root identity and owner bytes from held private evidence.
    pub(crate) fn for_context(
        volume: &[u16],
        volume_serial: u64,
        file_id: &[u8; 16],
        owner_sid: &[u8],
        slot: &[u8; 16],
    ) -> Result<Self, VaultError> {
        if !(1..=64).contains(&volume.len())
            || volume.iter().any(|&unit| unit > 0x7f)
            || *file_id == [0; 16]
            || !(8..=68).contains(&owner_sid.len())
            || *slot == [0; 16]
        {
            return Err(VaultError::Binding);
        }
        let mut digest = Sha256::new();
        digest.update(BINDING_DOMAIN);
        digest.update([volume.len() as u8]);
        for &unit in volume {
            digest.update([(unit as u8).to_ascii_lowercase()]);
        }
        digest.update(volume_serial.to_le_bytes());
        digest.update(file_id);
        digest.update([owner_sid.len() as u8]);
        digest.update(owner_sid);
        digest.update(slot);
        Ok(Self(digest.finalize().into()))
    }

    pub(crate) fn entropy(&self) -> [u8; HASH_LEN] {
        self.0
    }
    pub(crate) fn for_immutable_entry(
        &self,
        generation: &[u8; 16],
        file_id: &[u8; 16],
    ) -> Result<Self, VaultError> {
        if *generation == [0; 16] || *file_id == [0; 16] {
            return Err(VaultError::Binding);
        }
        let mut digest = Sha256::new();
        digest.update(b"bewray.vmcrate/windows-vault/immutable-secret-entry/v1\0");
        digest.update(self.0);
        digest.update(generation);
        digest.update(file_id);
        Ok(Self(digest.finalize().into()))
    }
}

pub(crate) struct WipedBytes(Vec<u8>);

impl WipedBytes {
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.0
    }

    #[cfg(windows)]
    pub(crate) fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl fmt::Debug for WipedBytes {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("WipedBytes(***)")
    }
}

impl Drop for WipedBytes {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

pub(crate) fn wipe(bytes: &mut [u8]) {
    for byte in bytes {
        // SAFETY: each byte is live and exclusively borrowed. Volatile
        // writes keep the explicit clearing from being removed.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
}

fn frame_hash(bytes: &[u8]) -> [u8; HASH_LEN] {
    Sha256::digest(bytes).into()
}

pub(crate) fn frame_ciphertext(ciphertext: &[u8]) -> Result<Vec<u8>, VaultError> {
    if !(1..=MAX_CIPHERTEXT).contains(&ciphertext.len()) {
        return Err(VaultError::Envelope);
    }
    let mut frame = Vec::with_capacity(OUTER_HEADER + ciphertext.len() + HASH_LEN);
    frame.extend_from_slice(OUTER_MAGIC);
    frame.extend_from_slice(&(ciphertext.len() as u32).to_le_bytes());
    frame.extend_from_slice(ciphertext);
    frame.extend_from_slice(&frame_hash(&frame));
    Ok(frame)
}

/// Parse without allocating or calling DPAPI. The outer digest is an
/// accidental corruption check; authenticity never relies on it.
pub(crate) fn ciphertext(frame: &[u8]) -> Result<&[u8], VaultError> {
    if !bounded_envelope_size(frame.len() as u64) {
        return Err(VaultError::Envelope);
    }
    decode_frame(
        frame,
        OUTER_MAGIC,
        OUTER_HEADER,
        MAX_CIPHERTEXT,
        VaultError::Envelope,
    )
}

pub(crate) fn check_payload_size(length: usize) -> Result<(), VaultError> {
    if !(1..=MAX_SECRET).contains(&length) {
        return Err(VaultError::Payload);
    }
    Ok(())
}

pub(crate) fn bounded_envelope_size(length: u64) -> bool {
    (OUTER_HEADER as u64 + 1 + HASH_LEN as u64..=(OUTER_HEADER + MAX_CIPHERTEXT + HASH_LEN) as u64)
        .contains(&length)
}

pub(crate) fn frame_plaintext(binding: &Binding, value: &[u8]) -> Result<WipedBytes, VaultError> {
    check_payload_size(value.len())?;
    let mut frame = WipedBytes(Vec::with_capacity(INNER_HEADER + value.len() + HASH_LEN));
    frame.0.extend_from_slice(INNER_MAGIC);
    frame.0.extend_from_slice(&binding.0);
    frame
        .0
        .extend_from_slice(&(value.len() as u32).to_le_bytes());
    frame.0.extend_from_slice(value);
    frame.0.extend_from_slice(&frame_hash(&frame.0));
    Ok(frame)
}

/// Verified native ownership and successful DPAPI are preconditions.
/// Re-check domain/binding, exact lengths and integrity before copying value.
pub(crate) fn verify_plaintext(binding: &Binding, frame: &[u8]) -> Result<WipedBytes, VaultError> {
    let value = decode_frame(
        frame,
        INNER_MAGIC,
        INNER_HEADER,
        MAX_SECRET,
        VaultError::Integrity,
    )?;
    if frame[INNER_MAGIC.len()..INNER_MAGIC.len() + HASH_LEN] != binding.0 {
        return Err(VaultError::Integrity);
    }
    Ok(WipedBytes(value.to_vec()))
}

fn decode_frame<'a>(
    frame: &'a [u8],
    magic: &[u8; 8],
    header: usize,
    cap: usize,
    error: VaultError,
) -> Result<&'a [u8], VaultError> {
    if !(header + 1 + HASH_LEN..=header + cap + HASH_LEN).contains(&frame.len())
        || !frame.starts_with(magic)
    {
        return Err(error);
    }
    let size =
        u32::from_le_bytes(frame[header - 4..header].try_into().map_err(|_| error)?) as usize;
    let end = frame.len() - HASH_LEN;
    if size != end - header || frame_hash(&frame[..end]) != frame[end..] {
        return Err(error);
    }
    Ok(&frame[header..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding(slot: u8) -> Binding {
        let volume: Vec<u16> = "local-volume".encode_utf16().collect();
        Binding::for_context(&volume, 7, &[2; 16], &[1; 12], &[slot; 16]).unwrap()
    }

    #[test]
    fn windows_vault_binding_is_fixed_domain_and_separates_identity_fields() {
        let base = binding(3);
        let same_volume: Vec<u16> = "LOCAL-VOLUME".encode_utf16().collect();
        let other_volume: Vec<u16> = "other-volume".encode_utf16().collect();
        assert_eq!(
            base.entropy(),
            Binding::for_context(&same_volume, 7, &[2; 16], &[1; 12], &[3; 16])
                .unwrap()
                .entropy(),
        );
        for bound in [
            binding(4),
            Binding::for_context(&other_volume, 7, &[2; 16], &[1; 12], &[3; 16]).unwrap(),
            Binding::for_context(&same_volume, 8, &[2; 16], &[1; 12], &[3; 16]).unwrap(),
            Binding::for_context(&same_volume, 7, &[9; 16], &[1; 12], &[3; 16]).unwrap(),
            Binding::for_context(&same_volume, 7, &[2; 16], &[2; 12], &[3; 16]).unwrap(),
        ] {
            assert_ne!(base.entropy(), bound.entropy());
        }
        assert!(Binding::for_context(&same_volume, 7, &[0; 16], &[1; 12], &[3; 16]).is_err());
        assert!(Binding::for_context(&same_volume, 7, &[2; 16], &[1; 12], &[0; 16]).is_err());
    }

    #[test]
    fn immutable_publication_separates_generation_exact_file_id_and_purpose() {
        let baseline = binding(3);
        let entry = baseline.for_immutable_entry(&[7; 16], &[9; 16]).unwrap();
        for other in [
            baseline.entropy(),
            baseline
                .for_immutable_entry(&[8; 16], &[9; 16])
                .unwrap()
                .entropy(),
            baseline
                .for_immutable_entry(&[7; 16], &[8; 16])
                .unwrap()
                .entropy(),
            binding(4)
                .for_immutable_entry(&[7; 16], &[9; 16])
                .unwrap()
                .entropy(),
        ] {
            assert_ne!(other, entry.entropy());
        }
        assert!(baseline.for_immutable_entry(&[0; 16], &[9; 16]).is_err());
        assert!(baseline.for_immutable_entry(&[7; 16], &[0; 16]).is_err());
        let sealed = frame_plaintext(&entry, b"synthetic immutable record").unwrap();
        assert!(verify_plaintext(&baseline, sealed.bytes()).is_err());
        assert!(verify_plaintext(&entry, sealed.bytes()).is_ok());
    }

    #[test]
    fn windows_vault_frames_are_bounded_exact_and_check_payload_on_native_success() {
        let context = binding(1);
        let value = b"\0fixture\xffbinary";
        let inner = frame_plaintext(&context, value).unwrap();
        assert_eq!(
            verify_plaintext(&context, inner.bytes()).unwrap().bytes(),
            value
        );
        assert_eq!(format!("{inner:?}"), "WipedBytes(***)");
        assert!(verify_plaintext(&binding(2), inner.bytes()).is_err());
        let mut damaged = inner.bytes().to_vec();
        damaged[INNER_HEADER + 1] ^= 0x80;
        assert!(verify_plaintext(&context, &damaged).is_err());
        assert!(frame_plaintext(&context, &[]).is_err());
        assert!(frame_plaintext(&context, &[0; MAX_SECRET + 1]).is_err());
        let cap = frame_plaintext(&context, &[7; MAX_SECRET]).unwrap();
        assert_eq!(cap.bytes().len(), MAX_PROTECTED_FRAME);
        assert!(frame_ciphertext(&[]).is_err());
        assert!(frame_ciphertext(&[7; MAX_CIPHERTEXT + 1]).is_err());

        let frame = frame_ciphertext(b"synthetic ciphertext").unwrap();
        assert_eq!(ciphertext(&frame).unwrap(), b"synthetic ciphertext");
        for end in 0..frame.len() {
            assert!(ciphertext(&frame[..end]).is_err());
        }
        for index in 0..frame.len() {
            let mut mutated = frame.clone();
            mutated[index] ^= 0x01;
            assert!(ciphertext(&mutated).is_err());
        }
        let mut extra = frame.clone();
        extra.push(0);
        assert!(ciphertext(&extra).is_err());
        let cap = frame_ciphertext(&[7; MAX_CIPHERTEXT]).unwrap();
        assert_eq!(ciphertext(&cap).unwrap().len(), MAX_CIPHERTEXT);
    }
}
