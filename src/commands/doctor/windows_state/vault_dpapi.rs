//! Test-gated current-user DPAPI mechanism. No storage, credential input,
//! user interface, machine scope, vault enrollment, or application route.

use super::*;
use crate::windows_vault_envelope::{
    Binding, MAX_CIPHERTEXT, MAX_PROTECTED_FRAME, VaultError, WipedBytes, ciphertext,
    frame_ciphertext, frame_plaintext, verify_plaintext, wipe,
};
use std::ptr::NonNull;
use windows_sys::Win32::Foundation::ERROR_NO_TOKEN;
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use windows_sys::Win32::Security::TOKEN_QUERY;
use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

#[path = "vault_publication.rs"]
mod publication;

#[derive(Clone, Copy)]
enum SealDomain {
    Primitive,
    ImmutableEntry {
        generation: [u8; 16],
        file_id: [u8; 16],
    },
}

/// Being able to prove a held root is not permission to store credentials
/// in it. The caller still needs a separately enrolled vault/slot contract.
struct HeldVaultContext<'root> {
    root: &'root VerifiedPrivateDirectory,
    slot: [u8; 16],
}

impl HeldVaultContext<'_> {
    fn binding(&self, domain: SealDomain) -> Result<Binding, VaultError> {
        require_process_identity()?;
        let owner = process_user().map_err(|_| VaultError::Binding)?;
        let root = verify_private_parent(self.root, &owner).map_err(|_| VaultError::Binding)?;
        let name = held_name(root, VOLUME_NAME_GUID).map_err(|_| VaultError::Binding)?;
        let volume = volume_guid_prefix(&name).map_err(|_| VaultError::Binding)?;
        // SAFETY: process_user bounds the live variable-width binary SID
        // inside its owned token output buffer. That owner outlives this call.
        let sid = unsafe { std::slice::from_raw_parts(owner.sid.cast::<u8>(), owner.width) };
        let binding = Binding::for_context(
            volume,
            root.identity.volume_serial,
            &root.identity.file_id,
            sid,
            &self.slot,
        )?;
        match domain {
            SealDomain::Primitive => Ok(binding),
            SealDomain::ImmutableEntry {
                generation,
                file_id,
            } => binding.for_immutable_entry(&generation, &file_id),
        }
    }

    fn seal(&self, value: &[u8]) -> Result<Vec<u8>, VaultError> {
        self.seal_for(value, SealDomain::Primitive)
    }

    fn seal_for(&self, value: &[u8], domain: SealDomain) -> Result<Vec<u8>, VaultError> {
        let binding = self.binding(domain)?;
        let mut frame = frame_plaintext(&binding, value)?;
        let protected = protect(frame.bytes_mut(), &binding)?;
        if binding != self.binding(domain)? {
            return Err(VaultError::Binding);
        }
        frame_ciphertext(protected.bounded_bytes(MAX_CIPHERTEXT, VaultError::Protect)?)
    }

    fn unseal(&self, envelope: &[u8]) -> Result<WipedBytes, VaultError> {
        self.unseal_for(envelope, SealDomain::Primitive)
    }

    fn unseal_for(&self, envelope: &[u8], domain: SealDomain) -> Result<WipedBytes, VaultError> {
        let cipher = ciphertext(envelope)?;
        let binding = self.binding(domain)?;
        let plain = unprotect(cipher, &binding)?;
        if binding != self.binding(domain)? {
            return Err(VaultError::Binding);
        }
        verify_plaintext(
            &binding,
            plain.bounded_bytes(MAX_PROTECTED_FRAME, VaultError::Integrity)?,
        )
    }
}

/// Do not use an impersonated effective identity for calls bound to the
/// verified process-token owner. Unknown token status also fails closed.
fn require_process_identity() -> Result<(), VaultError> {
    let mut raw = null_mut();
    // SAFETY: current thread pseudo-handle, aligned writable output.
    if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut raw) } != 0 {
        if !raw.is_null() && raw != INVALID_HANDLE_VALUE {
            // SAFETY: a successful query transferred the owned token.
            drop(unsafe { OwnedHandle::from_raw_handle(raw) });
        }
        return Err(VaultError::Binding);
    }
    if io::Error::last_os_error().raw_os_error() != Some(ERROR_NO_TOKEN as i32) || !raw.is_null() {
        return Err(VaultError::Binding);
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum OutputKind {
    Ciphertext,
    Plaintext,
}

struct NativeBlob {
    pointer: NonNull<u8>,
    len: usize,
    kind: OutputKind,
}

impl NativeBlob {
    /// Called only on success, when the documented result transfers a
    /// LocalAlloc buffer and its valid byte count.
    fn own_successful_output(
        returned: CRYPT_INTEGER_BLOB,
        kind: OutputKind,
        error: VaultError,
    ) -> Result<Self, VaultError> {
        Ok(Self {
            pointer: NonNull::new(returned.pbData).ok_or(error)?,
            len: returned.cbData as usize,
            kind,
        })
    }

    fn bounded_bytes(&self, maximum: usize, error: VaultError) -> Result<&[u8], VaultError> {
        if !(1..=maximum).contains(&self.len) {
            return Err(error);
        }
        // SAFETY: native successful output owns this allocation and specified
        // length. Checked cap also keeps the slice within Rust's size bounds.
        Ok(unsafe { std::slice::from_raw_parts(self.pointer.as_ptr(), self.len) })
    }
}

impl Drop for NativeBlob {
    fn drop(&mut self) {
        if matches!(self.kind, OutputKind::Plaintext) {
            // Wipe even when the native frame is rejected as oversized.
            // Do not turn the uncapped DWORD into a Rust slice: on 32-bit
            // builds it need not fit the isize::MAX slice length restriction.
            for index in 0..self.len {
                let byte = self.pointer.as_ptr().wrapping_add(index);
                // SAFETY: documented success transfers the full cbData
                // allocation to this unique guard. Each accessed byte is
                // within that native allocation; no uncapped Rust slice.
                unsafe { byte.write_volatile(0) };
            }
        }
        // SAFETY: owned native DPAPI result has the LocalFree contract.
        unsafe { LocalFree(self.pointer.as_ptr().cast()) };
    }
}

fn protect(inner: &mut [u8], binding: &Binding) -> Result<NativeBlob, VaultError> {
    if !(1..=MAX_PROTECTED_FRAME).contains(&inner.len()) {
        return Err(VaultError::Payload);
    }
    let input = CRYPT_INTEGER_BLOB {
        cbData: inner.len() as u32,
        pbData: inner.as_mut_ptr(),
    };
    let mut entropy = binding.entropy();
    let additional = CRYPT_INTEGER_BLOB {
        cbData: entropy.len() as u32,
        pbData: entropy.as_mut_ptr(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: both bounded input ranges and writable output live through the
    // synchronous call. No description, reserved data, prompt or machine flag.
    let result = unsafe {
        CryptProtectData(
            &input,
            null(),
            &additional,
            null(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    wipe(&mut entropy);
    if result == 0 {
        return Err(VaultError::Protect);
    }
    NativeBlob::own_successful_output(output, OutputKind::Ciphertext, VaultError::Protect)
}

fn unprotect(cipher: &[u8], binding: &Binding) -> Result<NativeBlob, VaultError> {
    if !(1..=MAX_CIPHERTEXT).contains(&cipher.len()) {
        return Err(VaultError::Envelope);
    }
    // DPAPI's DATA_BLOB input is documented read-only even though its
    // contained historical Win32 byte pointer is not const-qualified.
    let input = CRYPT_INTEGER_BLOB {
        cbData: cipher.len() as u32,
        pbData: cipher.as_ptr().cast_mut(),
    };
    let mut entropy = binding.entropy();
    let additional = CRYPT_INTEGER_BLOB {
        cbData: entropy.len() as u32,
        pbData: entropy.as_mut_ptr(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: the documented [in] buffers are bounded, live and not
    // mutated; the output is writable. No optional description is allocated.
    let result = unsafe {
        CryptUnprotectData(
            &input,
            null_mut(),
            &additional,
            null(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    wipe(&mut entropy);
    if result == 0 {
        return Err(VaultError::Unprotect);
    }
    NativeBlob::own_successful_output(output, OutputKind::Plaintext, VaultError::Unprotect)
}

#[test]
fn native_current_user_dpapi_roundtrip_is_root_and_slot_bound_and_refuses_corruption()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch =
        std::env::var_os("RUNNER_TEMP").ok_or_else(|| unsupported("runner scratch required"))?;
    let scratch = Path::new(&scratch);
    let path = parse_explicit_dos(scratch)?;
    if path.children.is_empty() {
        return Err(unsupported("runner scratch cannot be a volume root").into());
    }
    let anchor = HeldWalk::open_with_leaf_access(path, READ_CONTROL | FILE_ADD_SUBDIRECTORY)?;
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
        let component = format!("vmcrate-dpapi-{label}-{}-{now}", std::process::id());
        let created = create_relative(
            parent,
            &ChildName::parse(&component)?,
            &acl,
            LogsAccess::Evidence,
        )?;
        let path = parse_explicit_dos(&scratch.join(component))?;
        let held = HeldWalk::open_with_leaf_access(path, READ_CONTROL)?;
        let verified = VerifiedPrivateDirectory::verify(held).map_err(|_| VaultError::Binding)?;
        assert_eq!(
            verify_private_parent(&verified, &owner)?.identity,
            created.identity
        );
        Ok(verified)
    };
    let first = fresh("first")?;
    let second = fresh("second")?;
    let intended = HeldVaultContext {
        root: &first,
        slot: [3; 16],
    };
    let other_slot = HeldVaultContext {
        root: &first,
        slot: [4; 16],
    };
    let other_root = HeldVaultContext {
        root: &second,
        slot: [3; 16],
    };
    let fixture = b"\0bewray-dpapi-synthetic\xff";
    let encrypted = intended.seal(fixture)?;
    let restored = intended.unseal(&encrypted)?;
    assert_eq!(restored.bytes(), fixture);
    assert_eq!(format!("{restored:?}"), "WipedBytes(***)");
    assert!(other_slot.unseal(&encrypted).is_err());
    assert!(other_root.unseal(&encrypted).is_err());
    assert!(intended.seal(b"").is_err());

    let mut corrupt = encrypted.clone();
    let middle = corrupt.len() / 2;
    corrupt[middle] ^= 0x80;
    assert_eq!(intended.unseal(&corrupt).unwrap_err(), VaultError::Envelope);
    // Reframe a truncated native ciphertext with a fresh outer digest.
    // The codec accepts it; DPAPI or inner validation still refuses it.
    let native = ciphertext(&encrypted)?;
    let reframed = frame_ciphertext(&native[..native.len() / 2])?;
    ciphertext(&reframed)?;
    assert!(intended.unseal(&reframed).is_err());
    Ok(())
}
