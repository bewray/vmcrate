//! Fallible OS cryptographic entropy. Never substitute a weaker source.

use anyhow::Result;

#[cfg(unix)]
pub(crate) fn fill(buffer: &mut [u8]) -> Result<()> {
    use anyhow::Context as _;
    use std::io::Read as _;

    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(buffer))
        .context("cannot read the OS entropy pool (/dev/urandom)")
}

#[cfg(windows)]
pub(crate) fn fill(buffer: &mut [u8]) -> Result<()> {
    use anyhow::Context as _;
    use windows_sys::Win32::Security::Cryptography::{
        BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
    };

    if buffer.is_empty() {
        return Ok(());
    }
    let byte_count = u32::try_from(buffer.len()).context("OS entropy request is too large")?;
    // SAFETY: the system-preferred provider requires a null algorithm handle.
    // The slice is writable and valid for the exact checked byte count.
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            buffer.as_mut_ptr(),
            byte_count,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    require_success(status)
}

#[cfg(any(windows, test))]
fn require_success(status: i32) -> Result<()> {
    anyhow::ensure!(
        status == 0,
        "cannot read the OS entropy pool (BCryptGenRandom status 0x{:08X})",
        status as u32
    );
    Ok(())
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn fill(_buffer: &mut [u8]) -> Result<()> {
    anyhow::bail!("OS entropy is unsupported on this host")
}

#[cfg(test)]
mod tests {
    #[test]
    fn entropy_status_requires_exact_system_success() {
        assert!(super::require_success(0).is_ok());
        assert!(super::require_success(1).is_err());
        assert!(super::require_success(-1).is_err());
    }
}
