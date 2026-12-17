//! Same-handle regular-file evidence and a direct file flush. Neither
//! authorizes a write or establishes parent-directory durability.

use super::*;
use windows_sys::Wdk::Storage::FileSystem::NtFlushBuffersFileEx;
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
};

pub(in crate::commands::doctor::windows_state) fn regular_single_link_identity(
    file: &File,
    expected_bytes: u64,
) -> io::Result<DirectoryIdentity> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: File owns the live handle and info is an aligned output.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let bytes = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
    if info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || info.nNumberOfLinks != 1
        || bytes != expected_bytes
    {
        return Err(unsupported(
            "expected one ordinary file link with the recorded length",
        ));
    }
    directory_identity(file)
}

/// The native flush contract accepts FILE_WRITE_DATA or FILE_APPEND_DATA; no GENERIC_WRITE
/// upgrade or fallback. Flags zero requests the normal file flush.
pub(super) fn flush_file(file: &File) -> io::Result<()> {
    let mut info = IO_STATUS_BLOCK::default();
    // SAFETY: File owns the live synchronous file handle; no flag
    // parameters and one aligned writable result slot.
    let status = unsafe { NtFlushBuffersFileEx(file.as_raw_handle(), 0, null(), 0, &mut info) };
    if status != STATUS_SUCCESS {
        return Err(io::Error::other("native file flush not confirmed"));
    }
    Ok(())
}
