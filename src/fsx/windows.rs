//! Fail-closed Windows implementation of the [`crate::fsx`] filesystem seam.
//!
//! vmcrate state files carry POSIX guarantees the tool refuses to lose:
//! `0o600` secrets, `O_NOFOLLOW` temp files, atomic rename plus directory
//! fsync so a successful write survives power loss. A real Windows port
//! (ACLs, share flags, `MoveFileEx` semantics) is out of scope, so every
//! seam operation fails closed with a clear error instead of silently
//! degrading the guarantees — the house pattern of
//! `backends::BackendKind::select` and `confirmation`'s non-Unix stubs.
//!
//! Compiled on non-Unix targets and for test builds everywhere, so the
//! fail-closed contract is unit-testable on Unix hosts too.

use std::fs;
use std::io;
use std::path::Path;

const UNSUPPORTED: &str = "atomic state-file writes (POSIX permissions + fsync durability) are not supported on Windows hosts yet";

fn unsupported() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, UNSUPPORTED)
}

/// Fail closed: no ACL-aware directory creation yet.
pub(crate) fn create_dir_all(_dir: &Path, _mode: u32) -> io::Result<()> {
    Err(unsupported())
}

/// Fail closed: no `O_NOFOLLOW`-equivalent temp-file creation yet.
pub(crate) fn create_new_file(_path: &Path, _mode: u32) -> io::Result<fs::File> {
    Err(unsupported())
}

/// Fail closed: `MoveFileEx`-based atomic replace is not implemented yet.
pub(crate) fn rename_over(_from: &Path, _to: &Path) -> io::Result<()> {
    Err(unsupported())
}

/// Fail closed: directory fsync has no portable Windows equivalent here yet.
pub(crate) fn sync_dir(_dir: &Path) -> io::Result<()> {
    Err(unsupported())
}

/// Fail closed: symlink creation is out of scope on Windows hosts.
// Mirror of the Unix seam (same surface on both sides); no platform-neutral
// caller yet, so silence dead_code on targets where tests don't compile.
#[allow(dead_code)]
pub(crate) fn symlink(_original: &Path, _link: &Path) -> io::Result<()> {
    Err(unsupported())
}

/// Fail closed: POSIX mode bits do not exist on NTFS; report, don't fake.
// Mirror of the Unix seam (same surface on both sides); no platform-neutral
// caller yet, so silence dead_code on targets where tests don't compile.
#[allow(dead_code)]
pub(crate) fn file_mode(_path: &Path) -> io::Result<u32> {
    Err(unsupported())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs on every host the crate is tested on: on Unix because the module
    /// compiles under `cfg(test)`, on Windows because it is the real seam.
    #[test]
    fn every_seam_operation_fails_closed_with_unsupported() {
        let probe = std::env::temp_dir();
        let results = [
            create_dir_all(&probe, 0o700).map(|_| ()),
            create_new_file(&probe.join("vmcrate-seam-probe"), 0o600).map(|_| ()),
            rename_over(&probe.join("a"), &probe.join("b")),
            sync_dir(&probe),
            symlink(&probe.join("a"), &probe.join("b")),
            file_mode(&probe).map(|_| ()),
        ];
        for result in results {
            let error = result.unwrap_err();
            assert_eq!(
                error.kind(),
                io::ErrorKind::Unsupported,
                "seam must fail closed, got: {error}"
            );
            assert!(
                error
                    .to_string()
                    .contains("not supported on Windows hosts yet"),
                "error must name the gap: {error}"
            );
        }
    }

    /// The stubs must be side-effect free: probing them never touches disk.
    #[test]
    fn failed_calls_leave_no_probe_files_behind() {
        let probe = std::env::temp_dir().join("vmcrate-seam-probe");
        drop(create_new_file(&probe, 0o600));
        drop(rename_over(&probe, &probe.with_extension("done")));
        assert!(!probe.exists(), "fail-closed stubs must not create files");
    }
}
