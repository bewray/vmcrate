//! Unix implementation of the [`crate::fsx`] filesystem seam.
//!
//! This module is the only place in `fsx` where `std::os::unix` is allowed:
//! permission bits (`0o700` state dirs, `0o600` secret files), `O_NOFOLLOW`
//! temp files, POSIX atomic rename, directory fsync and symlink helpers.
//! The platform-neutral parent delegates here via its `host` alias; its
//! callers never see the OS below the seam.

use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

/// Create `dir` and any missing parents with `mode` permissions.
pub(crate) fn create_dir_all(dir: &Path, mode: u32) -> io::Result<()> {
    fs::DirBuilder::new().recursive(true).mode(mode).create(dir)
}

/// Create a new file at `path` with `mode` permissions, refusing to follow a
/// symlink planted at `path` (`O_NOFOLLOW` — the temp-name attack guard).
pub(crate) fn create_new_file(path: &Path, mode: u32) -> io::Result<fs::File> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

/// Atomically move `from` over `to` (POSIX rename: same filesystem, replaces
/// the destination whole — readers never observe a partial file).
pub(crate) fn rename_over(from: &Path, to: &Path) -> io::Result<()> {
    fs::rename(from, to)
}

/// Flush a directory entry so a completed rename survives power loss.
pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    fs::File::open(dir)?.sync_all()
}

/// Create a symlink (`original` → `link`). Unix-only concept; used by tests
/// to plant temp-name attacks and by future mount plumbing.
// No platform-neutral caller yet (Track A mount work will use it); kept so
// both seams expose the same surface and stay unit-testable on every host.
#[allow(dead_code)]
pub(crate) fn symlink(original: &Path, link: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(original, link)
}

/// Full permission bits of `path` (includes file-type bits; mask with `0o777`
/// for the rwx triple).
// No platform-neutral caller yet; kept so both seams expose the same surface
// and stay unit-testable on every host.
#[allow(dead_code)]
pub(crate) fn file_mode(path: &Path) -> io::Result<u32> {
    Ok(fs::metadata(path)?.permissions().mode())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn tempdir(tag: &str) -> crate::testutil::TempDir {
        crate::testutil::TempDir::new(Path::new(&std::env::temp_dir()), tag)
    }

    #[test]
    fn create_new_file_sets_mode_and_refuses_symlinked_path() {
        let base = tempdir("fsx-unix-open");
        let victim = base.join("victim.txt");
        fs::write(&victim, "victim").unwrap();

        // A symlink planted at the temp path is refused, not followed.
        let link = base.join("state.conf.tmp-link");
        symlink(&victim, &link).unwrap();
        let error = create_new_file(&link, 0o600).unwrap_err();
        // O_EXCL reports EEXIST; O_NOFOLLOW alone reports ELOOP, depending
        // on how far the kernel gets before refusing.
        assert!(
            matches!(error.raw_os_error(), Some(libc::EEXIST | libc::ELOOP)),
            "unexpected error: {error}"
        );
        assert_eq!(fs::read_to_string(&victim).unwrap(), "victim");

        // A clean path is created exclusively with the requested mode.
        let path = base.join("state.conf");
        drop(create_new_file(&path, 0o600).unwrap());
        assert_eq!(file_mode(&path).unwrap() & 0o777, 0o600);
    }

    #[test]
    fn rename_over_replaces_destination_and_sync_dir_validates() {
        let base = tempdir("fsx-unix-rename");
        let from = base.join("from.conf");
        let to = base.join("to.conf");
        fs::write(&from, "new").unwrap();
        fs::write(&to, "old").unwrap();

        rename_over(&from, &to).unwrap();
        assert_eq!(fs::read_to_string(&to).unwrap(), "new");
        assert!(!from.exists(), "rename must move, not copy");

        sync_dir(&base).unwrap();
        // A missing directory is an error, never a silent success.
        assert!(sync_dir(&base.join("missing")).is_err());
    }

    #[test]
    fn create_dir_all_creates_nested_directories() {
        let base = tempdir("fsx-unix-mkdir");
        let dir = base.join("a/b/c");
        create_dir_all(&dir, 0o700).unwrap();
        assert!(dir.is_dir());
        assert_eq!(file_mode(&dir).unwrap() & 0o777, 0o700);
    }

    #[test]
    fn symlink_and_file_mode_roundtrip() {
        let base = tempdir("fsx-unix-symlink");
        let target = base.join("target.txt");
        fs::write(&target, "x").unwrap();
        let link = base.join("link");
        symlink(&target, &link).unwrap();
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        // The mode describes the target, not the link.
        assert_eq!(
            file_mode(&link).unwrap() & 0o777,
            file_mode(&target).unwrap() & 0o777
        );
    }
}
