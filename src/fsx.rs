//! Small filesystem and PATH helpers shared by the state and ssh-config writers.
//!
//! Every OS-specific call (permission bits, `O_NOFOLLOW` temp files, atomic
//! rename, directory fsync, symlinks) sits behind a cfg seam: this module is
//! platform-neutral and delegates to the [`unix`] / [`windows`] implementation
//! modules, selected at compile time through the `host` alias. The Windows
//! module fails closed with a clear error — the house pattern of
//! `backends::BackendKind::select` — until a real implementation exists, so
//! no caller can silently lose the `0o600` / fsync guarantees the state
//! files (SSH passwords, mount lists, tokens) rely on.

use anyhow::{Context, Result};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
mod unix;
#[cfg(any(not(unix), test))]
mod windows;

#[cfg(unix)]
use unix as host;
#[cfg(not(unix))]
use windows as host;

/// Distinguishes temp files created concurrently by this process. Combined
/// with the PID, the resulting name is unique across processes and threads.
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Atomic write: create parent directories (0o700), write to a unique temp
/// sibling `<path>.tmp-<pid>-<counter>`, then rename over the target. `mode`
/// applies to the created file.
///
/// vmcrate state files may contain secrets (SSH passwords, mount lists),
/// so callers use 0o600.
pub fn write_atomic(path: &Path, content: &str, mode: u32) -> Result<()> {
    write_bytes_atomic(path, content.as_bytes(), mode)
}

/// Locate an executable: an explicit path wins, otherwise PATH is scanned.
/// Shared by every backend through the HAL.
pub fn which(bin: &str) -> Option<PathBuf> {
    if bin.contains('/') {
        let p = PathBuf::from(bin);
        return p.exists().then_some(p);
    }
    let path = std::env::var_os("PATH")?;
    which_in_paths(bin, std::env::split_paths(&path))
}

/// PATH scan with an explicit directory list (pure — easy to test).
pub fn which_in_paths<I>(bin: &str, dirs: I) -> Option<PathBuf>
where
    I: IntoIterator<Item = PathBuf>,
{
    for dir in dirs {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Byte-oriented variant for non-UTF-8 secrets (*.p12, keychains).
///
/// The temp file is opened with `O_NOFOLLOW` and `create_new`, fsynced before
/// the rename, and the parent directory is fsynced afterwards so a successful
/// credential/token write survives power loss.
pub fn write_bytes_atomic(path: &Path, content: &[u8], mode: u32) -> Result<()> {
    let tmp = temp_path(path);
    write_bytes_atomic_with_temp(path, content, mode, &tmp)
}

fn write_bytes_atomic_with_temp(path: &Path, content: &[u8], mode: u32, tmp: &Path) -> Result<()> {
    if let Some(dir) = path.parent() {
        host::create_dir_all(dir, 0o700)
            .with_context(|| format!("cannot create directory {}", dir.display()))?;
    }
    let result = write_temp_and_rename(tmp, path, content, mode);
    if result.is_err() {
        // Best-effort: never leave a partially written temp file behind.
        let _ = fs::remove_file(tmp);
    }
    result
}

/// Unique per-write sibling path: `<path>.tmp-<pid>-<counter>`.
fn temp_path(path: &Path) -> PathBuf {
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(format!(".tmp-{}-{counter}", std::process::id()));
    PathBuf::from(tmp)
}

fn write_temp_and_rename(tmp: &Path, path: &Path, content: &[u8], mode: u32) -> Result<()> {
    let mut file = host::create_new_file(tmp, mode)
        .with_context(|| format!("cannot create {}", tmp.display()))?;
    file.write_all(content)
        .with_context(|| format!("cannot write {}", tmp.display()))?;
    file.sync_all()
        .with_context(|| format!("cannot sync {}", tmp.display()))?;
    drop(file);
    host::rename_over(tmp, path)
        .with_context(|| format!("cannot rename into {}", path.display()))?;
    // Without syncing the directory entry, the rename may be lost on power
    // loss even though the file contents were durable.
    if let Some(parent) = path.parent() {
        host::sync_dir(parent)
            .with_context(|| format!("cannot sync directory {}", parent.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(unix)]
    fn atomic_write_creates_parents_sets_mode_and_overwrites() {
        let base =
            crate::testutil::TempDir::new(std::path::Path::new(&std::env::temp_dir()), "fsx");
        let path = base.join("nested/dir/file.conf");

        write_atomic(&path, "A=1\n", 0o600).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "A=1\n");
        let mode = host::file_mode(&path).unwrap() & 0o777;
        assert_eq!(mode, 0o600, "state files must not be group/world readable");

        // second write replaces content completely, no leftovers
        write_atomic(&path, "B=2\n", 0o600).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "B=2\n");
        assert_no_temp_leftovers(path.parent().unwrap());
    }

    #[test]
    #[cfg(unix)]
    fn write_does_not_follow_symlink_at_temp_path() {
        let base = crate::testutil::TempDir::new(
            std::path::Path::new(&std::env::temp_dir()),
            "fsx-temp-link",
        );
        let path = base.join("state.conf");
        let victim = base.join("victim.txt");
        fs::write(&victim, "victim").unwrap();

        // Pre-place a symlink where the write is forced to use its temp file.
        let tmp = base.join("state.conf.tmp-pretend");
        host::symlink(&victim, &tmp).unwrap();
        let error = write_bytes_atomic_with_temp(&path, b"secret", 0o600, &tmp).unwrap_err();
        assert!(
            format!("{error:#}").contains("cannot create"),
            "unexpected error: {error:#}"
        );
        assert_eq!(fs::read_to_string(&victim).unwrap(), "victim");
        assert!(!tmp.exists(), "failed write must remove the temp path");
    }

    #[test]
    #[cfg(unix)]
    fn successful_write_syncs_parent_and_leaves_no_temp_files() {
        let base =
            crate::testutil::TempDir::new(std::path::Path::new(&std::env::temp_dir()), "fsx-sync");
        let path = base.join("nested/state.conf");
        write_bytes_atomic(&path, b"value", 0o600).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"value");
        assert_no_temp_leftovers(path.parent().unwrap());
    }

    #[test]
    fn failed_write_reports_the_failing_seam_operation() {
        // Parent creation fails first: the seam error carries the context.
        let base =
            crate::testutil::TempDir::new(std::path::Path::new(&std::env::temp_dir()), "fsx-err");
        let blocked = base.join("file.conf");
        fs::write(&blocked, "not a directory").unwrap();
        let error = write_atomic(&blocked.join("nested/state.conf"), "x", 0o600).unwrap_err();
        assert!(
            format!("{error:#}").contains("cannot create directory"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn temp_paths_are_unique_siblings_of_the_target() {
        let base = crate::testutil::TempDir::new(
            std::path::Path::new(&std::env::temp_dir()),
            "fsx-temp-path",
        );
        let path = base.join("state.conf");
        let first = temp_path(&path);
        let second = temp_path(&path);
        assert_ne!(first, second, "concurrent writers need distinct temps");
        assert_eq!(first.parent(), path.parent());
        assert!(
            first
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("state.conf.tmp-"),
            "temp must be a sibling marker of the target: {}",
            first.display()
        );
    }

    #[cfg(unix)]
    fn assert_no_temp_leftovers(dir: &Path) {
        let leftovers: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| name.to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
    }

    #[test]
    fn which_scans_explicit_dirs_in_order() {
        let dir =
            crate::testutil::TempDir::new(std::path::Path::new(&std::env::temp_dir()), "which");
        let first = dir.join("first");
        let second = dir.join("second");
        std::fs::create_dir_all(&first).unwrap();
        std::fs::create_dir_all(&second).unwrap();
        let shim = first.join("tart");
        std::fs::write(&shim, "#!/bin/bash\n").unwrap();

        let dirs = [first.clone(), second.clone()];
        let found = which_in_paths("tart", dirs.to_vec());
        assert_eq!(found.as_deref(), Some(shim.as_path()));

        // a directory earlier in the list without the binary is skipped
        std::fs::remove_file(&shim).unwrap();
        let shim2 = second.join("tart");
        std::fs::write(&shim2, "#!/bin/bash\n").unwrap();
        let found2 = which_in_paths("tart", dirs.to_vec());
        assert_eq!(found2.as_deref(), Some(shim2.as_path()));

        // nothing found → None
        let missing = which_in_paths("definitely-missing-bin", dirs.to_vec());
        assert_eq!(missing, None);
    }
}
