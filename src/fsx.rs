//! Small filesystem and PATH helpers shared by the state and ssh-config writers.

use anyhow::{Context, Result};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// Atomic write: create parent directories (0o700), write to `<path>.tmp`,
/// then rename over the target. `mode` applies to the created file.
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
pub fn write_bytes_atomic(path: &Path, content: &[u8], mode: u32) -> Result<()> {
    if let Some(dir) = path.parent() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .with_context(|| format!("cannot create directory {}", dir.display()))?;
    }
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(&tmp)
        .with_context(|| format!("cannot create {}", tmp.display()))?
        .write_all(content)
        .with_context(|| format!("cannot write {}", tmp.display()))?;
    fs::rename(&tmp, path).with_context(|| format!("cannot rename into {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_creates_parents_sets_mode_and_overwrites() {
        use std::os::unix::fs::PermissionsExt;
        let base =
            crate::testutil::TempDir::new(std::path::Path::new(&std::env::temp_dir()), "fsx");
        let path = base.join("nested/dir/file.conf");

        write_atomic(&path, "A=1\n", 0o600).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "A=1\n");
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "state files must not be group/world readable");

        // second write replaces content completely, no leftovers
        write_atomic(&path, "B=2\n", 0o600).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "B=2\n");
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
