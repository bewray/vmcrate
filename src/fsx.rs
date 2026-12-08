//! Small filesystem helpers shared by the state and ssh-config writers.

use anyhow::{Context, Result};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// Atomic write: create parent directories (0o700), write to `<path>.tmp`,
/// then rename over the target. `mode` applies to the created file.
///
/// tartctl state files may contain secrets (SSH passwords, mount lists),
/// so callers use 0o600.
pub fn write_atomic(path: &Path, content: &str, mode: u32) -> Result<()> {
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
        .write_all(content.as_bytes())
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
}
