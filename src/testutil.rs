//! Test-only helpers: temp directories that always clean up after themselves.

use std::fs;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// A temporary directory removed when the guard is dropped — including during
/// a panic (unwinding still runs Drop), so unit tests never leave data behind.
///
/// Policy-relevant tests must create their directories outside system zones
/// (under `$HOME/Dev` on macOS); pure filesystem tests may use the OS temp dir.
pub struct TempDir(PathBuf);

impl TempDir {
    /// Create `root/tag-pid-N`.
    pub fn new(root: &Path, tag: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = root.join(format!("{tag}-{}-{n}", std::process::id()));
        fs::create_dir_all(&path).expect("create test temp dir");
        Self(path)
    }

    /// Exclusively create a fixture root; never adopt an existing entry.
    /// Portable test data is synthetic, not a production private writer.
    pub fn new_exclusive(root: &Path, tag: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = root.join(format!("{tag}-{}-{n}", std::process::id()));
        let builder = fs::DirBuilder::new();
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = builder;
            builder.mode(0o700);
            builder
        };
        builder
            .create(&path)
            .expect("create exclusive test temp dir");
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Deref for TempDir {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for TempDir {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn temp_dir_creates_and_removes() {
        let root = std::env::temp_dir();
        for dir in [
            TempDir::new(&root, "selfcheck"),
            TempDir::new_exclusive(&root, "selfcheck-exclusive"),
        ] {
            let probe = dir.path().join("probe.txt");
            fs::write(&probe, "x").unwrap();
            assert!(probe.is_file());
            let path = dir.path().to_path_buf();
            drop(dir);
            assert!(!path.exists(), "the temp dir must be removed on drop");
        }
    }
}
