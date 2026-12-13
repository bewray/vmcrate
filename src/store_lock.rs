//! Short lived, cross-process locks for host-side secret and OAuth files.
//!
//! Lock files are persistent: unlinking a locked inode would let a later
//! process lock a different file and enter the critical section concurrently.

use crate::state::State;
use anyhow::{Context, Result, anyhow, bail};
#[cfg(unix)]
use std::fs::{self, OpenOptions};
use std::fs::{File, TryLockError};
#[cfg(unix)]
use std::io::ErrorKind;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
const POLL_INTERVAL: Duration = Duration::from_millis(50);
#[cfg(unix)]
const DIR_MODE: u32 = 0o700;
#[cfg(unix)]
const FILE_MODE: u32 = 0o600;

pub struct StoreLock(File);

impl StoreLock {
    pub fn secrets(state: &State, vm: &str) -> Result<Self> {
        Self::acquire(state, &format!("secrets-{}", hex(vm.as_bytes())))
    }

    pub fn oauth(state: &State, vm: &str, provider: &str) -> Result<Self> {
        Self::acquire(
            state,
            &format!("oauth-{}-{}", hex(vm.as_bytes()), hex(provider.as_bytes())),
        )
    }

    fn acquire(state: &State, name: &str) -> Result<Self> {
        Self::acquire_for(state, name, timeout_from_env()?)
    }

    fn acquire_for(state: &State, name: &str, timeout: Duration) -> Result<Self> {
        let dir = state.dir.join("store-locks");
        prepare_dir(&dir)?;
        let path = dir.join(format!("{name}.lock"));
        let file = open_lock(&path)?;
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| anyhow!("store lock timeout is out of range"))?;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Self(file)),
                Err(TryLockError::Error(e)) => {
                    return Err(e)
                        .with_context(|| format!("cannot acquire store lock {}", path.display()));
                }
                Err(TryLockError::WouldBlock) if Instant::now() >= deadline => {
                    bail!(
                        "host store is busy (store lock timed out after {} ms)",
                        timeout.as_millis()
                    );
                }
                Err(TryLockError::WouldBlock) => {
                    thread::sleep(
                        POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now())),
                    );
                }
            }
        }
    }
}

impl Drop for StoreLock {
    fn drop(&mut self) {
        // File's close releases the OS lock.
        let _ = &self.0;
    }
}

fn timeout_from_env() -> Result<Duration> {
    let Some(raw) = std::env::var_os("VMCRATE_STORE_LOCK_TIMEOUT_SECONDS") else {
        return Ok(DEFAULT_TIMEOUT);
    };
    let value = raw
        .to_str()
        .ok_or_else(|| anyhow!("VMCRATE_STORE_LOCK_TIMEOUT_SECONDS must be an integer"))?;
    let seconds = value.parse::<u64>().map_err(|_| {
        anyhow!("VMCRATE_STORE_LOCK_TIMEOUT_SECONDS must be an integer from 0 to 3600")
    })?;
    if seconds > 3600 {
        bail!("VMCRATE_STORE_LOCK_TIMEOUT_SECONDS must be an integer from 0 to 3600");
    }
    Ok(Duration::from_secs(seconds))
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 15) as usize] as char);
    }
    out
}

/// The lock directory and lock files carry 0700/0600 guarantees the store
/// relies on, so non-Unix hosts fail closed instead of silently dropping the
/// permission checks (house pattern of `fsx::windows`).
#[cfg(unix)]
fn prepare_dir(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => check_dir(&meta, path),
        Err(error) if error.kind() == ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true).mode(DIR_MODE);
            match builder.create(path) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!("cannot create store lock directory {}", path.display())
                    });
                }
            }
            let meta = fs::symlink_metadata(path).with_context(|| {
                format!("cannot inspect store lock directory {}", path.display())
            })?;
            check_dir(&meta, path)
        }
        Err(error) => Err(error)
            .with_context(|| format!("cannot inspect store lock directory {}", path.display())),
    }
}

#[cfg(not(unix))]
fn prepare_dir(_path: &Path) -> Result<()> {
    bail!(
        "host store locking requires Unix permission bits (0700 dir / 0600 file); \
         Windows hosts are not supported yet"
    );
}

#[cfg(unix)]
fn check_dir(meta: &fs::Metadata, path: &Path) -> Result<()> {
    let mode = meta.permissions().mode() & 0o777;
    if meta.file_type().is_symlink() || !meta.is_dir() || mode != DIR_MODE {
        bail!(
            "store lock directory must be a private real directory (0700): {}",
            path.display()
        );
    }
    Ok(())
}

#[cfg(unix)]
fn open_lock(path: &Path) -> Result<File> {
    match OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(FILE_MODE)
        .open(path)
    {
        Ok(file) => Ok(file),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            let before = fs::symlink_metadata(path)
                .with_context(|| format!("cannot inspect store lock {}", path.display()))?;
            if before.file_type().is_symlink()
                || !before.is_file()
                || before.permissions().mode() & 0o777 != FILE_MODE
            {
                bail!(
                    "store lock must be a private regular file (0600): {}",
                    path.display()
                );
            }
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .with_context(|| format!("cannot open store lock {}", path.display()))?;
            let after = file.metadata()?;
            if !after.is_file()
                || after.permissions().mode() & 0o777 != FILE_MODE
                || before.dev() != after.dev()
                || before.ino() != after.ino()
            {
                bail!("store lock changed while opening: {}", path.display());
            }
            Ok(file)
        }
        Err(error) => {
            Err(error).with_context(|| format!("cannot create store lock {}", path.display()))
        }
    }
}

#[cfg(not(unix))]
fn open_lock(_path: &Path) -> Result<File> {
    bail!(
        "host store locking requires Unix permission bits (0600) and inode identity checks; \
         Windows hosts are not supported yet"
    );
}

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::fs;
    #[cfg(unix)]
    use std::process::{Command, Stdio};
    #[cfg(unix)]
    use std::thread;
    #[cfg(unix)]
    use std::time::Instant;
    #[cfg(unix)]
    use std::time::{SystemTime, UNIX_EPOCH};

    #[cfg(unix)]
    const CHILD_STATE: &str = "VMCRATE_STORE_LOCK_CHILD_STATE";
    #[cfg(unix)]
    const CHILD_READY: &str = "VMCRATE_STORE_LOCK_CHILD_READY";
    #[cfg(unix)]
    const CHILD_RELEASE: &str = "VMCRATE_STORE_LOCK_CHILD_RELEASE";

    #[test]
    #[cfg(unix)]
    fn child_holds_secret_store_lock() {
        let (Some(state), Some(ready), Some(release)) = (
            std::env::var_os(CHILD_STATE),
            std::env::var_os(CHILD_READY),
            std::env::var_os(CHILD_RELEASE),
        ) else {
            return;
        };
        let state = State::new(state);
        let _lock = StoreLock::secrets(&state, "worker").expect("child acquires store lock");
        fs::write(ready, b"ready").expect("signal store lock acquired");
        let deadline = Instant::now() + Duration::from_secs(15);
        while !Path::new(&release).exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn lock_names_are_unambiguous() {
        assert_ne!(hex(b"a-b"), hex(b"a"));
        assert_eq!(hex(b"x/y"), "782f79");
    }

    #[test]
    #[cfg(unix)]
    fn secret_store_lock_is_cross_process_and_persistent() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("vmcrate-store-lock-{}-{stamp}", std::process::id()));
        let state = State::new(root.join("state"));
        fs::create_dir_all(&state.dir).unwrap();
        let ready = root.join("ready");
        let release = root.join("release");
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "store_lock::tests::child_holds_secret_store_lock",
                "--nocapture",
            ])
            .env(CHILD_STATE, &state.dir)
            .env(CHILD_READY, &ready)
            .env(CHILD_RELEASE, &release)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !ready.exists() && Instant::now() < deadline {
            if let Some(status) = child.try_wait().unwrap() {
                panic!("child exited before acquiring store lock: {status}");
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(ready.exists(), "child did not acquire store lock in time");
        let lock_name = format!("secrets-{}.lock", hex(b"worker"));
        let lock_path = state.dir.join("store-locks").join(lock_name);
        let before = fs::metadata(&lock_path).unwrap();
        assert!(
            StoreLock::acquire_for(
                &state,
                &format!("secrets-{}", hex(b"worker")),
                Duration::ZERO
            )
            .is_err()
        );
        fs::write(&release, b"release").unwrap();
        assert!(child.wait().unwrap().success());
        let _reacquired = StoreLock::secrets(&state, "worker").unwrap();
        let after = fs::metadata(&lock_path).unwrap();
        use std::os::unix::fs::MetadataExt;
        assert_eq!((before.dev(), before.ino()), (after.dev(), after.ino()));
        fs::remove_dir_all(root).unwrap();
    }
}
