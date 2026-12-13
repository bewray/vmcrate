//! Operation-lock admission, exclusion, and recovery tests.
use std::fs;
#[cfg(unix)]
use std::process::{Child, Command, Stdio};
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};
#[cfg(unix)]
use std::time::{SystemTime, UNIX_EPOCH};
use vmcrate::operation_lock::{AdmissionMode, OperationLocks};
use vmcrate::state::State;

const HELPER_STATE: &str = "VMCRATE_OPERATION_LOCK_HELPER_STATE";
const HELPER_READY: &str = "VMCRATE_OPERATION_LOCK_HELPER_READY";
const HELPER_RELEASE: &str = "VMCRATE_OPERATION_LOCK_HELPER_RELEASE";
#[cfg(unix)]
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Re-executed as a child test process by `locks_are_cross_process_and_released_on_exit`.
#[test]
fn child_holds_lock_until_released() {
    let (Some(state), Some(ready), Some(release)) = (
        std::env::var_os(HELPER_STATE),
        std::env::var_os(HELPER_READY),
        std::env::var_os(HELPER_RELEASE),
    ) else {
        return;
    };
    let state = State::new(state);
    let _locks = OperationLocks::acquire(
        &state,
        AdmissionMode::Shared,
        &["worker".to_string()],
        Duration::from_secs(5),
    )
    .expect("child acquires shared admission and VM lock");
    fs::write(ready, b"ready").expect("signal lock acquired");
    let deadline = Instant::now() + Duration::from_secs(15);
    while !std::path::Path::new(&release).exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
#[cfg(unix)]
fn locks_are_cross_process_and_released_on_exit() {
    let root = unique_temp_dir();
    fs::create_dir_all(&root).unwrap();
    let state = State::new(root.join("state"));
    fs::create_dir_all(&state.dir).unwrap();
    let ready = root.join("child-ready");
    let release = root.join("child-release");
    let mut child = spawn_lock_child(&state, &ready, &release);

    wait_for_file(&ready, &mut child);

    // A second shared-admission operation on an independent VM can proceed.
    let other_vm = OperationLocks::acquire(
        &state,
        AdmissionMode::Shared,
        &["other".to_string()],
        Duration::ZERO,
    )
    .expect("shared admission permits a different VM operation");
    drop(other_vm);
    let reserved_name = OperationLocks::acquire(
        &state,
        AdmissionMode::Shared,
        &["admission".to_string()],
        Duration::ZERO,
    )
    .expect("VM names cannot alias the global admission lock file");
    drop(reserved_name);

    // The held VM lock blocks a same-VM operation, while an exclusive bulk
    // operation is blocked by the child's shared admission lock.
    assert!(
        OperationLocks::acquire(
            &state,
            AdmissionMode::Shared,
            &["worker".to_string()],
            Duration::ZERO,
        )
        .is_err()
    );
    assert!(
        OperationLocks::acquire(&state, AdmissionMode::Exclusive, &[], Duration::ZERO).is_err()
    );

    let lock_path = state.operation_lock_dir().join("vm-worker.lock");
    let inode_before = file_identity(&lock_path);
    fs::write(&release, b"release").unwrap();
    let status = child.wait().expect("wait for child lock process");
    assert!(status.success(), "child lock process failed: {status}");

    // The file remains, but the OS lock is released when the process exits.
    assert!(lock_path.is_file());
    assert_eq!(file_identity(&lock_path), inode_before);
    let reacquired = OperationLocks::acquire(
        &state,
        AdmissionMode::Exclusive,
        &["worker".to_string()],
        Duration::ZERO,
    )
    .expect("kernel lock released on process exit");
    drop(reacquired);
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn lock_directory_and_files_are_private_and_symlinks_fail_closed() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let root = unique_temp_dir();
    fs::create_dir_all(&root).unwrap();
    let state = State::new(root.join("state"));
    fs::create_dir_all(&state.dir).unwrap();
    let _locks = OperationLocks::acquire(
        &state,
        AdmissionMode::Shared,
        &["worker".to_string()],
        Duration::ZERO,
    )
    .unwrap();
    assert_eq!(
        fs::metadata(state.operation_lock_dir())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(state.operation_lock_dir().join("vm-worker.lock"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    drop(_locks);
    let unsafe_state = State::new(root.join("unsafe-state"));
    fs::create_dir_all(&unsafe_state.dir).unwrap();
    let outside = root.join("outside");
    fs::create_dir(&outside).unwrap();
    symlink(&outside, unsafe_state.operation_lock_dir()).unwrap();
    assert!(
        OperationLocks::acquire(
            &unsafe_state,
            AdmissionMode::Shared,
            &["worker".to_string()],
            Duration::ZERO,
        )
        .is_err()
    );
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
fn spawn_lock_child(state: &State, ready: &std::path::Path, release: &std::path::Path) -> Child {
    Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_holds_lock_until_released", "--nocapture"])
        .env(HELPER_STATE, &state.dir)
        .env(HELPER_READY, ready)
        .env(HELPER_RELEASE, release)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn child lock process")
}

#[cfg(unix)]
fn wait_for_file(path: &std::path::Path, child: &mut Child) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !path.exists() && Instant::now() < deadline {
        if let Some(status) = child.try_wait().expect("poll child lock process") {
            panic!("child exited before acquiring lock: {status}");
        }
        thread::sleep(Duration::from_millis(10));
    }
    if !path.exists() {
        let _ = child.kill();
        panic!("child did not signal lock acquisition before timeout");
    }
}

#[cfg(unix)]
fn file_identity(path: &std::path::Path) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    let metadata = fs::metadata(path).unwrap();
    (metadata.dev(), metadata.ino())
}

#[cfg(unix)]
fn unique_temp_dir() -> std::path::PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "vmcrate-operation-locks-{}-{}-{stamp}",
        std::process::id(),
        TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ))
}
