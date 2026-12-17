//! Native CLI evidence for the Windows mount refusal. No VM/provider runs.
#![cfg(windows)]

use std::io::ErrorKind;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn explicit_mount_requests_refuse_before_state_bootstrap_or_path_resolution() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let scratch = std::env::temp_dir().join(format!(
        "vmcrate-mount-admission-{}-{nonce}",
        std::process::id()
    ));
    // Exclusive creation; do not remove a colliding or unexpected descendant.
    std::fs::create_dir(&scratch).unwrap();
    let state = scratch.join("state");
    let missing = scratch.join("unresolved-path");
    let path = missing.to_str().unwrap();
    let nested_spec = format!("{path}:work:force:sanitize");
    for args in [
        vec!["create", "fixture", "--mount", &nested_spec],
        vec!["mount", "fixture", "add", path, "--force"],
        vec!["mount", "fixture", "add", path, "--sanitize"],
        vec!["sync", "fixture"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_vmcrate"))
            .args(&args)
            .env("VMCRATE_STATE_DIR", &state)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{args:?}: {stderr}");
        assert!(
            stderr.contains("host mount admission is unsupported on Windows"),
            "{args:?}: {stderr}"
        );
        assert_eq!(
            std::fs::symlink_metadata(&state).unwrap_err().kind(),
            ErrorKind::NotFound,
            "{args:?}"
        );
        assert_eq!(
            std::fs::symlink_metadata(&missing).unwrap_err().kind(),
            ErrorKind::NotFound,
            "{args:?}"
        );
    }
    assert_eq!(std::fs::read_dir(&scratch).unwrap().count(), 0);
    std::fs::remove_dir(&scratch).unwrap();
}
