//! CLI dispatch checks for the hidden runtime worker; no worker starts.

use std::path::Path;
use std::process::Command;

#[test]
fn hidden_worker_skips_unrelated_invalid_state_defaults() {
    let executable = Path::new(env!("CARGO_BIN_EXE_vmcrate"));
    assert!(executable.is_file());
    // A path below the compiled executable cannot be created as a directory.
    // Only this child sees the invalid state default.
    let output = Command::new(executable)
        .args(["__sandbox-runtime", "--config"])
        .arg(executable.join("missing-worker-config.json"))
        .env("VMCRATE_STATE_DIR", executable.join("invalid-state"))
        .output()
        .expect("run vmcrate hidden worker");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(output.stdout.is_empty());
    assert!(stderr.contains("stage=main.hidden_command"), "{stderr}");
    #[cfg(unix)]
    assert!(
        stderr.contains("ERROR: runtime worker stage: load private config"),
        "{stderr}"
    );
    #[cfg(not(unix))]
    assert!(
        stderr.contains(
            "ERROR: sandbox runtime workers require Unix domain sockets; Windows hosts are not supported yet"
        ),
        "{stderr}"
    );
}
